"""Notices new and changed files in a folder, so each one can be checked soon after it arrives.

One thread per folder listens for changes and puts paths in an inbox. A single further thread
looks at each path, waits until the file is finished, and only then reports it. Both sleep in
the operating system while nothing happens.
"""

from __future__ import annotations

import ctypes
import logging
import os
import stat
import struct
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from . import paths
from .scanner import CLOUD_ONLY

# Names that programs use while a file is still arriving. The finished file gets another name,
# and that one is reported.
UNFINISHED = (".crdownload", ".part", ".partial", ".tmp", ".opdownload", ".!qb", ".!ut")

TICK = 0.05  # shortest pause between two looks at the inbox, in seconds
LONGEST_PAUSE = 60.0  # between attempts to open a file that another program keeps locked
WRITER_PATIENCE = 60.0  # then a file is reported although a program still has it open for writing
FOLDER_CHECK = 30.0  # how often to make sure the watched folder itself is still there
POLL = 5.0  # seconds between two listings where Windows notifications do not exist
CLOCK_MARGIN = 2.0  # some drives store times in steps of two seconds
REMEMBER = 20_000  # reported files kept in mind, so that a repeated event is not a second report

log = logging.getLogger(__name__)


class WatchError(Exception):
    """Message is written for the user."""


class FolderWatcher:
    """Calls on_file(path) on a background thread, once for every finished file.

    Not reported: empty files (browsers create one to reserve a name), links, files that exist
    only in the cloud, and files with a name from UNFINISHED.

    With several folders, one that disappears sets `problem` while the others stay watched;
    `running` turns False when none is left.
    """

    def __init__(self, folders: list[str], on_file: Callable[[str], None], settle: float = 1.5):
        self._folders = list({paths.norm(f): paths.absolute(f) for f in folders}.values())
        self._on_file = on_file
        self._settle = settle
        self._session: _Session | None = None

    def start(self) -> None:
        """Returns once the folders are being watched. Problems are in `problem`, not raised."""
        if self._folders and not self.running:
            self._session = _Session(self._folders, _Inbox(self._on_file, self._settle))
            self._session.start()

    def stop(self) -> None:
        """Nothing is reported after this returns, except a call to on_file already under way."""
        if self._session:
            self._session.stop()

    @property
    def running(self) -> bool:
        return self._session is not None and self._session.running

    @property
    def problem(self) -> str:
        return self._session.problem if self._session else ""


class _Session:
    """Everything that lives from one start() to the matching stop()."""

    def __init__(self, folders: list[str], inbox: _Inbox):
        self.problem = ""
        self._inbox = inbox
        self._stop = _StopSignal()
        self._lock = threading.Lock()
        self._listening = len(folders)
        self._ready = threading.Semaphore(0)
        self._threads = [
            threading.Thread(target=self._listen, args=(f,), name="watch", daemon=True)
            for f in folders
        ]
        self._reporter = threading.Thread(target=inbox.run, name="watch-report", daemon=True)

    @property
    def running(self) -> bool:
        return self._listening > 0 and not self._stop.is_set()

    def start(self) -> None:
        for thread in [*self._threads, self._reporter]:
            thread.start()
        deadline = time.monotonic() + 2  # a network folder may answer late; do not wait for it
        for _ in self._threads:
            self._ready.acquire(timeout=max(0.0, deadline - time.monotonic()))

    def stop(self) -> None:
        self._stop.set()
        self._inbox.close()
        deadline = time.monotonic() + 1
        for thread in [*self._threads, self._reporter]:
            if thread is not threading.current_thread():  # on_file itself may call stop()
                thread.join(max(0.0, deadline - time.monotonic()))

    def _listen(self, folder: str) -> None:
        listen = _listen_windows if paths.IS_WINDOWS else _listen_polling
        problem = ""
        try:
            listen(folder, self._inbox, self._stop, self._ready.release)
        except WatchError as exc:
            problem = str(exc)
        except Exception as exc:  # noqa: BLE001 - shown to the user, never swallowed
            problem = f'ClearScan stopped watching "{folder}": {exc}'
        with self._lock:
            self.problem = self.problem or problem
            self._listening -= 1
            if not self._listening:
                self._inbox.close()
        self._ready.release()


# --------------------------------------------------------------- finished files


@dataclass
class _Arrival:
    path: str
    is_new: bool  # created, or moved here; a folder is then searched for files
    due: float = 0.0  # when to look at it (again)
    seen: tuple | None = None  # what the file looked like last time
    unchanged_since: float = 0.0
    pause: float = 0.0


class _Inbox:
    """Holds paths until their files are finished, then reports each one."""

    def __init__(self, on_file: Callable[[str], None], settle: float):
        self._on_file = on_file
        self._settle = settle
        self._changed = threading.Condition()
        self._arrivals: dict[str, _Arrival] = {}
        self._rescans: dict[str, float] = {}
        self._reported: OrderedDict[str, tuple] = OrderedDict()
        self._closed = False

    def add(self, found: list[tuple[str, bool]]) -> None:
        """Takes (path, is_new) pairs. A path that is already waiting is not added twice."""
        with self._changed:
            for path, is_new in found:
                waiting = self._arrivals.setdefault(os.path.normcase(path), _Arrival(path, is_new))
                waiting.is_new |= is_new
            self._changed.notify()

    def rescan(self, folder: str, since: float) -> None:
        """Windows lost track of some changes: look for everything that changed since then."""
        with self._changed:
            self._rescans[folder] = since
            self._changed.notify()

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._changed.notify()

    def run(self) -> None:
        while not self._closed:
            with self._changed:
                if not self._closed and not self._rescans:
                    self._changed.wait(self._time_to_next())
                rescans, self._rescans = self._rescans, {}
                now = time.monotonic()
                due = [key for key, arrival in self._arrivals.items() if arrival.due <= now]
            for folder, since in rescans.items():
                self._add_files_in(folder, since)
            for key in due:
                if self._closed:
                    return
                # Taken out first: a change that comes in meanwhile then counts as a new arrival.
                with self._changed:
                    arrival = self._arrivals.pop(key)
                try:
                    must_wait = self._look(arrival)
                except OSError:  # gone again, or its folder cannot be read
                    continue
                if must_wait:
                    with self._changed:
                        newer = self._arrivals.get(key)
                        arrival.is_new |= newer is not None and newer.is_new
                        self._arrivals[key] = arrival

    def _time_to_next(self) -> float | None:
        if not self._arrivals:
            return None
        return max(TICK, min(a.due for a in self._arrivals.values()) - time.monotonic())

    def _look(self, arrival: _Arrival) -> bool:
        """One look at a path. True if it has to wait longer."""
        info = os.lstat(paths.io_path(arrival.path))
        if stat.S_ISDIR(info.st_mode):
            if arrival.is_new and not os.path.isjunction(paths.io_path(arrival.path)):
                self._add_files_in(arrival.path)
            return False
        if not stat.S_ISREG(info.st_mode):
            return False
        if arrival.path.lower().endswith(UNFINISHED):
            return False
        if getattr(info, "st_file_attributes", 0) & CLOUD_ONLY:
            return False  # opening it would download it
        now = time.monotonic()
        look = (info.st_size, info.st_mtime_ns, info.st_ino)
        if look != arrival.seen:
            arrival.seen, arrival.unchanged_since = look, now
            arrival.pause = self._settle
        elif self._reported.get(arrival.path) == look:
            return False
        elif _can_open(arrival.path, alone=now - arrival.unchanged_since < WRITER_PATIENCE):
            # An empty file had to wait too: Windows may not announce the first bytes written to
            # it before the program that writes them closes it.
            if info.st_size:
                self._report(arrival.path, look)
            return False
        else:
            arrival.pause = min(max(arrival.pause, TICK) * 1.5, LONGEST_PAUSE)
        arrival.due = now + arrival.pause
        return True

    def _report(self, path: str, look: tuple) -> None:
        self._reported[path] = look
        self._reported.move_to_end(path)
        if len(self._reported) > REMEMBER:
            self._reported.popitem(last=False)
        if self._closed:
            return
        try:
            self._on_file(path)
        except Exception:  # one failed check must not end the watching
            log.exception("on_file failed")

    def _add_files_in(self, folder: str, since: float | None = None) -> None:
        for path in _files_in(folder, since):
            if self._closed:
                return
            self.add([(path, True)])


def _files_in(folder: str, since: float | None = None) -> Iterator[str]:
    """Every file below a folder, or only what changed or arrived after `since`."""
    pending = [(folder, since)]
    while pending:
        folder, limit = pending.pop()
        try:
            with os.scandir(paths.io_path(folder)) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink() or entry.is_junction():
                            continue
                        path = os.path.join(folder, entry.name)
                        recent = limit is None or _changed_after(path, entry, limit)
                        if entry.is_dir(follow_symlinks=False):
                            # Files keep their dates when their folder is moved here, so
                            # everything in a recently changed folder counts as new.
                            pending.append((path, None if recent else limit))
                        elif recent:
                            yield path
                    except OSError:
                        continue
        except OSError:
            continue


def _changed_after(path: str, entry: os.DirEntry, since: float) -> bool:
    info = entry.stat(follow_symlinks=False)
    created = getattr(info, "st_birthtime", info.st_ctime)
    if max(info.st_mtime, created) >= since:
        return True
    return paths.IS_WINDOWS and _change_time(path) >= since


def _listen_polling(
    folder: str, inbox: _Inbox, stop: _StopSignal, ready: Callable[[], None]
) -> None:
    """For systems other than Windows: compare the folder with how it looked before."""

    def listing() -> dict[str, tuple]:
        if not os.path.isdir(folder):
            raise WatchError(_gone(folder))
        found = {}
        for path in _files_in(folder):
            try:
                info = os.lstat(path)
                found[path] = (info.st_size, info.st_mtime_ns, info.st_ino)
            except OSError:
                continue
        return found

    before = listing()
    ready()
    while not stop.wait(POLL):
        after = listing()
        inbox.add([(path, True) for path, look in after.items() if before.get(path) != look])
        before = after


def _gone(folder: str) -> str:
    return f'ClearScan is not watching "{folder}" because that folder cannot be found.'


# --------------------------------------------------------------------- Windows

GENERIC_READ = 0x80000000
FILE_LIST_DIRECTORY = 0x0001
FILE_READ_ATTRIBUTES = 0x0080
SHARE_READ, SHARE_WRITE, SHARE_DELETE = 1, 2, 4
SHARE_ALL = SHARE_READ | SHARE_WRITE | SHARE_DELETE
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000  # needed to open a folder
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_OPEN_NO_RECALL = 0x00100000  # never download a cloud file

# File names, folder names, sizes and write times. Attributes are left out on purpose.
CHANGES = 0x0001 | 0x0002 | 0x0008 | 0x0010
ACTION_ADDED, ACTION_MODIFIED, ACTION_RENAMED_TO = 1, 3, 5

ERROR_ACCESS_DENIED = 5
ERROR_NOTIFY_ENUM_DIR = 1022
WAIT_OBJECT_0, WAIT_TIMEOUT, WAIT_FAILED = 0, 258, 0xFFFFFFFF
BUFFER = 64 * 1024  # the most that network folders accept
EPOCH_1601 = 11_644_473_600  # seconds from 1601, where Windows starts counting, to 1970


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]


class _BasicInfo(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", ctypes.c_uint32),
    ]


def _load_kernel32():
    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, dword, flag, pointer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_void_p
    for name, result, *arguments in (
        ("CreateFileW", handle, ctypes.c_wchar_p, dword, dword, pointer, dword, dword, handle),
        ("CreateEventW", handle, pointer, flag, flag, ctypes.c_wchar_p),
        ("SetEvent", flag, handle),
        ("CloseHandle", flag, handle),
        ("CancelIoEx", flag, handle, pointer),
        ("GetLongPathNameW", dword, ctypes.c_wchar_p, ctypes.c_wchar_p, dword),
        ("GetOverlappedResult", flag, handle, pointer, pointer, flag),
        ("WaitForMultipleObjects", dword, dword, pointer, flag, dword),
        ("GetFileInformationByHandleEx", flag, handle, ctypes.c_int, pointer, dword),
        (
            "ReadDirectoryChangesW",
            flag, handle, pointer, dword, flag, dword, pointer, pointer, pointer,
        ),
    ):  # fmt: skip
        function = getattr(dll, name)
        function.restype, function.argtypes = result, arguments
    return dll


_kernel32 = _load_kernel32() if paths.IS_WINDOWS else None


class _Handle:
    """A Windows handle that is closed when nothing refers to it any more."""

    def __init__(self, value: int | None):
        if value in (None, ctypes.c_void_p(-1).value):
            self.value = None
            raise ctypes.WinError(ctypes.get_last_error())
        self.value = value

    def close(self) -> None:
        if self.value is not None:
            _kernel32.CloseHandle(self.value)
            self.value = None

    __del__ = close

    def __enter__(self) -> _Handle:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def _open(path: str, access: int, share: int, flags: int) -> _Handle:
    return _Handle(
        _kernel32.CreateFileW(paths.io_path(path), access, share, None, OPEN_EXISTING, flags, None)
    )


def _new_event() -> _Handle:
    return _Handle(_kernel32.CreateEventW(None, True, False, None))


class _StopSignal(threading.Event):
    """An event that Python code and Windows can both wait for."""

    def __init__(self) -> None:
        super().__init__()
        self.handle = _new_event() if paths.IS_WINDOWS else None

    def set(self) -> None:
        super().set()
        if self.handle:
            _kernel32.SetEvent(self.handle.value)


def _can_open(path: str, alone: bool) -> bool:
    """Whether the file can be read; with `alone`, also that no program has it open for writing."""
    try:
        if paths.IS_WINDOWS:
            share = SHARE_READ | SHARE_DELETE | (0 if alone else SHARE_WRITE)
            _open(path, GENERIC_READ, share, FILE_FLAG_OPEN_NO_RECALL).close()
        else:
            open(path, "rb").close()
        return True
    except OSError:
        return False


def _change_time(path: str) -> float:
    """When a file was last written, renamed or moved. Python does not offer this on Windows."""
    info = _BasicInfo()
    flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL
    with _open(path, FILE_READ_ATTRIBUTES, SHARE_ALL, flags) as handle:
        if not _kernel32.GetFileInformationByHandleEx(
            handle.value, 0, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
    return info.ChangeTime / 10_000_000 - EPOCH_1601


class _ChangeReader:
    """Receives the changes below one folder from Windows."""

    def __init__(self, folder: str):
        flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED
        self._folder = folder
        self._directory = _open(folder, FILE_LIST_DIRECTORY, SHARE_ALL, flags)
        self.arrived = _new_event()
        self._request = _Overlapped(hEvent=self.arrived.value)
        self._buffer = (ctypes.c_uint32 * (BUFFER // 4))()  # must be aligned to 4 bytes
        self._asked = False

    def ask(self) -> bool:
        """Asks for the next changes. False if Windows lost track of earlier ones."""
        complete = True
        while not _kernel32.ReadDirectoryChangesW(
            self._directory.value, self._buffer, BUFFER, True, CHANGES,
            None, ctypes.byref(self._request), None,
        ):  # fmt: skip
            error = ctypes.get_last_error()
            if error != ERROR_NOTIFY_ENUM_DIR:
                raise _listen_error(self._folder, error)
            complete = False
        self._asked = True
        return complete

    def take(self, wait: bool = False) -> bytes:
        """What arrived. Nothing means that there were too many changes to list."""
        size = ctypes.c_uint32()
        done = _kernel32.GetOverlappedResult(
            self._directory.value, ctypes.byref(self._request), ctypes.byref(size), wait
        )
        error = ctypes.get_last_error()
        self._asked = False
        if done:
            return bytes(memoryview(self._buffer).cast("B")[: size.value])
        if error == ERROR_NOTIFY_ENUM_DIR:
            return b""
        raise _listen_error(self._folder, error)

    def close(self) -> None:
        if self._asked:
            # Windows may write into the buffer until the request has ended, so wait for that.
            _kernel32.CancelIoEx(self._directory.value, ctypes.byref(self._request))
            try:
                self.take(wait=True)
            except (OSError, WatchError):
                pass  # "cancelled" is the expected answer
        self._directory.close()
        self.arrived.close()


def _listen_windows(
    folder: str, inbox: _Inbox, stop: _StopSignal, ready: Callable[[], None]
) -> None:
    since = time.time() - CLOCK_MARGIN
    if not os.path.isdir(folder):
        raise WatchError(_gone(folder))
    try:
        identity = os.stat(folder)
        reader = _ChangeReader(folder)
    except OSError as exc:
        raise WatchError(f'ClearScan cannot watch "{folder}": {exc.strerror}') from exc
    try:
        signals = (ctypes.c_void_p * 2)(stop.handle.value, reader.arrived.value)
        reader.ask()
        ready()
        while True:
            signal = _kernel32.WaitForMultipleObjects(2, signals, False, int(FOLDER_CHECK * 1000))
            if signal == WAIT_OBJECT_0:
                return
            if signal == WAIT_TIMEOUT:
                # Windows does not say so when the folder itself is moved away.
                _check_still_there(folder, identity)
                continue
            if signal == WAIT_FAILED:
                raise ctypes.WinError(ctypes.get_last_error())
            changes = reader.take()
            complete = reader.ask()  # first listen again, then take the time to read what came
            if changes:
                inbox.add(_read_changes(folder, changes))
            if not changes or not complete:
                inbox.rescan(folder, since)
    finally:
        reader.close()


def _listen_error(folder: str, error: int) -> Exception:
    if error == ERROR_ACCESS_DENIED or not os.path.isdir(folder):
        return WatchError(_gone(folder))  # what Windows answers once the folder is deleted
    return ctypes.WinError(error)


def _check_still_there(folder: str, identity: os.stat_result) -> None:
    try:
        if os.path.samestat(os.stat(folder), identity):
            return
    except OSError:
        pass
    raise WatchError(_gone(folder))


def _long_name(path: str) -> str:
    """A program that uses a name like INVOIC~1.EXE makes Windows announce that one."""
    buffer = ctypes.create_unicode_buffer(1024)
    length = _kernel32.GetLongPathNameW(path, buffer, len(buffer))
    return buffer.value if 0 < length < len(buffer) else path


def _read_changes(folder: str, data: bytes) -> list[tuple[str, bool]]:
    """Turns FILE_NOTIFY_INFORMATION records into (path, is_new). Removed files are left out."""
    found = []
    position = 0
    while True:
        step, action, length = struct.unpack_from("<III", data, position)
        if action in (ACTION_ADDED, ACTION_MODIFIED, ACTION_RENAMED_TO):
            name = data[position + 12 : position + 12 + length].decode("utf-16-le", "surrogatepass")
            path = os.path.join(folder, name)
            found.append((_long_name(path) if "~" in name else path, action != ACTION_MODIFIED))
        if not step:
            return found
        position += step
