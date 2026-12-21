"""What a malicious file leaves behind: programs that are still running and startup entries.

find() only looks. The user sees what it returns and decides; stop() and remove() then act on
exactly that, and only if it has not changed in the meantime.

When a startup entry may be removed: only if it starts nothing but the files that are being
removed. A host such as cmd or rundll32 in the same command does not count, since it merely
opens them. If the command names any other existing file or a network path, or if any of a
task's actions does something else, the entry is listed with a reason and left alone.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import ntpath
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable, Iterator
from ctypes import wintypes
from dataclasses import dataclass
from functools import lru_cache
from itertools import chain
from xml.etree import ElementTree

from . import inventory, paths, system_files
from .inventory import MACHINE, USER, VIEWS, Entry
from .quarantine import ActionError, _explain, _remove

if paths.IS_WINDOWS:
    import winreg


@dataclass(frozen=True)
class Program:
    pid: int
    path: str
    started: int  # creation time, because Windows gives process numbers out again


@dataclass(frozen=True)
class Startup:
    kind: str  # "registry", "shortcut", "task", or "other" for what ClearScan does not change
    where: str  # plain English, for the user
    command: str  # what would be started
    place: tuple[str, ...]  # how to find it again; only this module looks inside
    why_not: str = ""  # why ClearScan cannot or will not remove it; "" if it can


@dataclass(frozen=True)
class Traces:
    programs: tuple[Program, ...] = ()
    startups: tuple[Startup, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.programs or self.startups)


class GivenUp(ActionError):
    """An entry that can never be put back, not even by an administrator."""


class TryAgain(ActionError):
    """Nothing is wrong with the entry; Windows did not answer in time."""


def is_admin() -> bool:
    return paths.IS_WINDOWS and bool(ctypes.windll.shell32.IsUserAnAdmin())


LIMIT = 1024 * 1024  # of a shortcut, a command or a task; real ones are far smaller

RISKY = (
    "ClearScan does not change this kind of entry, because a mistake could stop Windows from "
    "starting or keep you from signing in."
)
SHARED = "This entry also uses something that is not being removed, so ClearScan leaves it alone."
SEVERAL = "This task also does something else, so ClearScan leaves it alone."
OF_WINDOWS = "This entry starts a part of Windows, so ClearScan leaves it alone."
CHANGED = "This entry has changed since ClearScan looked, so it was left alone. Please scan again."
DENIED = "Windows denied access. Start ClearScan as administrator and try again."
UNSAVED = "ClearScan could not save what it needs to undo this, so nothing was changed."
NO_UNDO = "This entry is too unusual to be put back later, so ClearScan leaves it alone."
DAMAGED = "The saved startup entry is damaged, so it was not put back."
TAKEN = "There is a different entry with the same name now, so the old one was not put back."
TASKS_SILENT = "The Windows Task Scheduler did not answer. Try again later."
WINDOWS_ONLY = "This is only possible on Windows."


def find(files: Iterable[str]) -> dict[str, Traces]:
    """Traces of these files, by the path as given. Files without any are left out."""
    wanted: dict[str, list[str]] = {}
    for file in dict.fromkeys(files):
        try:
            names = {paths.norm(file), paths.norm(inventory.real_path(file))}
        except (OSError, ValueError):
            continue
        for name in names:
            wanted.setdefault(name, []).append(file)
    if not wanted or not paths.IS_WINDOWS:
        return {}

    @lru_cache(maxsize=None)
    def given(path: str) -> tuple[str, ...]:
        """Which of the files this path leads to."""
        try:
            names = (paths.norm(path), paths.norm(inventory.real_path(path)))
        except (OSError, ValueError):
            return ()
        return tuple(dict.fromkeys(f for name in names for f in wanted.get(name, ())))

    programs: dict[str, list[Program]] = {}
    for program in inventory._until_error(lambda: _programs(given)):
        for file in given(program.path):
            programs.setdefault(file, []).append(program)
    startups: dict[str, list[Startup]] = {}
    for found, startup in inventory._until_error(lambda: _startups(given, wanted)):
        for file in found:
            if startup not in startups.setdefault(file, []):
                startups[file].append(startup)
    return {
        file: Traces(tuple(programs.get(file, ())), tuple(startups.get(file, ())))
        for file in {**programs, **startups}
    }


def stop(program: Program) -> None:
    """End a program. Raises quarantine.ActionError. One that has ended already is fine."""
    if not paths.IS_WINDOWS:
        raise ActionError(WINDOWS_ONLY)
    if program.pid in (0, 4):
        raise ActionError("This is Windows itself, so ClearScan will not stop it.")
    # The packaged .exe runs twice: the outer one unpacks ClearScan and starts the inner one.
    if program.pid in (os.getpid(), os.getppid()) or _is_own(program.path):
        raise ActionError("This is ClearScan itself, so it was not stopped.")
    denied = (
        "Windows did not allow ClearScan to stop this program. Start ClearScan as administrator "
        "and try again."
    )
    handle, error = _open(program.pid, QUERY | TERMINATE | SYNCHRONIZE)
    if not handle:
        if error == NO_SUCH_PROCESS or _is_other(program):
            return
        raise ActionError(denied)
    try:
        # From here on the handle stands for one process, even if its number is given out again.
        if _wait(handle, 0):
            return
        created, _ = _times(handle)
        if not created or not program.started:
            raise ActionError(denied)
        if created != program.started:
            return  # the program has ended, and another one got its number
        path = _image(handle)
        if not path or paths.norm(path) != paths.norm(program.path):
            raise ActionError("This program has changed since ClearScan looked. Please scan again.")
        if _is_own(path):
            raise ActionError("This is ClearScan itself, so it was not stopped.")
        if _is_critical(handle) or system_files.is_part_of_windows(path):
            raise ActionError(
                "This program is part of Windows. ClearScan will not stop it, because Windows "
                "could crash."
            )
        if not _terminate(handle) and not _wait(handle, 1000):
            raise ActionError(denied)
        if not _wait(handle, STOP_WAIT):
            raise ActionError(
                "The program did not end in time. Restart the computer and scan again."
            )
    finally:
        _close(handle)


def remove(startup: Startup, save: Callable[[dict], None]) -> None:
    """Remove a startup entry. save() gets what put_back() needs (plain JSON) before anything is
    changed; if it fails, nothing is. Raises quarantine.ActionError."""
    if not paths.IS_WINDOWS:
        raise ActionError(WINDOWS_ONLY)
    if startup.why_not:
        raise ActionError(startup.why_not)
    if startup.kind == "registry":
        _remove_value(startup.place, save)
    elif startup.kind == "shortcut":
        _remove_shortcut(startup.place, save)
    elif startup.kind == "task":
        _remove_task(startup.place, save)
    else:
        raise ActionError(RISKY)


def put_back(record: dict, file: str) -> str:
    """Undo remove() for the restored file. Returns the entry in plain English. Never overwrites
    a newer entry. Raises quarantine.ActionError."""
    if not paths.IS_WINDOWS:
        raise ActionError(WINDOWS_ONLY)
    where = _check(record)
    if not _names(record, file):
        raise GivenUp(DAMAGED)
    if record["kind"] == "registry":
        _restore_value(record)
    elif record["kind"] == "shortcut":
        _restore_shortcut(record)
    else:
        _restore_task(record)
    return where


# --------------------------------------------------------------- startup entries

# System files that only open another file, or that commands use to wait a moment.
HELPERS = re.compile(
    r"(shell32|shdocvw|url|ieframe|mshtml|advpack|ieadvpack|zipfldr|setupapi|syssetup|pcwutl"
    r"|scrobj)\.dll|(ping|timeout)\.exe",
    re.IGNORECASE,
)
# Commands of cmd itself. Unix tools bring files with these names, which cmd never looks at.
BUILT_IN = re.compile(r"start|call|echo|exit|set|cd|if|rem|title|pushd|popd", re.IGNORECASE)
NETWORK = re.compile(r"(?<![\w\\:/.])\\\\(?![?.\\])")  # \\server\share, but not C:\\folder


def _startups(
    given: Callable[[str], tuple[str, ...]], wanted: Iterable[str]
) -> Iterator[tuple[list[str], Startup]]:
    """Every startup entry that uses one of the files, together with those files."""
    env = inventory.environment()
    # The files may be gone already, for example because another antivirus was faster.
    files_of = inventory.file_finder(lambda p: paths.norm(p) in wanted or inventory._is_file(p))
    sources = (inventory.startup_entries(), inventory._until_error(inventory.internet_shortcuts))
    groups: dict[object, list[tuple[Entry, list[str]]]] = {}
    for number, entry in enumerate(chain(*sources)):
        # A task has one entry per action; all others stand for themselves.
        key = entry.place if entry.place[:1] == ("task",) else number
        groups.setdefault(key, []).append((entry, files_of(entry)))
    for group in groups.values():
        bad = [path for _, used in group for path in used if given(path)]
        if not bad:
            continue
        try:
            startup = _startup(group, bad, env)
        except Exception:  # noqa: BLE001, S112 - one odd entry must not hide the others
            continue
        if startup:
            yield list(dict.fromkeys(f for path in bad for f in given(path))), startup


def _startup(
    group: list[tuple[Entry, list[str]]], bad: list[str], env: dict[str, str]
) -> Startup | None:
    entry = group[0][0]
    kind, *place = entry.place or ("other",)
    command = paths.shown("; ".join(dict.fromkeys(e.command.strip() for e, _ in group)))
    if kind == "file":
        if not os.path.islink(place[0]):
            return None  # the bad file itself, which is dealt with as a file
        kind = "other"
    if kind == "other":
        return Startup("other", paths.shown(entry.where), command, (), RISKY)
    if kind == "registry":
        hive, view, key, name = place
        if _is_shared_key(hive, key):
            view = str(VIEWS[0])  # so that the second view gives the same result, not another one
        value = _read_value(hive, int(view), key, name)
        if not value or value[0].lstrip("!*") != entry.command:
            return None  # changed this very moment
        place = [hive, view, key, name, str(value[1]), value[0]]
        where = _describe_value(key, name)
    elif kind == "shortcut":
        where = _describe_shortcut(place[0])
    else:
        where = _describe_task(place[0])

    why_not = ""
    all_bad = all(set(used).intersection(bad) for _, used in group)
    if any(system_files.is_part_of_windows(path) for path in dict.fromkeys(bad)):
        why_not = OF_WINDOWS
    elif kind == "task" and (len(group) != int(place[1]) or not all_bad):
        why_not = SEVERAL
    elif any(_is_shared(e, used, bad, env) for e, used in group):
        why_not = SHARED
    return Startup(kind, where, command, tuple(place), why_not)


def _is_shared(entry: Entry, used: list[str], bad: list[str], env: dict[str, str]) -> bool:
    for path in used:
        name = ntpath.basename(path)
        if path in bad or inventory.HOSTS.fullmatch(name) or BUILT_IN.fullmatch(name):
            continue
        if not (HELPERS.fullmatch(name) and paths.in_system_dir(path)):
            return True
    # The bad program itself gets its arguments to itself. A host may well open two things, and
    # files on other computers are never looked up, so they do not show in the list above.
    if used[0] in bad and not inventory.HOSTS.fullmatch(ntpath.basename(used[0])):
        return False
    return bool(NETWORK.search(inventory._expand(entry.command, env)))


def _save(save: Callable[[dict], None], record: dict) -> None:
    try:
        _check(record)
    except ActionError:
        raise ActionError(NO_UNDO) from None
    try:
        save(record)
    except ActionError:
        raise
    except Exception as exc:
        raise ActionError(UNSAVED) from exc


def _check(record: object) -> str:
    """Records come from a file that anyone could have changed, so they must not be able to
    write anywhere but where startup entries are. Returns the entry in plain English."""
    if isinstance(record, dict):
        check = {"registry": _check_value, "shortcut": _check_shortcut, "task": _check_task}
        kind = record.get("kind")
        if isinstance(kind, str) and kind in check:
            return check[kind](record)
    raise GivenUp(DAMAGED)


def _names(record: dict, file: str) -> bool:
    """Whether the entry starts this file. Records lie in a folder that other programs can write
    to, so one must not be able to add something unrelated to startup when a file is restored."""
    name = ntpath.basename(file).lower()
    if record["kind"] == "shortcut":
        data = _content(record)
        texts = [data.decode("utf-16-le", "replace"), data.decode("latin-1")]
    else:
        texts = [record["data"] if record["kind"] == "registry" else record["xml"]]
    return bool(name) and any(name in text.lower() for text in texts)


def _text(record: dict, name: str, limit: int) -> str:
    text = record.get(name)
    if not isinstance(text, str) or len(text) > limit or "\0" in text:
        raise GivenUp(DAMAGED)
    return text


def _refused(exc: OSError) -> ActionError:
    if isinstance(exc, PermissionError):
        return ActionError(DENIED)
    return ActionError(f"Windows could not change this entry ({exc.strerror or exc}).")


# --------------------------------------------------------------------- registry


def _describe_value(key: str, name: str) -> str:
    shown = f"\u201c{paths.shown(name)}\u201d" if name else "without a name"
    return f"Starts with Windows (registry: {key.rpartition('\\')[2]}, {shown})"


def _read_value(hive: str, view: int, key: str, name: str) -> tuple[object, int] | None:
    """Data and type, or None if there is no such value."""
    try:
        with inventory.open_key(hive, key, view) as handle:
            return winreg.QueryValueEx(handle, name)
    except FileNotFoundError:
        return None


def _is_shared_key(hive: str, key: str) -> bool:
    """Whether the 64-bit and the 32-bit view show the same key. Always so for the user's keys;
    for the others it differs from key to key, so ask what each one is really called."""
    if hive == USER:
        return True
    ask = ctypes.WinDLL("ntdll").NtQueryKey
    ask.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p,
    ]  # fmt: skip
    ask.restype = ctypes.c_long
    names = []
    for view in VIEWS:
        text, used = ctypes.create_string_buffer(2048), wintypes.ULONG()
        try:
            with inventory.open_key(hive, key, view) as handle:
                name_only = 3  # KeyNameInformation
                if ask(int(handle), name_only, text, len(text), ctypes.byref(used)):
                    return False
        except OSError:
            return False
        names.append(text.raw[: used.value])
    return names[0] == names[1]


def _remove_value(place: tuple[str, ...], save: Callable[[dict], None]) -> None:
    hive, view, key, name, kind, data = place
    wanted = (data, int(kind))
    try:
        now = _read_value(hive, int(view), key, name)
        if now is None:
            return
        if now != wanted:
            raise ActionError(CHANGED)
        # Opened for writing first, so that nothing is saved if Windows does not allow it.
        access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
        with inventory.open_key(hive, key, int(view), access) as handle:
            _save(
                save,
                {
                    "kind": "registry",
                    "hive": hive,
                    "view": int(view),
                    "key": key,
                    "name": name,
                    "type": int(kind),
                    "data": data,
                },
            )
            if winreg.QueryValueEx(handle, name) != wanted:
                raise ActionError(CHANGED)
            winreg.DeleteValue(handle, name)
    except FileNotFoundError:
        return  # gone in the meantime
    except OSError as exc:
        raise _refused(exc) from exc


def _check_value(record: dict) -> str:
    view, kind = record.get("view"), record.get("type")
    if (
        record.get("hive") not in (USER, MACHINE)
        or record.get("key") not in inventory.RUN_KEYS
        or type(view) is not int
        or view not in VIEWS
        or type(kind) is not int
        or kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ)
    ):
        raise GivenUp(DAMAGED)
    _text(record, "data", LIMIT)
    return _describe_value(record["key"], _text(record, "name", 16383))  # Windows' own limit


def _restore_value(record: dict) -> None:
    hive, key, view, name = (record[n] for n in ("hive", "key", "view", "name"))
    wanted = (record["data"], record["type"])
    try:
        now = _read_value(hive, view, key, name)
        if now == wanted:
            return
        if now is not None:
            raise GivenUp(TAKEN)
        with inventory.open_key(hive, key, view, winreg.KEY_SET_VALUE, create=True) as handle:
            winreg.SetValueEx(handle, name, 0, record["type"], record["data"])
    except OSError as exc:
        raise _refused(exc) from exc


# -------------------------------------------------------------- startup folders

SHORTCUT = re.compile(r"[^\\/:*?\"<>|\x00-\x1f]+\.(lnk|url)", re.IGNORECASE)


def _describe_shortcut(path: str) -> str:
    return f"{inventory.IN_STARTUP_FOLDER}: {paths.shown(os.path.basename(path))}"


def _read_shortcut(path: str) -> bytes | None:
    if os.path.islink(paths.io_path(path)):
        raise ActionError(CHANGED)
    try:
        with open(paths.io_path(path), "rb") as file:
            return file.read(LIMIT + 1)
    except FileNotFoundError:
        return None


def _remove_shortcut(place: tuple[str, ...], save: Callable[[dict], None]) -> None:
    path, digest = place
    try:
        data = _read_shortcut(path)
        if data is None:
            return
        if hashlib.sha256(data).hexdigest() != digest:
            raise ActionError(CHANGED)
        content = base64.b64encode(data).decode("ascii")
        _save(save, {"kind": "shortcut", "path": path, "content": content})
        if _read_shortcut(path) != data:
            raise ActionError(CHANGED)
        _remove(path)
    except OSError as exc:
        raise ActionError(_explain(exc)) from exc


def _check_shortcut(record: dict) -> str:
    path = _text(record, "path", 32000)
    folder, name = os.path.split(path)
    # absolute() would tidy up "..", so a path that stays the same has no such tricks in it.
    if (
        not SHORTCUT.fullmatch(name)
        or paths.absolute(path) != path
        or paths.norm(folder) not in map(paths.norm, inventory.startup_dirs())
    ):
        raise GivenUp(DAMAGED)
    _content(record)
    return _describe_shortcut(path)


def _content(record: dict) -> bytes:
    try:
        data = base64.b64decode(_text(record, "content", LIMIT // 3 * 4 + 4), validate=True)
    except (binascii.Error, ValueError):
        raise GivenUp(DAMAGED) from None
    if len(data) > LIMIT:
        raise GivenUp(DAMAGED)
    return data


def _restore_shortcut(record: dict) -> None:
    path, data = record["path"], _content(record)
    target = paths.io_path(path)
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        try:
            file = open(target, "xb")  # noqa: SIM115 - fails if there is a file already
        except FileExistsError:
            if _read_shortcut(path) == data:
                return
            raise GivenUp(TAKEN) from None
        try:
            with file:
                file.write(data)
        except OSError:
            os.remove(target)  # no half shortcuts
            raise
    except OSError as exc:
        raise ActionError(_explain(exc)) from exc


# -------------------------------------------------------------- scheduled tasks

TASK_TIMEOUT = 30  # seconds
TASK_NAME = re.compile(r"(\\[^\\/:*?\"<>|\x00-\x1f]+)+")
TASK_ROOT = "{http://schemas.microsoft.com/windows/2004/02/mit/task}Task"


def _describe_task(name: str) -> str:
    return f"Scheduled task {paths.shown(name.rpartition('\\')[2])}"


def _schtasks(*arguments: str) -> bool:
    """Whether schtasks did what it was asked."""
    try:
        result = subprocess.run(
            [inventory.system_program("schtasks.exe"), *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TASK_TIMEOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise TryAgain(TASKS_SILENT) from exc
    return result.returncode == 0


def _task_exists(name: str) -> bool:
    return _schtasks("/Query", "/TN", name)


def _definitions(name: str) -> list[str]:
    """The XML of the task with this name. Read from the whole list, like find() does, because
    only then is it certain to be letter for letter the same."""
    try:
        tasks = inventory.task_definitions(inventory.exact_task_list())
    except (subprocess.SubprocessError, OSError) as exc:
        raise TryAgain(TASKS_SILENT) from exc
    if not tasks:
        raise TryAgain(TASKS_SILENT)
    return [xml for other, xml in tasks if other.lower() == name.lower()]


def _remove_task(place: tuple[str, ...], save: Callable[[dict], None]) -> None:
    name, _, digest = place
    found = _definitions(name)
    if not found and not _task_exists(name):
        return
    if len(found) != 1 or inventory.task_digest(found[0]) != digest:
        raise ActionError(CHANGED)
    if re.search(r"<LogonType>\s*(Password|InteractiveTokenOrPassword)\s*<", found[0]):
        raise ActionError(  # Windows keeps the password apart, and would not give it back
            "This task runs with a stored password, so it could not be put back later. ClearScan "
            "leaves it alone."
        )
    _save(save, {"kind": "task", "name": name, "xml": found[0]})
    if not _schtasks("/Delete", "/TN", name, "/F") and _task_exists(name):
        raise ActionError(
            "Windows did not allow ClearScan to remove this scheduled task. Start ClearScan as "
            "administrator and try again."
        )


def _check_task(record: dict) -> str:
    name, xml = _text(record, "name", 260), _text(record, "xml", LIMIT)
    if not TASK_NAME.fullmatch(name) or any(not p.strip(" .") for p in name[1:].split("\\")):
        raise GivenUp(DAMAGED)
    # It must begin with the task itself: then XML allows no document type in it, which is the
    # only thing that could pull in other files or blow up in memory.
    try:
        root = ElementTree.fromstring(xml) if xml.startswith("<Task") else None
    except (ElementTree.ParseError, ValueError):
        root = None
    if root is None or root.tag != TASK_ROOT or root.find("{*}Actions/*") is None:
        raise GivenUp(DAMAGED)
    return _describe_task(name)


def _restore_task(record: dict) -> None:
    """Windows keeps some things apart from the definition, and they do not come back: a stored
    password (such a task is refused below), who may change the task, and when it last ran."""
    name, xml = record["name"], record["xml"]
    found = _definitions(name)
    if found == [xml]:
        return
    if found or _task_exists(name):
        raise GivenUp(TAKEN)
    try:
        handle, file = tempfile.mkstemp(prefix="clearscan-", suffix=".xml")
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(f'<?xml version="1.0" encoding="UTF-16"?>\n{xml}'.encode("utf-16"))
            # Without /F, so that a task made this very moment is not overwritten either.
            done = _schtasks("/Create", "/TN", name, "/XML", file)
        finally:
            os.unlink(file)
    except OSError as exc:
        raise ActionError(_explain(exc)) from exc
    if not done:
        raise ActionError(
            "Windows did not accept this scheduled task. Start ClearScan as administrator and try "
            "again. A task that needs a stored password cannot be put back."
        )


# ------------------------------------------------------------- running programs

QUERY, TERMINATE, SYNCHRONIZE = 0x1000, 0x0001, 0x00100000  # rights to a process
NO_SUCH_PROCESS = 87
STOP_WAIT = 5000  # milliseconds


@lru_cache(maxsize=1)
def _kernel32():
    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, flag, number = wintypes.HANDLE, wintypes.BOOL, wintypes.DWORD
    time = ctypes.POINTER(wintypes.FILETIME)
    for name, result, *arguments in (
        ("OpenProcess", handle, number, flag, number),
        ("CloseHandle", flag, handle),
        ("GetProcessTimes", flag, handle, time, time, time, time),
        ("IsProcessCritical", flag, handle, ctypes.POINTER(flag)),
        ("TerminateProcess", flag, handle, wintypes.UINT),
        ("WaitForSingleObject", number, handle, number),
        (
            "QueryFullProcessImageNameW", flag, handle, number, wintypes.LPWSTR,
            ctypes.POINTER(number),
        ),
    ):  # fmt: skip
        function = getattr(dll, name)
        function.restype, function.argtypes = result, arguments
    return dll


def _open(pid: int, access: int) -> tuple[int, int]:
    """A handle, or 0 and the reason."""
    handle = _kernel32().OpenProcess(access, False, pid)
    return (handle, 0) if handle else (0, ctypes.get_last_error())


def _close(handle: int) -> None:
    _kernel32().CloseHandle(handle)


def _times(handle: int) -> tuple[int, int]:
    """When the process began and ended, in Windows' own count; 0 for unknown or not yet."""
    times = [wintypes.FILETIME() for _ in range(4)]
    if not _kernel32().GetProcessTimes(handle, *map(ctypes.byref, times)):
        return 0, 0
    began, ended = (t.dwHighDateTime << 32 | t.dwLowDateTime for t in times[:2])
    return began, ended


def _image(handle: int) -> str:
    text = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(text))
    done = _kernel32().QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size))
    return text.value if done else ""


def _is_critical(handle: int) -> bool:
    """Windows crashes when a critical process ends. If in doubt, it is one."""
    critical = wintypes.BOOL(True)
    done = _kernel32().IsProcessCritical(handle, ctypes.byref(critical))
    return not done or bool(critical)


def _wait(handle: int, milliseconds: int) -> bool:
    """Whether the process has ended by then."""
    return _kernel32().WaitForSingleObject(handle, milliseconds) == 0


def _terminate(handle: int) -> bool:
    return bool(_kernel32().TerminateProcess(handle, 1))


def _is_own(path: str) -> bool:
    # Only the packaged program has an .exe of its own; python.exe may run anything.
    return bool(getattr(sys, "frozen", False)) and paths.norm(path) == paths.norm(sys.executable)


def _is_other(program: Program) -> bool:
    """Whether the process number now belongs to another program."""
    handle, error = _open(program.pid, QUERY)
    if not handle:
        return error == NO_SUCH_PROCESS
    try:
        created, ended = _times(handle)
    finally:
        _close(handle)
    return bool(ended) or bool(created and program.started and created != program.started)


def _programs(given: Callable[[str], tuple[str, ...]]) -> Iterator[Program]:
    devices = inventory._devices()
    for pid in inventory._process_ids():
        # Windows tells the file name even of programs it does not let us open.
        path = inventory._image_path(pid) or inventory._protected_image_path(pid, devices)
        if not path or not given(path):
            continue
        handle, _ = _open(pid, QUERY)
        if not handle:
            yield Program(pid, path, 0)  # stop() will ask for administrator rights
            continue
        try:
            (created, ended), image = _times(handle), _image(handle)
        finally:
            _close(handle)
        if not ended and image and given(image):
            yield Program(pid, image, created)
