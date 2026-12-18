"""Remembers files that were checked and found clean, so the next scan can skip them.

What is protected: a file that was changed, replaced or renamed is checked again, even if its size
and every timestamp were put back. Any program may set timestamps, including the hidden
ChangeTime, so a fingerprint also holds the file's number in the change journal of the drive,
which Windows raises on each change and which ordinary programs cannot set. Files without such a
number (FAT, exFAT, network folders, drives without a journal) are never remembered. Everything is
checked again after MAX_AGE_DAYS, or as soon as the rules, the hash list or the app change.

What is not protected: someone who can write to ClearScan_Data can add entries here, just as they
could edit the whitelist. Nor is a program running as administrator, or a drive that was changed
outside Windows. A program that keeps a file open for writing can delay the journal entry until it
closes the file; the file is checked again after that.
"""

from __future__ import annotations

import ctypes
import os
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass
from hashlib import blake2b
from pathlib import Path

from . import paths

if paths.IS_WINDOWS:
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _file_info = _kernel32.GetFileInformationByHandleEx
    _file_info.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _file_info.restype = wintypes.BOOL
    _io_control = _kernel32.DeviceIoControl
    _io_control.argtypes = [
        wintypes.HANDLE, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]  # fmt: skip
    _io_control.restype = wintypes.BOOL

MAX_AGE_DAYS = 30  # older entries are dropped, so the file is read again
BATCH = 500  # entries written at once
LAYOUT = 1  # raise when the table changes; older files are then replaced

# Windows names: FILE_INFO_BY_HANDLE_CLASS values and one file system request
_BASIC_INFO, _STANDARD_INFO, _REMOTE_INFO, _ID_INFO = 0, 1, 13, 18
_READ_FILE_USN_DATA = 0x000900EB
_USN_VERSIONS = struct.pack("<HH", 2, 3)  # record versions understood by _journal_number
_USN_OFFSET = {2: 24, 3: 40}


# ------------------------------------------------------------------ fingerprints


@dataclass(frozen=True)
class Fingerprint:
    """Identifies one state of one file. Compare only; the fields have no other use."""

    volume: int
    file_id: bytes
    size: int
    written: int
    changed: int
    journal: int


def _query(handle: int, kind: int, size: int) -> bytes | None:
    buffer = ctypes.create_string_buffer(size)
    return buffer.raw if _file_info(handle, kind, buffer, size) else None


def _journal_number(handle: int) -> int:
    """The file's latest entry in the NTFS/ReFS change journal, or 0 if there is none."""
    buffer = ctypes.create_string_buffer(1024)
    used = wintypes.DWORD()
    if not _io_control(
        handle, _READ_FILE_USN_DATA, _USN_VERSIONS, len(_USN_VERSIONS),
        buffer, len(buffer), ctypes.byref(used), None,
    ):  # fmt: skip
        return 0
    offset = _USN_OFFSET.get(struct.unpack_from("<H", buffer, 4)[0])
    if offset is None or used.value < offset + 8:
        return 0
    return struct.unpack_from("<q", buffer, offset)[0]


def fingerprint(file) -> Fingerprint | None:
    """Fingerprint of an open binary file, or None if it must not be cached.

    Take it before reading: if the file changes during the check, the stored fingerprint is then
    already out of date and the file is checked again next time.
    """
    if not paths.IS_WINDOWS:
        return None
    try:
        handle = msvcrt.get_osfhandle(file.fileno())
    except (OSError, ValueError):
        return None
    journal = _journal_number(handle)
    if journal <= 0 or _query(handle, _REMOTE_INFO, 116) is not None:
        return None  # the remote query only succeeds for files on another computer
    basic = _query(handle, _BASIC_INFO, 40)
    standard = _query(handle, _STANDARD_INFO, 24)
    identity = _query(handle, _ID_INFO, 24)
    if basic is None or standard is None or identity is None:
        return None
    written, changed = struct.unpack_from("<qq", basic, 16)
    if changed <= 0:
        return None
    return Fingerprint(
        volume=struct.unpack_from("<Q", identity)[0],
        file_id=identity[8:],
        size=struct.unpack_from("<q", standard, 8)[0],
        written=written,
        changed=changed,
        journal=journal,
    )


# ------------------------------------------------------------------------- cache


def _today() -> int:
    return int(time.time() // 86400)


class ScanCache:
    """One small row per clean file: 16 bytes for the path, 16 for its state, and the day.

    The state includes the stamp, so an entry made with older rules can never match. No method
    raises for a database problem: the cache then forgets, and files are simply checked again.
    """

    def __init__(self, path: Path):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._pending: dict[bytes, bytes] = {}
        self._key: bytes | None = None  # made from the stamp; nothing is trusted before begin()
        self._db: sqlite3.Connection | None = None
        with self._lock:
            try:
                self._open()
            except (sqlite3.Error, OSError):
                self._replace()

    def begin(self, stamp: str) -> None:
        """Call before each scan. The stamp names the version of the rules, hash list and app."""
        key = blake2b(stamp.encode("utf-8", "surrogatepass")).digest()
        with self._lock:
            self._write()
            self._key = key
            stored = self._run("SELECT stamp FROM info")
            if stored != [(key,)]:
                self._empty()
                self._run("INSERT INTO info VALUES (?)", (key,))
            today = _today()
            # Days in the future come from a clock that was wrong at the time.
            self._run("DELETE FROM clean WHERE day < ? OR day > ?", (today - MAX_AGE_DAYS, today))

    def is_clean(self, path: str, fp: Fingerprint) -> bool:
        key = self._key
        if key is None:
            return False
        name, state = _row(key, path, fp)
        with self._lock:
            known = self._pending.get(name)
            if known is None:
                rows = self._run("SELECT state FROM clean WHERE path = ?", (name,))
                known = rows[0][0] if rows else None
        return known == state

    @property
    def version(self) -> bytes | None:
        """Which rules and hash list the entries of this moment are for."""
        return self._key

    def remember_clean(self, path: str, fp: Fingerprint, version: bytes | None = None) -> None:
        """version: from before the file was checked, in case new lists came in meanwhile."""
        key = version or self._key
        if key is None:
            return
        name, state = _row(key, path, fp)
        with self._lock:
            if self._db is None or key != self._key:
                return
            self._pending[name] = state
            if len(self._pending) >= BATCH:
                self._write()

    def flush(self) -> None:
        with self._lock:
            self._write()

    def clear(self) -> None:
        with self._lock:
            self._empty()
            if self._key is not None:
                self._run("INSERT INTO info VALUES (?)", (self._key,))

    def close(self) -> None:
        with self._lock:
            self._write()
            self._key = None
            self._disconnect()

    # ------------------------------------------- everything below needs the lock

    def _open(self) -> None:
        self._db = sqlite3.connect(
            self._path, check_same_thread=False, isolation_level=None, timeout=2
        )
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        layout = self._db.execute("PRAGMA user_version").fetchone()[0]
        if layout not in (0, LAYOUT):
            raise sqlite3.DatabaseError("made by another version")
        self._db.execute("CREATE TABLE IF NOT EXISTS info(stamp BLOB NOT NULL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS clean"
            "(path BLOB PRIMARY KEY, state BLOB NOT NULL, day INTEGER NOT NULL) WITHOUT ROWID"
        )
        self._db.execute(f"PRAGMA user_version = {LAYOUT}")
        self._db.execute("SELECT stamp FROM info").fetchone()
        self._db.execute("SELECT path, state, day FROM clean LIMIT 1").fetchone()

    def _disconnect(self) -> None:
        if self._db is not None:
            try:
                self._db.close()
            except sqlite3.Error:
                pass
            self._db = None

    def _replace(self) -> None:
        """Start again with an empty database. Without one, nothing is remembered."""
        self._disconnect()
        try:
            for suffix in ("", "-wal", "-shm"):
                Path(f"{self._path}{suffix}").unlink(missing_ok=True)
            self._open()
        except (sqlite3.Error, OSError):
            self._disconnect()

    def _run(self, sql: str, values: tuple = ()) -> list[tuple]:
        if self._db is None:
            return []
        try:
            return self._db.execute(sql, values).fetchall()
        except sqlite3.OperationalError:
            return []  # busy or disk full: skip this one, the database itself is fine
        except sqlite3.Error:
            self._replace()
            return []

    def _write(self) -> None:
        rows, self._pending = self._pending, {}
        if not rows or self._db is None:
            return
        today = _today()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.executemany(
                "INSERT OR REPLACE INTO clean VALUES (?, ?, ?)",
                [(name, state, today) for name, state in rows.items()],
            )
            self._db.execute("COMMIT")
        except sqlite3.OperationalError:
            if self._db.in_transaction:
                self._run("ROLLBACK")
        except sqlite3.Error:
            self._replace()

    def _empty(self) -> None:
        self._pending = {}
        self._run("DELETE FROM info")
        self._run("DELETE FROM clean")
        self._run("VACUUM")  # gives the space back


def _row(key: bytes, path: str, fp: Fingerprint) -> tuple[bytes, bytes]:
    name = os.fsencode(paths.norm(path))
    state = repr((fp.volume, fp.file_id, fp.size, fp.written, fp.changed, fp.journal)).encode()
    return (
        blake2b(name, digest_size=16).digest(),
        blake2b(state, digest_size=16, key=key).digest(),
    )
