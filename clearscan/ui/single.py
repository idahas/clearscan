"""Keeps one ClearScan window per Windows user, whichever copy or version was started.

A second start (from Explorer's "Scan with ClearScan", or the weekly scan) hands its arguments
to the window that is already open and closes itself. Versions up to 2.3.1 kept one window per
copy only; they are found by their running process, and a copy in the same folder as this one
hands over to this one.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import time
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import QObject
from PyQt6.QtNetwork import QLocalServer, QLocalSocket

from .. import paths

MAX_MESSAGE = 1024 * 1024
START_UP = 20  # seconds a first window may need before it can take messages
ALREADY_EXISTS, ACCESS_DENIED = 183, 5
CONFIRMED = b"ok\n"

if paths.IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    _kernel32.CreateMutexW.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]


# The last versions that knew only the per-copy name.
LEGACY = ((2, 0, 0), (2, 3, 1))


def _digest(path: Path) -> str:
    return hashlib.sha256(paths.norm(path).encode()).hexdigest()[:16]


class SingleInstance(QObject):
    def __init__(self, data_dir: Path, user: Path | None = None):
        super().__init__()
        self._name = f"ClearScan-user-{_digest(user or Path.home())}"
        self._legacy = f"ClearScan-{_digest(data_dir)}"  # what older versions look for
        self._server: QLocalServer | None = None
        self._servers: list[QLocalServer] = []
        self._mutex = None
        self._legacy_mutex = None
        self._on_message: Callable[[list[str]], None] = lambda args: None

    def _claim(self) -> str:
        """Explorer starts one copy per selected file, all at once; only one gets "first"."""
        state, handle = _mutex(self._name)
        if state == "first":
            self._mutex = handle
            # Older versions of this very copy then hand over to this window too.
            legacy, self._legacy_mutex = _mutex(self._legacy)
            if legacy != "first":
                self._legacy_mutex = None
        return state

    def hand_over(self, args: list[str]) -> str:
        """Returns
        "first"   no other window is open, so this one should open
        "sent"    the open window took the arguments
        "denied"  the open window runs as administrator and cannot be reached
        "silent"  another copy is open but does not answer
        """
        if not paths.IS_WINDOWS:
            return "sent" if self._send(args) else "first"
        deadline = time.monotonic() + START_UP
        while (claim := self._claim()) != "first":
            if self._send(args):
                return "sent"
            if claim == "denied" or time.monotonic() >= deadline:
                return "denied" if claim == "denied" else "silent"
            time.sleep(0.1)
        return "first"

    def _send(self, args: list[str]) -> bool:
        """True once the other copy has confirmed that it has the arguments."""
        socket = QLocalSocket()
        socket.connectToServer(self._name)
        if not socket.waitForConnected(500):
            return False
        if paths.IS_WINDOWS:
            ctypes.windll.user32.AllowSetForegroundWindow(-1)  # let the open window come forward
        socket.write(json.dumps(args).encode() + b"\n")
        socket.flush()
        answered = socket.waitForReadyRead(5000) and bytes(socket.readAll()) == CONFIRMED
        socket.abort()
        return answered

    def listen(self, on_message: Callable[[list[str]], None]) -> None:
        self._on_message = on_message
        names = [self._name] + ([self._legacy] if self._legacy_mutex else [])
        for name in names:
            server = QLocalServer(self)
            server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
            server.newConnection.connect(lambda s=server: self._accept(s))
            if not server.listen(name):
                QLocalServer.removeServer(name)  # left behind by a crash on Mac or Linux
                server.listen(name)
            self._servers.append(server)
        self._server = self._servers[0]

    def _accept(self, server: QLocalServer) -> None:
        while self._server and (socket := server.nextPendingConnection()):
            socket.disconnected.connect(socket.deleteLater)
            socket.readyRead.connect(lambda s=socket: self._read(s))
            self._read(socket)

    def _read(self, socket: QLocalSocket) -> None:
        if not socket.canReadLine():
            if socket.bytesAvailable() > MAX_MESSAGE:
                socket.abort()
            return
        raw = bytes(socket.readLine())
        try:
            args = json.loads(raw)
        except ValueError:
            return
        if isinstance(args, list) and all(isinstance(a, str) for a in args):
            socket.write(CONFIRMED)
            socket.flush()
            self._on_message(args)

    def stop_listening(self) -> None:
        """Later starts now wait until this copy has closed, and then open normally."""
        for server in self._servers:
            server.close()
        self._servers, self._server = [], None

    def close(self) -> None:
        self.stop_listening()
        for handle in (self._mutex, self._legacy_mutex):
            if handle:
                _kernel32.CloseHandle(handle)
        self._mutex = self._legacy_mutex = None


def _mutex(name: str) -> tuple[str, object]:
    handle = _kernel32.CreateMutexW(None, False, f"Local\\{name}")
    error = ctypes.get_last_error()
    if handle and error == ALREADY_EXISTS:
        _kernel32.CloseHandle(handle)
        return "taken", None
    if not handle and error == ACCESS_DENIED:
        return "denied", None  # the open copy runs as administrator and this one does not
    return "first", handle


def older_copy(skip: Path | None = None, wait: float = 5) -> tuple[str, str] | None:
    """(version, file) of an open ClearScan up to 2.3.1, which does not know about this one.
    skip: the old file of this copy after an update, which is still closing. Waits a moment,
    because an older copy that just updated itself may also still be closing."""
    if not paths.IS_WINDOWS:
        return None
    from .. import inventory  # only needed here, and slow to load

    deadline = time.monotonic() + wait
    while True:
        found = None
        for pid in inventory._process_ids():
            file = inventory._image_path(pid) if pid != os.getpid() else ""
            if not file or (skip and paths.norm(file) == paths.norm(skip)):
                continue
            product, version = file_version(file)
            if product == "ClearScan" and LEGACY[0] <= version[:3] <= LEGACY[1]:
                found = (".".join(map(str, version[:3])), file)
                break
        if not found or time.monotonic() >= deadline:
            return found
        time.sleep(0.25)


def file_version(file: str) -> tuple[str, tuple[int, ...]]:
    """ProductName and file version from a program's version information, or ("", ())."""
    dll = ctypes.WinDLL("version")
    size = dll.GetFileVersionInfoSizeW(file, None)
    if not size or size > 1 << 20:
        return "", ()
    data = ctypes.create_string_buffer(size)
    if not dll.GetFileVersionInfoW(file, 0, size, data):
        return "", ()
    pointer, length = ctypes.c_void_p(), ctypes.c_uint()
    dll.VerQueryValueW.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint)
    ]
    version: tuple[int, ...] = ()
    if dll.VerQueryValueW(data, "\\", ctypes.byref(pointer), ctypes.byref(length)) and length.value >= 52:
        fixed = (ctypes.c_uint32 * 13).from_address(pointer.value)
        if fixed[0] == 0xFEEF04BD:
            ms, ls = fixed[2], fixed[3]
            version = (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
    product = ""
    for language in ("040904B0", "040904E4", "000004B0"):
        key = f"\\StringFileInfo\\{language}\\ProductName"
        if dll.VerQueryValueW(data, key, ctypes.byref(pointer), ctypes.byref(length)) and length.value:
            product = ctypes.wstring_at(pointer.value, length.value).rstrip("\0")
            break
    return product, version
