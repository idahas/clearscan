"""Keeps one ClearScan window per copy of the app.

A second start (from Explorer's "Scan with ClearScan", or the weekly scan) hands its arguments
to the window that is already open and closes itself.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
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


class SingleInstance(QObject):
    def __init__(self, data_dir: Path):
        super().__init__()
        digest = hashlib.sha256(paths.norm(data_dir).encode()).hexdigest()[:16]
        self._name = f"ClearScan-{digest}"
        self._server: QLocalServer | None = None
        self._mutex = None
        self._on_message: Callable[[list[str]], None] = lambda args: None

    def _claim(self) -> str:
        """Explorer starts one copy per selected file, all at once; only one gets "first"."""
        handle = _kernel32.CreateMutexW(None, False, f"Local\\{self._name}")
        error = ctypes.get_last_error()
        if handle and error == ALREADY_EXISTS:
            _kernel32.CloseHandle(handle)
            return "taken"
        if not handle and error == ACCESS_DENIED:
            return "denied"  # the open copy runs as administrator and this one does not
        self._mutex = handle
        return "first"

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
        self._server = QLocalServer(self)
        self._server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self._server.newConnection.connect(self._accept)
        if not self._server.listen(self._name):
            QLocalServer.removeServer(self._name)  # left behind by a crash on Mac or Linux
            self._server.listen(self._name)

    def _accept(self) -> None:
        while self._server and (socket := self._server.nextPendingConnection()):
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
        if self._server:
            self._server.close()
            self._server = None

    def close(self) -> None:
        self.stop_listening()
        if self._mutex:
            _kernel32.CloseHandle(self._mutex)
            self._mutex = None
