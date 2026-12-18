"""External drives: noticing that one was plugged in, blocking it and ejecting it. Windows only.

Blocking uses the volume lock of Windows. As long as ClearScan holds it, no program can open
anything on the drive. It needs no driver and ends when ClearScan closes or the drive is pulled
out. It also means ClearScan itself cannot read the drive, so a drive is blocked after its scan.

Phones and cameras that do not get a drive letter cannot be scanned.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import struct
import threading
import time
import uuid
from collections.abc import Callable, Container
from ctypes import wintypes
from dataclasses import dataclass

from . import paths

POLL = 1.5  # seconds between two looks at the list of drives
LOCK_TRIES, LOCK_WAIT = 15, 0.2  # File Explorer needs a moment to let go of a drive
EJECT_TRIES, EJECT_WAIT = 5, 0.4

REMOVABLE, FIXED = 2, 3  # GetDriveType
FIREWIRE, USB = 4, 7  # STORAGE_BUS_TYPE
GENERIC_READ, GENERIC_READ_WRITE = 0x80000000, 0xC0000000
SHARE_ALL = 7
OPEN_EXISTING = 3
INVALID_HANDLE = ctypes.c_void_p(-1).value
FAIL_CRITICAL_ERRORS = 1  # SetErrorMode

# Windows error codes
ACCESS_DENIED = 5
INVALID_PARAMETER = 87
# Not found, not ready, no such device (two of them), no medium, not connected, removed
GONE = {2, 21, 55, 433, 1112, 1167, 1617}

FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_DISMOUNT_VOLUME = 0x00090020
IOCTL_STORAGE_CHECK_VERIFY2 = 0x002D0800
IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
IOCTL_STORAGE_EJECT_MEDIA = 0x002D4808
DISK_INTERFACE = uuid.UUID("53f56307-b6bf-11d0-94f2-00a0c91efb8b")


class DriveError(Exception):
    """Message is written for the user."""


@dataclass(frozen=True)
class Drive:
    root: str  # "E:\\"
    name: str  # the label the user gave it, or ""
    kind: str
    size: int
    serial: int  # changes when another stick gets the same letter, or this one is formatted
    device: int  # number of the physical disk; several drives can be on one

    @property
    def title(self) -> str:
        letter = self.root.rstrip("\\")
        return f"{letter} {paths.shown(self.name)}" if self.name else f"{self.kind} {letter}"


if paths.IS_WINDOWS:

    class _DeviceInfo(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD),
            ("guid", ctypes.c_byte * 16),
            ("instance", wintypes.DWORD),
            ("reserved", ctypes.c_void_p),
        ]

    _System32 = 0x800
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True, winmode=_System32)
    _setupapi = ctypes.WinDLL("setupapi", use_last_error=True, winmode=_System32)
    _cfgmgr32 = ctypes.WinDLL("cfgmgr32", winmode=_System32)

    _kernel32.CreateFileW.restype = ctypes.c_void_p
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    ]  # fmt: skip
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
    _kernel32.DeviceIoControl.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
    ]  # fmt: skip
    _kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD,
    ]  # fmt: skip
    _kernel32.GetDiskFreeSpaceExW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]  # fmt: skip
    _setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    _setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD,
    ]  # fmt: skip
    _setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
    ]  # fmt: skip
    _setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p,
    ]  # fmt: skip
    _setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    _cfgmgr32.CM_Get_Parent.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.ULONG]
    _cfgmgr32.CM_Get_Device_IDW.argtypes = [
        wintypes.DWORD, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG,
    ]  # fmt: skip
    _cfgmgr32.CM_Request_Device_EjectW.argtypes = [
        wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG,
    ]  # fmt: skip


# ------------------------------------------------------------ talking to a device


class _Device:
    """A volume or disk, opened. Without `access` it can be asked things but not be locked."""

    def __init__(self, path: str, access: int = 0):
        self.handle = _kernel32.CreateFileW(path, access, SHARE_ALL, None, OPEN_EXISTING, 0, None)
        if self.handle == INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())

    def ask(self, code: int, send: bytes = b"", room: int = 0) -> bytes:
        answer, length = ctypes.create_string_buffer(max(room, 1)), wintypes.DWORD()
        if not _kernel32.DeviceIoControl(
            self.handle, code, send or None, len(send),
            answer if room else None, room, ctypes.byref(length), None,
        ):  # fmt: skip
            raise ctypes.WinError(ctypes.get_last_error())
        return answer.raw[: length.value]

    def close(self) -> None:
        if self.handle is not None:
            _kernel32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self) -> _Device:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _volume(root: str) -> str:
    return f"\\\\.\\{root[0]}:"


def _disk_number(device: _Device) -> int:
    return struct.unpack_from("<I", device.ask(IOCTL_STORAGE_GET_DEVICE_NUMBER, room=12), 4)[0]


def _bus(device: _Device) -> int:
    answer = device.ask(IOCTL_STORAGE_QUERY_PROPERTY, bytes(12), 1024)
    return struct.unpack_from("<I", answer, 28)[0]


def _letters() -> list[str]:
    mask = _kernel32.GetLogicalDrives()
    return [f"{chr(65 + i)}:\\" for i in range(26) if mask >> i & 1]


def _same_disk(drive: Drive) -> list[str]:
    """This drive and the others on the same disk: a stick can have several partitions."""
    roots = [drive.root]
    for root in _letters():
        # Other kinds have numbers of their own, and a network drive can take long to answer.
        if root == drive.root or _kernel32.GetDriveTypeW(root) not in (REMOVABLE, FIXED):
            continue
        try:
            with _Device(_volume(root)) as volume:
                if _disk_number(volume) == drive.device:
                    roots.append(root)
        except (OSError, struct.error):
            continue
    return roots


def _step_off(roots: list[str]) -> None:
    """ClearScan's own current folder counts as a file in use."""
    if os.path.splitdrive(os.getcwd())[0].upper() + "\\" in roots:
        os.chdir(paths.app_dir())


def _open_to_lock(root: str) -> _Device:
    """Writing is only wanted to save what is still in memory; locking works without it."""
    try:
        volume = _Device(_volume(root), GENERIC_READ_WRITE)
    except OSError:
        return _Device(_volume(root), GENERIC_READ)
    _kernel32.FlushFileBuffers(volume.handle)
    return volume


def _lock(volume: _Device) -> bool:
    """False if a program has a file open on it. Any other problem raises OSError."""
    for attempt in range(LOCK_TRIES):
        if attempt:
            time.sleep(LOCK_WAIT)
        try:
            volume.ask(FSCTL_LOCK_VOLUME)
            return True
        except OSError as exc:
            if exc.winerror in GONE or exc.winerror == INVALID_PARAMETER:
                raise
    return False


def _no_rights(exc: OSError) -> bool:
    # The second is what the file system answers if it let us open a volume but not manage it.
    return exc.winerror in (ACCESS_DENIED, INVALID_PARAMETER)


def _look_at(root: str) -> Drive | None:
    """None if this is not an external drive, or if there is nothing readable in it."""
    kind = _kernel32.GetDriveTypeW(root)
    if kind not in (REMOVABLE, FIXED):
        return None
    try:
        with _Device(_volume(root)) as volume:
            bus = _bus(volume)
            if kind != REMOVABLE and bus not in (USB, FIREWIRE):
                return None
            volume.ask(IOCTL_STORAGE_CHECK_VERIFY2)  # fails for a card reader without a card
            number = _disk_number(volume)
    except (OSError, struct.error):
        return None
    name, serial = ctypes.create_unicode_buffer(261), wintypes.DWORD()
    if not _kernel32.GetVolumeInformationW(
        root, name, 261, ctypes.byref(serial), None, None, None, 0
    ):
        return None  # still starting, not formatted, or locked with BitLocker
    size = ctypes.c_ulonglong()
    _kernel32.GetDiskFreeSpaceExW(root, None, ctypes.byref(size), None)
    # Built-in card readers often are on another bus, such as SCSI. One connected by USB cannot be
    # told from a stick.
    word = (
        "USB disk" if kind != REMOVABLE
        else "USB stick" if bus in (USB, FIREWIRE)
        else "Memory card"
    )  # fmt: skip
    return Drive(root, name.value, word, size.value, serial.value, number)


def _is_gone(drive: Drive) -> bool:
    """Asks only the device, so it also works for a drive that is blocked or busy."""
    try:
        with _Device(_volume(drive.root)) as volume:
            if drive.kind != "USB disk":  # these have no medium to take out, and may be asleep
                volume.ask(IOCTL_STORAGE_CHECK_VERIFY2)
            return _disk_number(volume) != drive.device
    except OSError as exc:
        return exc.winerror in GONE
    except struct.error:
        return False


def can_look() -> bool:
    """For the self-test: the Windows functions used here answer, tried on the Windows drive."""
    root = os.path.splitdrive(paths.windows_dir() or "C:")[0].upper() + "\\"
    with _Device(_volume(root)) as volume:
        number = _disk_number(volume)
    here = _look_at(root)  # None, unless Windows itself runs from a USB disk
    return root in _letters() and (here is None or here.device == number)


def holds_own_files(drive: Drive) -> bool:
    """True if Windows or ClearScan runs from this disk, so that it must not be taken away."""
    own = [str(paths.app_dir()), str(paths.data_dir()), paths.windows_dir() or ""]
    for root in {os.path.splitdrive(p)[0].upper() + "\\" for p in own if p}:
        if root == drive.root:
            return True
        try:
            with _Device(_volume(root)) as volume:
                if _disk_number(volume) == drive.device:
                    return True
        except (OSError, struct.error):
            continue  # a network folder, or a disk made of several
    return False


# ------------------------------------------------------------------------ noticing


class DriveWatcher:
    """Calls added(Drive) and removed(root) from its own thread.

    Drives that are there already at the start are reported with known(Drive) instead. Those in
    `held` are blocked by ClearScan: they cannot be read, but still count as connected.
    """

    def __init__(
        self,
        known: Callable[[Drive], None],
        added: Callable[[Drive], None],
        removed: Callable[[str], None],
        held: Container[str] = (),
    ):
        self._known, self._added, self._removed, self._held = known, added, removed, held
        self._drives: dict[str, Drive] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if paths.IS_WINDOWS:
            # Or Windows itself asks the user to insert a disk when a card is taken out. This is for
            # all threads, because scanning and blocking can run into that as well.
            _kernel32.SetErrorMode(_kernel32.GetErrorMode() | FAIL_CRITICAL_ERRORS)
            self._thread = threading.Thread(target=self._run, name="drives", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(2)

    def _run(self) -> None:
        self._check(self._known)
        while not self._stop.wait(POLL):
            self._check(self._added)

    def _check(self, report: Callable[[Drive], None]) -> None:
        letters = _letters()
        for root in [r for r in self._drives if r not in letters]:
            del self._drives[root]
            self._removed(root)
        for root in letters:
            if self._stop.is_set():
                return
            before = self._drives.get(root)
            if before:
                # Reading a blocked drive fails, and reading a disk would keep it from sleeping.
                unread = root in self._held or before.kind == "USB disk"
                now = None if unread else _look_at(root)
                if now and (now.serial, now.device) == (before.serial, before.device):
                    continue
                if not now and not self._went(before):
                    continue
                del self._drives[root]
                self._removed(root)
            else:
                now = _look_at(root)
            if now:
                self._drives[root] = now
                report(now)

    def _went(self, drive: Drive) -> bool:
        """Asked twice, because a drive that is starting again can seem to be empty."""
        return _is_gone(drive) and not self._stop.wait(0.3) and _is_gone(drive)


# --------------------------------------------------------------- blocking, ejecting


class Block:
    """Keeps every program away from a drive until release()."""

    def __init__(self, drive: Drive):
        if holds_own_files(drive):
            raise DriveError("ClearScan or Windows runs from this drive, so it stays open.")
        _step_off([drive.root])
        try:
            self._volume = _open_to_lock(drive.root)
            locked = False
            try:
                locked = _lock(self._volume)
            finally:
                if not locked:
                    self._volume.close()
        except OSError as exc:
            if _no_rights(exc):
                raise DriveError(
                    "Windows lets only an administrator block this kind of drive. Eject it instead."
                ) from None
            raise DriveError("The drive could not be reached.") from None
        if not locked:
            raise DriveError(
                "The drive could not be blocked, because a program is using a file on it. Close "
                "that program and try again, or pull the drive out."
            )

    def release(self) -> None:
        self._volume.close()  # this also ends the lock


def _disk_instances() -> dict[int, int]:
    """What the device manager calls each disk, by disk number."""
    guid = (ctypes.c_byte * 16).from_buffer_copy(DISK_INTERFACE.bytes_le)
    present_interfaces = 0x02 | 0x10
    found: dict[int, int] = {}
    devices = _setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, present_interfaces)
    if devices == INVALID_HANDLE:
        return found
    try:
        index = 0
        while True:
            interface, info = _DeviceInfo(), _DeviceInfo()  # both structures look the same
            interface.size = info.size = ctypes.sizeof(_DeviceInfo)
            if not _setupapi.SetupDiEnumDeviceInterfaces(
                devices, None, ctypes.byref(guid), index, ctypes.byref(interface)
            ):
                return found
            index += 1
            detail = ctypes.create_string_buffer(4096)
            struct.pack_into("<I", detail, 0, 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6)
            if not _setupapi.SetupDiGetDeviceInterfaceDetailW(
                devices, ctypes.byref(interface), detail, 4096, None, ctypes.byref(info)
            ):
                continue
            try:
                with _Device(ctypes.wstring_at(ctypes.addressof(detail) + 4)) as disk:
                    found[_disk_number(disk)] = info.instance
            except (OSError, struct.error):
                continue
    finally:
        _setupapi.SetupDiDestroyDeviceInfoList(devices)


def _parent(instance: int) -> int | None:
    parent = wintypes.DWORD()
    failed = _cfgmgr32.CM_Get_Parent(ctypes.byref(parent), instance, 0)
    return None if failed else parent.value


def _device_id(instance: int) -> str:
    text = ctypes.create_unicode_buffer(201)
    failed = _cfgmgr32.CM_Get_Device_IDW(instance, text, 201, 0)
    return "" if failed else text.value


def _usb_device(instance: int) -> int | None:
    """A disk itself cannot be ejected, only the device with the plug that it belongs to."""
    parent = _parent(instance)
    if parent is not None and "&MI_" in _device_id(parent).upper():
        return _parent(parent)  # this is only one function of a device that has several
    return parent


def _eject_device(drive: Drive) -> bool:
    disks = _disk_instances()
    device = _usb_device(disks[drive.device]) if drive.device in disks else None
    if device is None:
        return False
    if drive.kind == "USB stick" and [_usb_device(i) for i in disks.values()].count(device) > 1:
        return False  # a card reader: the cards in its other slots would go as well
    for attempt in range(EJECT_TRIES):
        if attempt:
            time.sleep(EJECT_WAIT)
        # Without room for a name, Windows would show a message of its own.
        veto, name = ctypes.c_int(), ctypes.create_unicode_buffer(261)
        failed = _cfgmgr32.CM_Request_Device_EjectW(device, ctypes.byref(veto), name, 260, 0)
        if not failed and not veto.value:
            return True
    return False


def eject(drive: Drive) -> None:
    """The same as "safely remove" next to the clock. All drives on the same disk go with it."""
    now = None if drive.kind == "USB disk" else _look_at(drive.root)
    if _is_gone(drive) or (now and now.serial != drive.serial):
        raise DriveError("The drive is no longer there.")
    if holds_own_files(drive):
        raise DriveError("ClearScan or Windows runs from this drive, so it cannot be ejected.")
    roots = _same_disk(drive)
    _step_off(roots)
    if drive.kind != "Memory card" and _eject_device(drive):
        return
    in_use = DriveError(
        "Windows could not eject the drive, because a program is using it. Close that program "
        "and try again."
    )
    if drive.kind == "USB disk":
        raise in_use
    try:
        if not _eject_media(roots):
            raise in_use
    except OSError as exc:
        if _no_rights(exc):
            raise DriveError("Windows lets only an administrator eject this drive.") from None
        raise DriveError("The drive could not be reached.") from None


def _eject_media(roots: list[str]) -> bool:
    """The reader stays, only the card can be taken out. False if a program is using the card."""
    volumes: list[_Device] = []
    try:
        for root in roots:
            volumes.append(_open_to_lock(root))
            if not _lock(volumes[-1]):
                return False
        # Locking has written everything to the card. So it can be taken out from here on, also if
        # the reader does not know how to eject.
        for volume in volumes:
            with contextlib.suppress(OSError):
                volume.ask(FSCTL_DISMOUNT_VOLUME)
        with contextlib.suppress(OSError):
            volumes[0].ask(IOCTL_STORAGE_EJECT_MEDIA)
        return True
    finally:
        for volume in volumes:
            volume.close()
