"""External drives, with a made-up PC in place of Windows: no real drive is locked or ejected.

Only the tests at the end ask the real Windows something, and only about the drive it runs from.
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import drives, paths  # noqa: E402
from clearscan.drives import Block, Drive, DriveError, DriveWatcher  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")

NOT_FOUND, DENIED, NOT_READY, INVALID, NO_MEDIUM = 2, 5, 21, 87, 1112
SATA, SCSI, SD = 11, 1, 12


@dataclass
class Volume:
    """A drive letter of the made-up PC."""

    device: int
    serial: int = 1
    name: str = "HOLIDAY"
    type: int = drives.REMOVABLE
    bus: int = drives.USB
    medium: bool = True
    readable: bool = True
    open_files: int = 0  # how many attempts to lock it fail
    refuses: dict[int, int] = field(default_factory=dict)  # access or control code: error
    locked_by: object = None


class FakePC:
    """Stands in for kernel32 and cfgmgr32."""

    def __init__(self):
        self.volumes = {"C:\\": Volume(0, 99, "Windows", drives.FIXED, SATA)}
        self.log: list[tuple] = []
        self.disks: dict[int, int] = {}  # disk number: instance
        self.parents: dict[int, int] = {}
        self.ids: dict[int, str] = {}
        self.vetoes = 0
        self.handles = 0
        self.error_mode = 0

    def letters(self):
        return sorted(self.volumes)

    def done(self, what):
        return [entry[1] for entry in self.log if entry[0] == what]

    # kernel32
    def GetDriveTypeW(self, root):
        return self.volumes[root].type if root in self.volumes else 1

    def GetVolumeInformationW(self, root, name, _size, serial, *_):
        self.log.append(("read", root))
        v = self.volumes.get(root)
        if not v or not v.medium or not v.readable or v.locked_by:
            return 0
        name.value, serial._obj.value = v.name, v.serial
        return 1

    def GetDiskFreeSpaceExW(self, _root, _free, size, _):
        size._obj.value = 16_000_000_000
        return 1

    def FlushFileBuffers(self, _handle):
        return 1

    def GetErrorMode(self):
        return self.error_mode

    def SetErrorMode(self, mode):
        self.error_mode = mode

    # cfgmgr32
    def CM_Get_Parent(self, parent, instance, _):
        if instance not in self.parents:
            return 13
        parent._obj.value = self.parents[instance]
        return 0

    def CM_Get_Device_IDW(self, instance, text, _size, _flags):
        text.value = self.ids.get(instance, "")
        return 0

    def CM_Request_Device_EjectW(self, instance, veto, name, size, _flags):
        assert name is not None and size  # or Windows shows a message
        self.log.append(("eject device", instance))
        if self.vetoes:
            self.vetoes -= 1
            veto._obj.value = 6
            return 0x17
        gone = [n for n, i in self.disks.items() if drives._usb_device(i) == instance]
        self.volumes = {r: v for r, v in self.volumes.items() if v.device not in gone}
        return 0

    def stick(self, root="E:\\", device=1, **more):
        self.volumes[root] = Volume(device, **more)
        self.disks[device] = 100 + device
        self.parents[100 + device] = 200 + device
        self.ids[200 + device] = r"USB\VID_0781&PID_5581\123"
        return self.volumes[root]


@pytest.fixture
def pc(monkeypatch):
    pc = FakePC()

    class Device:
        def __init__(self, path, access=0):
            self.root, self.access, self.handle = path[4:] + "\\", access, 1
            v = pc.volumes.get(self.root)
            # As in Windows: asking for no access opens the device, not its file system.
            error = v.refuses.get(access) if v else NOT_FOUND
            if v and access and not v.medium:
                error = NOT_READY
            if v and access and v.locked_by:
                error = DENIED
            if error:
                raise ctypes.WinError(error)
            self.volume = v
            pc.handles += 1

        def ask(self, code, send=b"", room=0):
            v = self.volume
            if pc.volumes.get(self.root) is not v:
                raise ctypes.WinError(1167)
            if code in v.refuses:
                raise ctypes.WinError(v.refuses[code])
            if code == drives.IOCTL_STORAGE_GET_DEVICE_NUMBER:
                return struct.pack("<III", 7, v.device, 1)
            if code == drives.IOCTL_STORAGE_QUERY_PROPERTY:
                assert len(send) == 12
                return bytes(28) + struct.pack("<I", v.bus) + bytes(8)
            if code == drives.IOCTL_STORAGE_CHECK_VERIFY2:
                pc.log.append(("verify", self.root))
                if not v.medium:
                    raise ctypes.WinError(NOT_READY)
            if code == drives.FSCTL_LOCK_VOLUME:
                assert self.access, "a handle without access is no handle to the file system"
                pc.log.append(("lock", self.root))
                here = os.path.splitdrive(os.getcwd())[0] + "\\" == self.root
                if v.open_files or here:
                    v.open_files -= 1
                    raise ctypes.WinError(DENIED)
                v.locked_by = self
            if code == drives.IOCTL_STORAGE_EJECT_MEDIA:
                assert v.locked_by is self
                pc.log.append(("eject medium", self.root))
                v.medium = False
            return b""

        def close(self):
            if self.handle:
                self.handle = None
                pc.handles -= 1
                if self.volume.locked_by is self:
                    self.volume.locked_by = None

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.close()

    monkeypatch.setattr(drives, "_Device", Device)
    monkeypatch.setattr(drives, "_kernel32", pc)
    monkeypatch.setattr(drives, "_cfgmgr32", pc)
    monkeypatch.setattr(drives, "_setupapi", None)
    monkeypatch.setattr(drives, "_letters", pc.letters)
    monkeypatch.setattr(drives, "_disk_instances", lambda: dict(pc.disks))
    monkeypatch.setattr(drives, "LOCK_WAIT", 0)
    monkeypatch.setattr(drives, "EJECT_WAIT", 0)
    monkeypatch.setattr(paths, "app_dir", lambda: Path("C:\\ClearScan"))
    monkeypatch.setattr(paths, "data_dir", lambda: Path("C:\\ClearScan\\ClearScan_Data"))
    monkeypatch.setattr(paths, "windows_dir", lambda: "C:\\Windows")
    pc.folder = "C:\\"
    monkeypatch.setattr(os, "getcwd", lambda: pc.folder)
    monkeypatch.setattr(os, "chdir", lambda folder: setattr(pc, "folder", str(folder)))
    yield pc
    assert pc.handles == 0, "a handle was left open"


class Seen:
    """A watcher that is asked to look by the test, not by the clock."""

    def __init__(self):
        self.events, self.held = [], set()
        self.watcher = DriveWatcher(
            lambda d: self.events.append(("known", d.root, d.serial)),
            lambda d: self.events.append(("added", d.root, d.serial)),
            lambda root: self.events.append(("removed", root)),
            self.held,
        )
        self.watcher._check(self.watcher._known)

    def look(self):
        self.events.clear()
        self.watcher._check(self.watcher._added)
        return list(self.events)


# ------------------------------------------------------------------------ noticing


def test_coming_and_going(pc):
    pc.stick("E:\\", 1)
    seen = Seen()
    assert seen.events == [("known", "E:\\", 1)]  # and not C:
    assert seen.look() == []
    pc.stick("F:\\", 2, serial=7)
    assert seen.look() == [("added", "F:\\", 7)]
    del pc.volumes["E:\\"]
    assert seen.look() == [("removed", "E:\\")]
    assert seen.look() == []


def test_other_stick_with_the_same_letter(pc):
    pc.stick(serial=1)
    seen = Seen()
    pc.stick(serial=2)
    assert seen.look() == [("removed", "E:\\"), ("added", "E:\\", 2)]


def test_card_taken_out_of_a_reader(pc):
    card = pc.stick("F:\\", bus=SD)
    seen = Seen()
    card.medium = False
    assert seen.look() == [("removed", "F:\\")]
    assert seen.look() == []  # the empty reader is still there
    card.medium, card.serial = True, 5
    assert seen.look() == [("added", "F:\\", 5)]


def test_unreadable_drive_is_reported_once_it_can_be_read(pc):
    stick = pc.stick(readable=False)  # still starting, or locked with BitLocker
    seen = Seen()
    assert seen.events == [] == seen.look()
    stick.readable = True
    assert seen.look() == [("added", "E:\\", 1)]


def test_busy_drive_is_not_taken_for_removed(pc):
    stick = pc.stick()
    seen = Seen()
    stick.readable = False  # for example while another program checks it
    for _ in range(3):
        assert seen.look() == []
    stick.readable = True
    assert seen.look() == []
    stick.serial = 8  # it was formatted
    assert seen.look() == [("removed", "E:\\"), ("added", "E:\\", 8)]


@pytest.mark.parametrize("error", [NOT_READY, 1117])
def test_short_failure_is_not_taken_for_removed(pc, monkeypatch, error):
    stick = pc.stick()
    seen = Seen()
    stick.refuses[drives.IOCTL_STORAGE_CHECK_VERIFY2] = error
    monkeypatch.setattr(seen.watcher._stop, "wait", lambda _: stick.refuses.clear())
    assert seen.look() == []


def test_blocked_drive_counts_as_connected(pc):
    pc.stick()
    seen = Seen()
    seen.held.add("E:\\")
    block = Block(drives._look_at("E:\\"))
    pc.log.clear()
    assert seen.look() == [] and not pc.done("read")
    block.release()
    seen.held.clear()
    assert seen.look() == []


def test_blocked_while_the_watcher_looks(pc, monkeypatch):
    stick = pc.stick()
    seen = Seen()

    def blocked_now(root):
        seen.held.add(root)
        stick.locked_by = "ClearScan"

    monkeypatch.setattr(drives, "_look_at", blocked_now)
    del pc.volumes["C:\\"]
    assert seen.look() == []


def test_blocked_card_is_taken_out(pc):
    """Windows keeps the letter of the reader, so only the empty slot tells."""
    card = pc.stick()
    seen = Seen()
    seen.held.add("E:\\")
    block = Block(drives._look_at("E:\\"))
    card.medium = False
    assert seen.look() == [("removed", "E:\\")]
    block.release()


def test_blocked_stick_is_pulled_out(pc):
    pc.stick()
    seen = Seen()
    seen.held.add("E:\\")
    block = Block(drives._look_at("E:\\"))
    del pc.volumes["E:\\"]
    assert seen.look() == [("removed", "E:\\")]
    block.release()


def test_usb_disk_is_left_asleep_but_not_forgotten(pc):
    pc.stick("F:\\", 1, type=drives.FIXED)
    seen = Seen()
    pc.log.clear()
    assert seen.look() == [] == pc.log
    pc.volumes["F:\\"] = Volume(4, 2, type=drives.FIXED)  # changed while the PC was asleep
    assert seen.look() == [("removed", "F:\\")]
    assert seen.look() == [("added", "F:\\", 2)]


def test_thread_starts_and_stops(pc, monkeypatch):
    monkeypatch.setattr(drives, "POLL", 0.01)
    pc.stick()
    known, added, gone = (threading.Event() for _ in range(3))
    watcher = DriveWatcher(
        lambda d: known.set(), lambda d: added.set(), lambda root: gone.set()
    )
    watcher.start()
    assert known.wait(5) and pc.error_mode & 1  # no "insert a disk" from Windows
    pc.stick("F:\\", 2)
    assert added.wait(5)
    del pc.volumes["E:\\"]
    assert gone.wait(5)
    start = time.monotonic()
    watcher.stop()
    assert not watcher._thread.is_alive() and time.monotonic() - start < 1


@pytest.mark.parametrize(
    ("volume", "kind"),
    [
        (Volume(1), "USB stick"),
        (Volume(1, type=drives.FIXED), "USB disk"),
        (Volume(1, bus=SD), "Memory card"),
        (Volume(1, bus=SCSI), "Memory card"),  # a reader built into a laptop
        (Volume(1, type=drives.FIXED, bus=SATA), None),
        (Volume(1, type=4), None),  # a network drive
        (Volume(1, medium=False), None),
        (Volume(1, readable=False), None),
        (Volume(1, refuses={drives.IOCTL_STORAGE_QUERY_PROPERTY: 1}), None),
    ],
)
def test_kinds(pc, volume, kind):
    pc.volumes["E:\\"] = volume
    drive = drives._look_at("E:\\")
    assert (drive and drive.kind) == kind
    if drive:
        assert drive == Drive("E:\\", "HOLIDAY", kind, 16_000_000_000, 1, 1)


def test_title():
    assert Drive("E:\\", "", "USB stick", 0, 1, 1).title == "USB stick E:"
    assert Drive("E:\\", "a\u202eb", "USB stick", 0, 1, 1).title == "E: a\ufffdb"


# ------------------------------------------------------------------------ blocking


def test_block_and_release(pc):
    stick = pc.stick(open_files=3)  # File Explorer lets go after a moment
    block = Block(drives._look_at("E:\\"))
    assert stick.locked_by and drives._look_at("E:\\") is None
    block.release()
    block.release()
    assert not stick.locked_by and drives._look_at("E:\\")


def test_program_has_files_open(pc):
    pc.stick(open_files=1000)
    with pytest.raises(DriveError, match="program is using a file"):
        Block(drives._look_at("E:\\"))
    assert len(pc.done("lock")) == drives.LOCK_TRIES


@pytest.mark.parametrize("error", [DENIED, 19])
def test_block_without_the_right_to_write(pc, error):
    stick = pc.stick(refuses={drives.GENERIC_READ_WRITE: error})
    block = Block(drives._look_at("E:\\"))
    assert stick.locked_by.access == drives.GENERIC_READ
    block.release()


@pytest.mark.parametrize(
    "refuses",
    [
        {drives.GENERIC_READ_WRITE: DENIED, drives.GENERIC_READ: DENIED},
        {drives.FSCTL_LOCK_VOLUME: INVALID},  # it can be opened, but not managed
    ],
)
def test_only_an_administrator_may_block(pc, refuses):
    pc.stick(refuses=refuses)
    with pytest.raises(DriveError, match="administrator"):
        Block(drives._look_at("E:\\"))


def test_block_a_drive_that_is_gone(pc):
    stick = pc.stick()
    drive = drives._look_at("E:\\")
    stick.refuses[drives.FSCTL_LOCK_VOLUME] = 1167  # pulled out just now
    with pytest.raises(DriveError, match="could not be reached"):
        Block(drive)
    del pc.volumes["E:\\"]
    with pytest.raises(DriveError, match="could not be reached"):
        Block(drive)


def test_own_drive_stays(pc, monkeypatch):
    pc.stick("E:\\", 1)
    pc.stick("F:\\", 1)  # a second partition
    monkeypatch.setattr(paths, "app_dir", lambda: Path("E:\\Tools\\ClearScan"))
    for root in ("E:\\", "F:\\"):
        drive = drives._look_at(root)
        assert drives.holds_own_files(drive)
        with pytest.raises(DriveError, match="runs from this drive"):
            Block(drive)
        with pytest.raises(DriveError, match="runs from this drive"):
            drives.eject(drive)
    assert not pc.done("lock") and not pc.done("eject device")
    pc.stick("G:\\", 2)
    assert not drives.holds_own_files(drives._look_at("G:\\"))


def test_current_folder_on_the_drive(pc):
    pc.stick()
    pc.folder = "e:\\photos"
    Block(drives._look_at("E:\\")).release()
    assert pc.folder == "C:\\ClearScan"


# ------------------------------------------------------------------------ ejecting


@pytest.mark.parametrize("kind", [drives.REMOVABLE, drives.FIXED])
def test_eject(pc, kind):
    pc.stick(type=kind)
    pc.stick("F:\\", 1, type=kind)
    pc.vetoes = 2  # it often works only after a moment
    pc.folder = "F:\\photos"  # the other partition goes too
    drives.eject(drives._look_at("E:\\"))
    assert pc.letters() == ["C:\\"] and pc.folder == "C:\\ClearScan"
    assert pc.done("eject device") == [201] * 3 and not pc.done("lock")


def test_eject_usb_device_with_several_functions(pc):
    """Windows only ejects the device with the plug, not one function of it."""
    pc.stick()
    pc.ids[201] = r"USB\VID_0BC2&PID_231A&MI_00\6&1"
    pc.parents[201] = 301
    drives.eject(drives._look_at("E:\\"))
    assert pc.done("eject device") == [301]


def test_usb_disk_in_use(pc):
    pc.stick(type=drives.FIXED)
    pc.vetoes = 1000
    with pytest.raises(DriveError, match="program is using it"):
        drives.eject(drives._look_at("E:\\"))
    assert len(pc.done("eject device")) == drives.EJECT_TRIES and not pc.done("lock")


def test_stick_falls_back_to_the_medium(pc):
    stick = pc.stick()
    other = pc.stick("F:\\", 1)
    pc.vetoes = 1000
    drives.eject(drives._look_at("E:\\"))
    assert pc.done("eject medium") == ["E:\\"] and not stick.medium
    assert pc.done("lock") == ["E:\\", "F:\\"] and not other.locked_by


def test_file_open_on_the_other_partition(pc):
    stick = pc.stick()
    pc.stick("F:\\", 1, open_files=1000)
    pc.vetoes = 1000
    with pytest.raises(DriveError, match="program is using it"):
        drives.eject(drives._look_at("E:\\"))
    assert stick.medium and not stick.locked_by


def test_card_reader_with_several_slots(pc):
    """Ejecting the reader would take the cards in the other slots away too."""
    card, other = pc.stick("E:\\", 1), pc.stick("F:\\", 2)
    pc.parents[102] = 201
    drives.eject(drives._look_at("E:\\"))
    assert not card.medium and other.medium and not pc.done("eject device")


def test_memory_card(pc):
    card = pc.stick(bus=SD, open_files=2)
    drives.eject(drives._look_at("E:\\"))
    assert not card.medium and not pc.done("eject device")


def test_reader_that_cannot_eject(pc):
    """The lock has written everything, so the card can be taken out."""
    card = pc.stick(bus=SD, refuses={drives.IOCTL_STORAGE_EJECT_MEDIA: 1})
    drives.eject(drives._look_at("E:\\"))
    assert pc.done("lock") and not card.locked_by


def test_eject_without_rights(pc):
    both = {drives.GENERIC_READ_WRITE: DENIED, drives.GENERIC_READ: DENIED}
    pc.stick(bus=SD, refuses=both)
    with pytest.raises(DriveError, match="administrator"):
        drives.eject(drives._look_at("E:\\"))


def test_eject_a_drive_that_is_gone(pc):
    card = pc.stick()
    drive = drives._look_at("E:\\")
    card.serial = 2  # another one
    with pytest.raises(DriveError, match="no longer there"):
        drives.eject(drive)
    card.serial, card.medium = 1, False
    with pytest.raises(DriveError, match="no longer there"):
        drives.eject(drive)
    del pc.volumes["E:\\"]
    with pytest.raises(DriveError, match="no longer there"):
        drives.eject(drive)
    assert not pc.done("eject device") and not pc.done("lock")


def test_eject_a_disk_that_was_formatted(pc):
    """The watcher does not read disks again, so it still has the old serial number."""
    disk = pc.stick(type=drives.FIXED)
    drive = drives._look_at("E:\\")
    disk.serial = 2
    drives.eject(drive)
    assert pc.letters() == ["C:\\"]


# -------------------------------------------------- the real Windows, only asking


def test_real_structures():
    wide = ctypes.sizeof(ctypes.c_void_p) == 8
    assert ctypes.sizeof(drives._DeviceInfo) == (32 if wide else 28)


def test_real_windows_drive():
    assert drives.can_look()
    root = os.path.splitdrive(paths.windows_dir())[0].upper() + "\\"
    assert root in drives._letters()
    with drives._Device(drives._volume(root)) as volume:
        number = drives._disk_number(volume)
        assert 0 < drives._bus(volume) < 0x20
        volume.ask(drives.IOCTL_STORAGE_CHECK_VERIFY2)  # works without any access
    drive = Drive(root, "", "USB disk", 0, 0, number)
    assert drives.holds_own_files(drive) and not drives._is_gone(drive)
    assert root in drives._same_disk(drive)


def test_real_device_tree():
    root = os.path.splitdrive(paths.windows_dir())[0]
    with drives._Device(drives._volume(root)) as volume:
        number = drives._disk_number(volume)
    instance = drives._disk_instances()[number]
    assert "\\" in drives._device_id(instance)
    parent = drives._parent(instance)
    assert parent and parent != instance and drives._device_id(parent)
    assert drives._parent(0xFFFFFFF) is None


def test_real_letter_without_a_drive():
    free = next(f"{c}:\\" for c in "ZYXWVUTSRQPO" if f"{c}:\\" not in drives._letters())
    assert drives._look_at(free) is None
    assert drives._is_gone(Drive(free, "", "USB stick", 0, 0, 1))
