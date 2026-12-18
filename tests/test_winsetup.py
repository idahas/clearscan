"""Tests for the Windows settings. They never touch the real ones.

Every registry path is redirected below a throw-away key, and schtasks.exe is never started.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import paths, winsetup  # noqa: E402
from clearscan.winsetup import FEATURES, SetupError, disable, enable, state  # noqa: E402

if sys.platform != "win32":
    pytest.skip("Windows only", allow_module_level=True)

import winreg  # noqa: E402

HKCU = winreg.HKEY_CURRENT_USER
EXE = r"C:\My Tools\Tom & Jerry's\ClearScan.exe"
MOVED = r"D:\ClearScan.exe"
UNICODE = r"C:\Users\Zoë\工具 <1>\ClearScan.exe"
NS = {"t": winsetup.TASK_NAMESPACE}


def delete_tree(key):
    with winreg.OpenKey(HKCU, key) as handle:
        names = [winreg.EnumKey(handle, i) for i in range(winreg.QueryInfoKey(handle)[0])]
    for name in names:
        delete_tree(f"{key}\\{name}")
    winreg.DeleteKey(HKCU, key)


class FakeScheduler:
    """Stands in for schtasks.exe and keeps one task, as bytes like the real program prints."""

    def __init__(self):
        self.task: str | None = None
        self.calls: list[list[str]] = []
        self.refuse = False
        self.encoding = ("cp437", "replace")

    def __call__(self, command, **options):
        system = os.path.join(os.environ["SystemRoot"], "System32", "schtasks.exe")
        assert command[0].lower() == system.lower()
        assert options["creationflags"] == subprocess.CREATE_NO_WINDOW
        assert options["timeout"] and "shell" not in options
        arguments = command[1:]
        self.calls.append(arguments)
        code, output = 0, b""
        if arguments[0] == "/Query":
            assert arguments == ["/Query", "/TN", "ClearScan weekly scan", "/XML"]
            code = int(self.task is None)
            output = (self.task or "").replace("\n", "\r\r\n").encode(*self.encoding)
        elif self.refuse:
            code = 1
        elif arguments[0] == "/Create":
            self.file = arguments[4]
            assert arguments == [
                "/Create", "/TN", "ClearScan weekly scan", "/XML", self.file, "/F",
            ]  # fmt: skip
            data = Path(self.file).read_bytes()
            assert data.startswith(b"\xff\xfe")
            ElementTree.fromstring(data)
            self.task = data.decode("utf-16")
        else:
            assert arguments == ["/Delete", "/TN", "ClearScan weekly scan", "/F"]
            code = int(self.task is None)
            self.task = None
        return subprocess.CompletedProcess(command, code, output, b"")


@pytest.fixture(autouse=True)
def base(monkeypatch):
    """Redirects every key. Used by all tests, so that none can reach the real settings."""
    key = f"Software\\ClearScanTest-{uuid.uuid4()}"
    winreg.CreateKey(HKCU, key).Close()
    try:
        monkeypatch.setattr(winsetup, "BASE", key + "\\")
        yield key + "\\"
    finally:
        delete_tree(key)


@pytest.fixture(autouse=True)
def scheduler(monkeypatch):
    fake = FakeScheduler()
    monkeypatch.setattr(winsetup.subprocess, "run", fake)
    return fake


def read(base, key, name=""):
    with winreg.OpenKey(HKCU, base + key) as handle:
        return winreg.QueryValueEx(handle, name)


# ---------------------------------------------------------------- all features


@pytest.mark.parametrize("feature", FEATURES)
@pytest.mark.parametrize("exe", [EXE, UNICODE])
def test_on_moved_off(feature, exe):
    assert state(feature, exe) == "off"
    disable(feature)  # already off
    enable(feature, exe)
    assert state(feature, exe) == "on"
    assert state(feature, exe.upper()) == "on"
    assert state(feature, MOVED) == "moved"
    assert state(feature, UNICODE.replace("Zoë", "Zoé")) == "moved"
    enable(feature, MOVED)
    assert state(feature, MOVED) == "on"
    assert state(feature, exe) == "moved"
    assert [state(f, exe) for f in FEATURES if f != feature] == ["off", "off"]
    disable(feature)
    assert state(feature, MOVED) == "off"


def test_other_systems(monkeypatch):
    monkeypatch.setattr(paths, "IS_WINDOWS", False)
    for feature in FEATURES:
        assert state(feature, EXE) == "off"
        disable(feature)
        with pytest.raises(SetupError):
            enable(feature, EXE)


def test_unknown_feature():
    with pytest.raises(ValueError):
        enable("everything", EXE)


# -------------------------------------------------------------------- registry


def test_context_menu_entries(base):
    enable("context_menu", EXE)
    for key in (r"Software\Classes\*\shell", r"Software\Classes\Directory\shell"):
        assert read(base, key + r"\ClearScan") == ("Scan with ClearScan", winreg.REG_SZ)
        assert read(base, key + r"\ClearScan", "Icon")[0] == f'"{EXE}",0'
        assert read(base, key + r"\ClearScan\command") == (f'"{EXE}" "%1"', winreg.REG_SZ)


def test_context_menu_leaves_other_programs_alone(base):
    other = r"Software\Classes\*\shell\OtherApp"
    winreg.CreateKey(HKCU, base + other).Close()
    enable("context_menu", EXE)
    disable("context_menu")
    disable("context_menu")
    winreg.OpenKey(HKCU, base + other).Close()
    for key in winsetup.MENU_KEYS:
        with pytest.raises(FileNotFoundError):
            winreg.OpenKey(HKCU, base + key)


def test_half_a_context_menu_can_be_repaired(base):
    enable("context_menu", EXE)
    winreg.DeleteKey(HKCU, base + winsetup.MENU_KEYS[1] + r"\command")
    assert state("context_menu", EXE) == "moved"
    enable("context_menu", EXE)
    assert state("context_menu", EXE) == "on"


def test_start_with_windows_entry(base):
    winsetup._write(winsetup.RUN_KEY, "OtherApp", "other.exe")
    enable("start_with_windows", EXE)
    assert read(base, winsetup.RUN_KEY, "ClearScan") == (f'"{EXE}" --tray', winreg.REG_SZ)
    disable("start_with_windows")
    assert read(base, winsetup.RUN_KEY, "OtherApp")[0] == "other.exe"


def test_switched_off_in_task_manager(base):
    enable("start_with_windows", EXE)
    with winreg.CreateKey(HKCU, base + winsetup.APPROVED_KEY) as handle:
        winreg.SetValueEx(handle, "ClearScan", 0, winreg.REG_BINARY, b"\x03" + bytes(11))
        assert state("start_with_windows", EXE) == "off"
        winreg.SetValueEx(handle, "ClearScan", 0, winreg.REG_BINARY, b"\x02" + bytes(11))
        assert state("start_with_windows", EXE) == "on"
        winreg.SetValueEx(handle, "ClearScan", 0, winreg.REG_BINARY, b"\x03" + bytes(11))
    enable("start_with_windows", EXE)
    assert state("start_with_windows", EXE) == "on"
    with pytest.raises(FileNotFoundError):
        read(base, winsetup.APPROVED_KEY, "ClearScan")


def test_refused_by_windows(monkeypatch):
    def refuse(*_args, **_options):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(winsetup.winreg, "CreateKeyEx", refuse)
    with pytest.raises(SetupError, match="Access is denied"):
        enable("start_with_windows", EXE)


# -------------------------------------------------------------- scheduled task


@pytest.mark.parametrize("exe", [EXE, UNICODE])
def test_task_definition(scheduler, exe):
    enable("weekly_scan", exe)
    assert not os.path.exists(scheduler.file)
    task = ElementTree.fromstring(scheduler.task)

    def text(path):
        return task.findtext(path, None, NS)

    assert text("t:Actions/t:Exec/t:Command") == exe
    assert text("t:Actions/t:Exec/t:Arguments") == "--quick --tray"
    assert text("t:Principals/t:Principal/t:UserId") == winsetup._user_sid()
    assert text("t:Principals/t:Principal/t:LogonType") == "InteractiveToken"
    assert text("t:Principals/t:Principal/t:RunLevel") == "LeastPrivilege"
    assert text("t:Settings/t:StartWhenAvailable") == "true"
    assert text("t:Settings/t:DisallowStartIfOnBatteries") == "false"
    assert text("t:Settings/t:StopIfGoingOnBatteries") == "false"
    assert text("t:Settings/t:MultipleInstancesPolicy") == "Parallel"
    assert text("t:Settings/t:ExecutionTimeLimit") == "PT0S"
    weekly = "t:Triggers/t:CalendarTrigger/t:ScheduleByWeek/"
    assert task.find(weekly + "t:DaysOfWeek/t:Sunday", NS) is not None
    start = datetime.fromisoformat(text("t:Triggers/t:CalendarTrigger/t:StartBoundary"))
    assert start > datetime.now() and (start.weekday(), start.hour, start.minute) == (6, 12, 0)


@pytest.mark.parametrize(
    ("now", "first"),
    [
        ("2026-12-18T09:00", "2026-12-20T12:00"),  # Friday
        ("2026-12-20T11:59", "2026-12-20T12:00"),  # Sunday morning
        ("2026-12-20T12:00", "2026-12-27T12:00"),  # Sunday noon
        ("2026-12-28T00:00", "2027-01-03T12:00"),  # into the next year
    ],
)
def test_first_weekly_scan_is_never_in_the_past(now, first):
    fromiso = datetime.fromisoformat
    assert winsetup._next_sunday_noon(fromiso(now)) == fromiso(first)


@pytest.mark.parametrize("encoding", ["cp437", "cp850", "cp932", "utf-8", "utf-16"])
def test_task_state_in_any_console_character_set(scheduler, encoding):
    scheduler.encoding = (encoding, "replace")
    for exe in (EXE, UNICODE):
        enable("weekly_scan", exe)
        assert state("weekly_scan", exe) == "on"
        assert state("weekly_scan", MOVED) == "moved"


def test_task_changed_in_the_task_scheduler(scheduler):
    enable("weekly_scan", EXE)
    original = scheduler.task
    scheduler.task = original.replace(EXE.replace("&", "&amp;"), f'"{EXE}"'.replace("&", "&amp;"))
    assert scheduler.task != original and state("weekly_scan", EXE) == "on"
    head, settings = original.split("<Settings>")
    scheduler.task = head + "<Settings>" + settings.replace("<Enabled>true", "<Enabled>false")
    assert state("weekly_scan", EXE) == "off"
    scheduler.task = "not XML at all"
    assert state("weekly_scan", EXE) == "moved"


def test_task_refused(scheduler):
    scheduler.refuse = True
    with pytest.raises(SetupError):
        enable("weekly_scan", EXE)
    assert not os.path.exists(scheduler.calls[-1][4])
    disable("weekly_scan")  # nothing there, so nothing to refuse
    scheduler.refuse = False
    enable("weekly_scan", EXE)
    scheduler.refuse = True
    with pytest.raises(SetupError):
        disable("weekly_scan")


def test_task_scheduler_does_not_answer(monkeypatch):
    def hang(command, **_options):
        raise subprocess.TimeoutExpired(command, 30)

    monkeypatch.setattr(winsetup.subprocess, "run", hang)
    assert state("weekly_scan", EXE) == "off"
    for action in (lambda: enable("weekly_scan", EXE), lambda: disable("weekly_scan")):
        with pytest.raises(SetupError, match="did not answer"):
            action()
