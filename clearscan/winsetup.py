"""Optional Windows settings: the right-click menu, starting with Windows, and a weekly scan.

All are off until the user switches them on. They apply to the current user only and need no
administrator rights. Nothing here writes outside HKEY_CURRENT_USER and one scheduled task.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import subprocess
import tempfile
from datetime import datetime, timedelta
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from . import paths

if paths.IS_WINDOWS:
    import winreg

FEATURES = ("context_menu", "start_with_windows", "weekly_scan")

BASE = ""  # put before every registry path; the tests use it to stay away from the real keys
MENU_KEYS = (
    r"Software\Classes\*\shell\ClearScan",  # files
    r"Software\Classes\Directory\shell\ClearScan",  # folders
)
MENU_TEXT = "Scan with ClearScan"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
# Where Windows notes that the user switched a program off under "Startup apps".
APPROVED_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
RUN_NAME = "ClearScan"

TASK_NAME = "ClearScan weekly scan"
TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"
TASK_TIMEOUT = 30  # seconds


class SetupError(Exception):
    """Message is written for the user."""


def state(feature: str, exe: str) -> str:
    """"on", "off", or "moved": switched on, but for another .exe or incompletely."""
    _check(feature)
    if not paths.IS_WINDOWS:
        return "off"
    if feature == "context_menu":
        return _menu_state(exe)
    if feature == "start_with_windows":
        return _run_state(exe)
    return _task_state(exe)


def enable(feature: str, exe: str) -> None:
    _check(feature)
    if not paths.IS_WINDOWS:
        raise SetupError("This setting is only available on Windows.")
    try:
        if feature == "context_menu":
            for key in MENU_KEYS:
                _write(key, "", MENU_TEXT)
                _write(key, "Icon", f'"{exe}",0')
                _write(key + r"\command", "", _menu_command(exe))
        elif feature == "start_with_windows":
            _write(RUN_KEY, RUN_NAME, _run_command(exe))
            _delete_value(APPROVED_KEY, RUN_NAME)
        else:
            _create_task(exe)
    except OSError as exc:
        raise SetupError(f"Windows did not accept this setting: {exc.strerror or exc}") from exc


def disable(feature: str) -> None:
    _check(feature)
    if not paths.IS_WINDOWS:
        return
    try:
        if feature == "context_menu":
            for key in MENU_KEYS:
                _delete_key(key + r"\command")
                _delete_key(key)
        elif feature == "start_with_windows":
            _delete_value(RUN_KEY, RUN_NAME)
            _delete_value(APPROVED_KEY, RUN_NAME)
        else:
            _delete_task()
    except OSError as exc:
        raise SetupError(f"Windows could not remove this setting: {exc.strerror or exc}") from exc


def _check(feature: str) -> None:
    if feature not in FEATURES:
        raise ValueError(f"unknown feature: {feature}")


def _same(first: str, second: str) -> bool:
    return os.path.normcase(first) == os.path.normcase(second)


# -------------------------------------------------------------------- registry


def _read(key: str, name: str):
    """A value from HKEY_CURRENT_USER, or None. The name "" is the default value of the key."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, BASE + key) as handle:
            return winreg.QueryValueEx(handle, name)[0]
    except OSError:
        return None


def _write(key: str, name: str, text: str) -> None:
    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, BASE + key, access=winreg.KEY_SET_VALUE
    ) as handle:
        winreg.SetValueEx(handle, name, 0, winreg.REG_SZ, text)


def _delete_value(key: str, name: str) -> None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, BASE + key, access=winreg.KEY_SET_VALUE
        ) as handle:
            winreg.DeleteValue(handle, name)
    except FileNotFoundError:
        pass


def _delete_key(key: str) -> None:
    """Deletes one key by its full name. Windows refuses if it has keys below it."""
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, BASE + key)
    except FileNotFoundError:
        pass


def _menu_command(exe: str) -> str:
    return f'"{exe}" "%1"'


def _menu_state(exe: str) -> str:
    commands = [_read(key + r"\command", "") for key in MENU_KEYS]
    if not any(commands):
        return "off"
    return "on" if all(_same(str(c), _menu_command(exe)) for c in commands) else "moved"


def _run_command(exe: str) -> str:
    return f'"{exe}" --tray'


def _run_state(exe: str) -> str:
    command = _read(RUN_KEY, RUN_NAME)
    approved = _read(APPROVED_KEY, RUN_NAME)
    if not command or (isinstance(approved, bytes) and approved and approved[0] & 1):
        return "off"  # an odd first byte: switched off in Task Manager or in Windows Settings
    return "on" if _same(str(command), _run_command(exe)) else "moved"


# -------------------------------------------------------------- scheduled task


def _schtasks(*arguments: str) -> subprocess.CompletedProcess:
    folder = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(folder, len(folder))
    try:
        return subprocess.run(
            [os.path.join(folder.value, "schtasks.exe"), *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TASK_TIMEOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        raise SetupError("The Windows Task Scheduler did not answer. Try again later.") from None


def _task_state(exe: str) -> str:
    try:
        task = _read_task()
    except (SetupError, OSError):
        return "off"
    if task is None:
        return "off"

    def text(path: str) -> str:
        return task.findtext(path, "", {"t": TASK_NAMESPACE}).strip()

    if text("t:Settings/t:Enabled").lower() == "false":
        return "off"  # switched off in the Task Scheduler
    # schtasks replaces letters that the old console character set lacks, so a path with such
    # letters cannot be compared. The mark that _create_task() stored can.
    same = (
        _same(text("t:Actions/t:Exec/t:Command").strip('"'), exe)
        if exe.isascii()
        else text("t:RegistrationInfo/t:Source") == _task_mark(exe)
    )
    return "on" if same else "moved"


def _read_task() -> ElementTree.Element | None:
    """The definition of the weekly task, or None if there is no such task."""
    result = _schtasks("/Query", "/TN", TASK_NAME, "/XML")
    if result.returncode:
        return None
    data = result.stdout
    # The text claims to be UTF-16, but through a pipe it arrives in a one-byte character set.
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", "replace")
    else:
        text = data.decode("ascii", "replace")
    try:
        return ElementTree.fromstring(text.strip())
    except ElementTree.ParseError:
        return ElementTree.Element("unreadable")  # it exists, so offer to write it again


def _create_task(exe: str) -> None:
    handle, name = tempfile.mkstemp(prefix="clearscan-", suffix=".xml")
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(_task_xml(exe, _user_sid(), datetime.now()).encode("utf-16"))
        result = _schtasks("/Create", "/TN", TASK_NAME, "/XML", name, "/F")
    finally:
        os.unlink(name)
    if result.returncode:
        raise SetupError(
            "Windows did not accept the weekly scan. If it was switched on while ClearScan ran "
            "as administrator, start ClearScan as administrator to change it."
        )


def _delete_task() -> None:
    if _read_task() is None:
        return
    if _schtasks("/Delete", "/TN", TASK_NAME, "/F").returncode and _read_task() is not None:
        raise SetupError(
            "Windows did not remove the weekly scan. If it was switched on while ClearScan ran "
            "as administrator, start ClearScan as administrator to change it."
        )


def _task_mark(exe: str) -> str:
    return "ClearScan " + hashlib.sha256(os.path.normcase(exe).encode("utf-8")).hexdigest()


def _next_sunday_noon(now: datetime) -> datetime:
    noon = now.replace(hour=12, minute=0, second=0, microsecond=0)
    noon += timedelta(days=6 - now.weekday())
    return noon if noon > now else noon + timedelta(days=7)


def _task_xml(exe: str, user: str, now: datetime) -> str:
    # - The first date lies in the future: with StartWhenAvailable, a past one could count as
    #   missed and start a scan as soon as the user flips the switch.
    # - Parallel, and no time limit: ClearScan stays in the tray after a scan. Otherwise Windows
    #   would skip the next week because "the task is still running", or end ClearScan.
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="{TASK_NAMESPACE}">
  <RegistrationInfo>
    <Source>{_task_mark(exe)}</Source>
    <Description>Runs a ClearScan quick scan every Sunday.</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>{_next_sunday_noon(now):%Y-%m-%dT%H:%M:%S}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByWeek>
        <DaysOfWeek><Sunday /></DaysOfWeek>
        <WeeksInterval>1</WeeksInterval>
      </ScheduleByWeek>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe)}</Command>
      <Arguments>--quick --tray</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def _user_sid() -> str:
    """The current user as Windows identifies them, which survives renaming the account."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, dword, pointer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
    kernel32.GetCurrentProcess.restype = handle
    kernel32.CloseHandle.argtypes = [handle]
    kernel32.LocalFree.argtypes = [pointer]
    kernel32.LocalFree.restype = pointer
    advapi32.OpenProcessToken.argtypes = [handle, dword, pointer]
    advapi32.GetTokenInformation.argtypes = [handle, ctypes.c_int, pointer, dword, pointer]
    advapi32.ConvertSidToStringSidW.argtypes = [pointer, pointer]

    token = handle()
    token_query, token_user = 0x0008, 1
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        # TOKEN_USER: a pointer to the SID, its attributes, then the SID itself.
        info = (ctypes.c_void_p * 32)()
        size = dword()
        if not advapi32.GetTokenInformation(
            token, token_user, info, ctypes.sizeof(info), ctypes.byref(size)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        text = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(info[0], ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)
