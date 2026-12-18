"""Tests for the list of startup and running programs. Nothing is added to this computer's
startup entries, services, tasks or registry: those tests use made-up data."""

from __future__ import annotations

import ctypes
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import inventory, paths  # noqa: E402
from clearscan.inventory import Entry, Item, files_in_command  # noqa: E402

windows_only = pytest.mark.skipif(not paths.IS_WINDOWS, reason="Windows only")

# --------------------------------------------------------------- command lines

ENV = {
    "SYSTEMROOT": r"C:\Windows",
    "APPDATA": r"C:\Users\Jo Doe\AppData",
    "PF": r"C:\Program Files",
}
SEARCH = [r"C:\Windows\System32", r"C:\Windows", r"C:\Tools"]
SYS = "C:\\Windows\\System32\\"
PS, CMD, RUNDLL = SYS + "powershell.exe", SYS + "cmd.exe", SYS + "rundll32.exe"
APP = r"C:\Program Files\My App\run.exe"
PS1, VBS = r"C:\Users\Jo Doe\AppData\a.ps1", r"C:\Data\b.vbs"
DLL, BAT = r"C:\Data\my lib\evil.dll", r"C:\Data\go now.bat"
DISK = [PS, CMD, RUNDLL, APP, PS1, VBS, DLL, BAT]
DISK += [SYS + n for n in ("wscript.exe", "regsvr32.exe", "mshta.exe", "shell32.dll")]
DISK += [SYS + r"drivers\disk.sys", r"C:\Tools\tool.cmd", r"C:\Tools\py\python3.13.exe"]
DISK += [r"C:\Data\x.txt", r"C:\Data\a,b.js", r"D:\node\node.exe"]


def files(command, disk=DISK):
    known = {p.lower(): p for p in disk}
    found = files_in_command(command, ENV, lambda p: p.lower() in known, SEARCH)
    return [known[f.lower()] for f in found]


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        # the program
        (f'"{APP}" --tray', [APP]),
        (f"{APP} --tray", [APP]),
        (APP, [APP]),
        (r"C:\Program Files\My App\run -x", [APP]),
        (r'"C:\Program Files\My App\run"', [APP]),
        (f'"{APP}', [APP]),
        ("C:/Program Files/My App/run.exe", [APP]),
        (r"%pf%\My App\run.exe /s", [APP]),
        (r'"%PF%\My App\run.exe"', [APP]),
        (r"\??\C:\Program Files\My App\run.exe", [APP]),
        (r"\\?\C:\Program Files\My App\run.exe", [APP]),
        (r"\SystemRoot\System32\drivers\disk.sys", [SYS + r"drivers\disk.sys"]),
        (r"system32\DRIVERS\disk.sys", [SYS + r"drivers\disk.sys"]),
        ("tool --now", [r"C:\Tools\tool.cmd"]),
        ("wscript.exe", [SYS + "wscript.exe"]),
        # arguments count only for programs that run other files
        (rf'"{APP}" "{VBS}"', [APP]),
        (rf'powershell -NoP -w hidden -File "{PS1}"', [PS, PS1]),
        (rf"powershell.exe -File {PS1} -x", [PS, PS1]),
        (r'powershell -c ". $env:APPDATA\a.ps1; exit"', [PS, PS1]),
        (r"""powershell -Command "& '%APPDATA%\a.ps1'" """, [PS, PS1]),
        (rf'cmd /c ""{BAT}" one two"', [CMD, BAT]),
        (rf'"{CMD}" /c start "" "{BAT}"', [CMD, BAT]),
        (rf"cmd.exe /c powershell -File {PS1}&exit", [CMD, PS1, PS]),
        (r"wscript //B //E:vbscript C:\Data\x.txt", [SYS + "wscript.exe", r"C:\Data\x.txt"]),
        (r"wscript C:\Data\a,b.js", [SYS + "wscript.exe", r"C:\Data\a,b.js"]),
        (rf"rundll32 {DLL},Start 1", [RUNDLL, DLL]),
        (rf'rundll32.exe "{DLL}",#1', [RUNDLL, DLL]),
        ("rundll32 shell32,Control_RunDLL", [RUNDLL, SYS + "shell32.dll"]),
        (rf"regsvr32 /s /i:{DLL} shell32.dll", [SYS + "regsvr32.exe", DLL, SYS + "shell32.dll"]),
        ("mshta file:///C:/Data/b.vbs", [SYS + "mshta.exe", VBS]),
        (rf"C:\Tools\py\python3.13.exe -u {VBS}", [r"C:\Tools\py\python3.13.exe", VBS]),
        (rf"D:\node\node --require={VBS}", [r"D:\node\node.exe", VBS]),
        # the host itself is missing, its script is not
        (rf"C:\gone\pwsh.exe -File {PS1}", [PS1]),
        # nothing to find
        ("", []),
        ('"', []),
        ("   ", []),
        (r"%NOPE%\x.exe", []),
        (r"C:\gone\x.exe -a", []),
        ("mshta http://example.test/C/x.hta", [SYS + "mshta.exe"]),
    ],
)
def test_finds_the_files_in_a_command_line(command, expected):
    assert files(command) == expected


def test_shortest_unquoted_path_wins_like_in_windows():
    planted = r"C:\Program.exe"
    assert files(f"{APP} -x", [*DISK, planted]) == [planted]


@pytest.mark.parametrize(
    "command",
    [r"\\evil\share\x.exe", r'cmd /c "\\evil\share\x.bat"', r"\\?\UNC\evil\x.exe"],
)
def test_never_looks_at_network_paths(command):
    asked = []
    files_in_command(command, ENV, lambda p: asked.append(p), [*SEARCH, r"\\evil\tools"])
    assert not [p for p in asked if p.startswith("\\\\")]


def test_absurd_command_line_does_not_stall():
    start = time.monotonic()
    for filler in ("C:\\a b ", "x ", '"', "%", "C:\\"):
        files("cmd /c " + filler * (32000 // len(filler)))
    assert time.monotonic() - start < 10


# ------------------------------------------------------------- made-up computer


@pytest.fixture
def registry(monkeypatch):
    """A registry in a dict: {(hive, key): {name: value}}."""
    fake: dict[tuple[str, str], dict[str, object]] = {}

    def values(hive, key, view=0):
        wanted = (hive, key.lower())
        keys = [v for (h, k), v in fake.items() if (h, k.lower()) == wanted]
        return [pair for found in keys for pair in found.items()]

    def subkeys(hive, key, view=0):
        start = key.lower() + "\\"
        rest = [k[len(start) :] for h, k in fake if h == hive and k.lower().startswith(start)]
        return list(dict.fromkeys(r.split("\\")[0] for r in rest))

    monkeypatch.setattr(inventory, "_values", values)
    monkeypatch.setattr(inventory, "_subkeys", subkeys)
    return fake


USER, MACHINE = inventory.USER, inventory.MACHINE


def test_reads_run_keys(registry):
    registry[USER, inventory.CURRENT_VERSION + r"\Run"] = {"a": "a.exe", "": "hidden.exe", "n": 5}
    registry[MACHINE, inventory.CURRENT_VERSION + r"\RunOnce"] = {"b": "!b.exe"}
    registry[MACHINE, inventory.CURRENT_VERSION + r"\Policies\Explorer\Run"] = {"c": "c.exe"}
    assert set(inventory._run_keys()) == {
        Entry("a.exe", "Starts with Windows (registry: Run)"),
        Entry("hidden.exe", "Starts with Windows (registry: Run)"),
        Entry("b.exe", "Starts with Windows (registry: RunOnce)"),
        Entry("c.exe", "Starts with Windows (registry: Run)"),
    }


def test_reads_services(registry):
    def service(name, sub="", **values):
        registry[MACHINE, f"{inventory.SERVICES}\\{name}{sub}"] = values

    service("Foo", Start=2, Type=16, ImagePath=r"C:\foo.exe", DisplayName="Foo Helper")
    service("Host", Start=2, Type=32, ImagePath="svchost.exe -k x", DisplayName="@x.dll,-1")
    service("Host", r"\Parameters", ServiceDll=r"%SystemRoot%\evil.dll")
    service("Disk", Start=0, Type=1)
    service("Manual", Start=3, Type=16, ImagePath=r"C:\manual.exe")
    service("Odd", Start=2, Type=16, ImagePath=7)
    assert list(inventory._services()) == [
        Entry(r"C:\foo.exe", "Windows service Foo Helper"),
        Entry("svchost.exe -k x", "Windows service Host"),
        Entry(r"%SystemRoot%\evil.dll", "Windows service Host"),
        Entry(r"System32\drivers\Disk.sys", "Windows driver Disk"),
    ]


def test_reads_winlogon_and_debuggers(registry):
    registry[MACHINE, inventory.NT_VERSION + r"\Winlogon"] = {
        "Shell": "explorer.exe, evil.exe",
        "Userinit": r"C:\userinit.exe,",
    }
    key = inventory.NT_VERSION + r"\Image File Execution Options"
    registry[MACHINE, key + r"\sethc.exe"] = {"Debugger": "cmd.exe"}
    registry[MACHINE, key + r"\fine.exe"] = {"Other": 1}
    commands = {e.command.strip() for e in inventory._winlogon()}
    assert commands == {"explorer.exe", "evil.exe", r"C:\userinit.exe", ""}
    assert set(inventory._debuggers()) == {
        Entry("cmd.exe", "Runs in place of sethc.exe (debugger setting)")
    }


TASKS = r"""
<Tasks>
<!-- \Folder\Updater -->
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>a &lt;/Task&gt; b</Description></RegistrationInfo>
  <Actions><Exec><Command>"C:\My Dir\u.exe"</Command><Arguments>-a &amp; b</Arguments>
  <WorkingDirectory>C:\My Dir</WorkingDirectory></Exec><Exec><Command>second.exe</Command></Exec>
  </Actions></Task>
<!-- \Broken -->
<Task><Actions></Oops></Task>
<!-- \Entity -->
<Task><Actions><Exec><Command>&xxe;</Command></Exec></Actions></Task>
<!-- \Doctype -->
<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]>
<Task><Actions><Exec><Command>&xxe;</Command></Exec></Actions></Task>
<!-- \Component -->
<Task><Actions><ComHandler><ClassId>{1-2}</ClassId></ComHandler></Actions></Task>
</Tasks>"""


def test_reads_scheduled_tasks(registry):
    registry[MACHINE, r"SOFTWARE\Classes\CLSID\{1-2}\InprocServer32"] = {"": r"C:\com part.dll"}
    assert list(dict.fromkeys(inventory.read_tasks(TASKS))) == [
        Entry(r'"C:\My Dir\u.exe" -a & b', "Scheduled task Updater", r"C:\My Dir"),
        Entry('"second.exe" ', "Scheduled task Updater"),
        Entry(r"C:\com part.dll", "Scheduled task Component"),
    ]


def test_damaged_shortcuts_are_refused():
    good = struct.pack("<I16xI", 0x4C, 0x01 | 0x02 | 0x20).ljust(0x4C, b"\0")
    for data in (b"", b"MZ" * 60, good, good + b"\xff" * 40, good + b"\2\0\0\0" + b"\1\0"):
        with pytest.raises(ValueError):
            inventory.read_shortcut(data)


@windows_only
def test_startup_folder_and_shortcuts(tmp_path, registry):
    startup, other = tmp_path / "Start Up", tmp_path / "other dir"
    startup.mkdir()
    other.mkdir()
    script = other / "caché script.ps1"
    script.write_text("exit")
    relative = other / "second.vbs"
    relative.write_text("x")
    (startup / "direct.cmd").write_text("exit")
    (startup / "desktop.ini").write_text("")
    (startup / "broken.lnk").write_bytes(b"junk")
    make = (
        "$w = New-Object -ComObject WScript.Shell;"
        "function New-Link($n, $t, $a) { $s = $w.CreateShortcut(\"$env:T_UP\\$n.lnk\");"
        "$s.TargetPath = $t; $s.Arguments = $a; $s.WorkingDirectory = $env:T_DIR; $s.Save() }"
        "New-Link one \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\""
        " ('-File \"' + $env:T_FILE + '\"');"
        "New-Link two \"$env:SystemRoot\\System32\\wscript.exe\" 'second.vbs'"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", make],
        check=True,
        timeout=60,
        creationflags=subprocess.CREATE_NO_WINDOW,
        env={**os.environ, "T_UP": str(startup), "T_DIR": str(other), "T_FILE": str(script)},
    )
    key = inventory.CURRENT_VERSION + r"\Explorer\User Shell Folders"
    registry[USER, key] = {"Startup": str(startup)}
    registry[MACHINE, key] = {"Common Startup": str(tmp_path / "missing")}

    env = {k.upper(): v for k, v in os.environ.items()}
    found = set()
    for entry in inventory._startup_folders():
        assert entry.where == "Starts with Windows (Startup folder)"
        folders = [entry.folder, *inventory._search_folders(env)]
        found |= set(files_in_command(entry.command, env, inventory._is_file, folders))
    names = {os.path.basename(p).lower() for p in found}
    assert names == {
        "direct.cmd", "broken.lnk", "one.lnk", "two.lnk",
        "powershell.exe", "wscript.exe", script.name, "second.vbs",
    }  # fmt: skip


# ---------------------------------------------------------------- the two lists


@windows_only
def test_merges_the_same_file(tmp_path):
    file = tmp_path / "A.exe"
    file.write_bytes(b"x")
    found = [(str(file), w) for w in ("one", "two", "one", "three", "four", "five")]
    found.append((str(file).upper(), "two"))
    assert inventory._merge(found) == [
        Item(os.path.realpath(file), "one; two; three; and 2 more")
    ]


@windows_only
def test_a_broken_source_does_not_hide_the_others(monkeypatch):
    def broken():
        yield Entry(sys.executable, "before")
        raise RuntimeError("boom")

    def fail(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("schtasks", 20)

    monkeypatch.setattr(inventory, "_run_keys", broken)
    monkeypatch.setattr(inventory, "_task_list", fail)
    items = inventory.startup_items()
    assert any("before" in i.where for i in items)
    assert len(items) > 1
    monkeypatch.setattr(inventory, "_process_ids", fail)
    assert inventory.running_programs() == []


def test_empty_outside_windows(monkeypatch):
    monkeypatch.setattr(paths, "IS_WINDOWS", False)
    assert inventory.startup_items() == []
    assert inventory.running_programs() == []


# Failures below say how many entries are wrong, never which: this is the user's own computer.


@windows_only
@pytest.mark.parametrize("source", [inventory.startup_items, inventory.running_programs])
def test_live_lists_are_sound(source):
    start = time.monotonic()
    items = source()
    assert time.monotonic() - start < 15
    assert len(items) > 5
    assert sum(not (os.path.isabs(i.path) and os.path.isfile(i.path)) for i in items) == 0
    assert sum(not i.where for i in items) == 0
    assert len({paths.norm(i.path) for i in items}) == len(items)


@windows_only
def test_live_running_programs_include_this_one():
    # In a virtual environment python.exe starts the real one; ask Windows which this is.
    text = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetModuleFileNameW(None, text, len(text))
    running = {paths.norm(i.path) for i in inventory.running_programs()}
    assert (paths.norm(os.path.realpath(text.value)) in running) is True


@windows_only
def test_both_ways_to_name_a_process_agree():
    pid = os.getpid()
    direct = inventory._image_path(pid)
    assert direct
    assert inventory._protected_image_path(pid, inventory._devices()).lower() == direct.lower()


@windows_only
def test_no_handles_are_left_open():
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

    def handles():
        count = ctypes.c_ulong()
        assert kernel32.GetProcessHandleCount(kernel32.GetCurrentProcess(), ctypes.byref(count))
        return count.value

    inventory.running_programs(), inventory.startup_items()  # loads libraries once
    before = handles()
    for _ in range(3):
        inventory.running_programs(), inventory.startup_items()
    assert handles() - before < 20  # hundreds of processes were opened


# ---------------------------------------------------------- places, for cleanup


def test_entries_know_where_they_are(registry):
    run = inventory.CURRENT_VERSION + r"\Run"
    registry[USER, run] = {"a": "!a.exe"}
    registry[MACHINE, inventory.NT_VERSION + r"\Winlogon"] = {"Shell": "explorer.exe"}
    assert [e.place for e in inventory._run_keys()] == [
        ("registry", USER, str(view), run, "a") for view in inventory.VIEWS
    ]
    assert {e.place for e in inventory._winlogon()} == {()}
    definitions = dict(inventory.task_definitions(TASKS))
    digest = inventory.task_digest(definitions[r"\Folder\Updater"])
    places = [e.place for e in inventory.read_tasks(TASKS) if e.place]
    assert places == [("task", r"\Folder\Updater", "2", digest)] * 2


@windows_only
def test_live_task_list_is_exact():
    text = inventory.exact_task_list()
    assert ("\r" in text) is False
    tasks = inventory.task_definitions(text)
    assert len(tasks) > 5
    assert (tasks == inventory.task_definitions(inventory.exact_task_list())) is True


@windows_only
def test_task_list_falls_back_to_the_simple_way(monkeypatch):
    def run(command, **_options):
        done = isinstance(command, list)
        return subprocess.CompletedProcess(command, int(not done), b"<Tasks>old" if done else b"")

    monkeypatch.setattr(inventory.subprocess, "run", run)
    assert inventory.exact_task_list() == ""
    assert inventory._task_list() == "<Tasks>old"
