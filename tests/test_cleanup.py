"""Tests for stopping programs and removing startup entries. They never touch the real ones.

Every registry path is redirected below a throw-away key, the Startup folders are temporary ones,
and schtasks.exe is never started. Only programs that a test started itself are ever stopped;
everything that must be refused is checked with a process that does not exist.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from itertools import count
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import cleanup, inventory, paths, system_files  # noqa: E402
from clearscan.cleanup import Program, Startup, find, put_back, remove, stop  # noqa: E402
from clearscan.quarantine import ActionError  # noqa: E402

if sys.platform != "win32":
    pytest.skip("Windows only", allow_module_level=True)

import winreg  # noqa: E402

HKCU = winreg.HKEY_CURRENT_USER
USER, MACHINE, (VIEW64, VIEW32) = inventory.USER, inventory.MACHINE, inventory.VIEWS
RUN, RUN_ONCE, POLICIES = inventory.RUN_KEYS
SHELL_FOLDERS = inventory.CURRENT_VERSION + r"\Explorer\User Shell Folders"
SYSTEM = os.path.join(os.environ["SystemRoot"], "System32")
NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"


def subkeys(key):
    with winreg.OpenKey(HKCU, key) as handle:
        return [winreg.EnumKey(handle, i) for i in range(winreg.QueryInfoKey(handle)[0])]


def delete_tree(key):
    for name in subkeys(key):
        delete_tree(f"{key}\\{name}")
    winreg.DeleteKey(HKCU, key)


def snapshot(key):
    with winreg.OpenKey(HKCU, key) as handle:
        values = [winreg.EnumValue(handle, i) for i in range(winreg.QueryInfoKey(handle)[1])]
    return key, values, [snapshot(f"{key}\\{name}") for name in subkeys(key)]


class FakeScheduler:
    """Stands in for schtasks.exe and the cmd.exe that asks it for the whole list."""

    def __init__(self):
        self.tasks: dict[str, str] = {}
        self.calls: list[list[str]] = []
        self.refuse = False

    def __call__(self, command, **options):
        assert options["creationflags"] == subprocess.CREATE_NO_WINDOW
        assert options["timeout"] and "shell" not in options
        program = os.path.join(SYSTEM, "schtasks.exe").lower()
        if isinstance(command, str):
            cmd, chcp = (os.path.join(SYSTEM, n).lower() for n in ("cmd.exe", "chcp.com"))
            assert command.lower() == (
                f'"{cmd}" /d /s /c ""{chcp}" 65001 >nul & "{program}" /query /xml one"'
            )
            parts = [f"<!-- {name} -->\n{xml}\n" for name, xml in self.tasks.items()]
            text = "<Tasks>\n" + "".join(parts) + "</Tasks>"
            options["stdout"].write(text.replace("\n", "\r\r\n").encode("utf-8"))
            return subprocess.CompletedProcess(command, 0)
        assert command[0].lower() == program
        action, tn, name, *rest = command[1:]
        assert tn == "/TN"
        if action == "/Query":
            assert not rest
            return subprocess.CompletedProcess(command, int(name not in self.tasks), b"", b"")
        self.calls.append(command[1:])
        if self.refuse:
            return subprocess.CompletedProcess(command, 1, b"", b"ERROR: Access is denied.")
        if action == "/Delete":
            assert rest == ["/F"]
            del self.tasks[name]
        else:
            assert action == "/Create" and rest[0] == "/XML" and len(rest) == 2
            assert name not in self.tasks
            text = Path(rest[1]).read_bytes().decode("utf-16")
            assert text.startswith('<?xml version="1.0" encoding="UTF-16"?>\n')
            self.tasks[name] = text.split("\n", 1)[1]
        return subprocess.CompletedProcess(command, 0, b"", b"")


@pytest.fixture(autouse=True)
def base(monkeypatch, tmp_path):
    """Redirects everything. Used by all tests, so that none can reach the real settings."""
    key = f"Software\\ClearScanTest-{uuid.uuid4()}"
    winreg.CreateKey(HKCU, key).Close()
    try:
        monkeypatch.setattr(inventory, "BASE", key + "\\")
        for name in ("APPDATA", "PROGRAMDATA"):
            monkeypatch.setenv(name, str(tmp_path / name))
        for folder in ("mine", "everyone"):
            (tmp_path / folder).mkdir()
        write(USER, SHELL_FOLDERS, "Startup", str(tmp_path / "mine"))
        write(MACHINE, SHELL_FOLDERS, "Common Startup", str(tmp_path / "everyone"))
        yield key
    finally:
        delete_tree(key)


@pytest.fixture(autouse=True)
def scheduler(monkeypatch):
    fake = FakeScheduler()
    monkeypatch.setattr(inventory.subprocess, "run", fake)
    return fake


@pytest.fixture(autouse=True)
def part_of_windows(monkeypatch):
    files: set[str] = set()
    monkeypatch.setattr(system_files, "is_part_of_windows", lambda p: paths.norm(p) in files)
    return files


@pytest.fixture
def evil(tmp_path):
    file = tmp_path / "bad things" / "evil.exe"
    file.parent.mkdir()
    file.write_bytes(b"x")
    return str(file)


@pytest.fixture
def good(tmp_path):
    file = tmp_path / "good.exe"
    file.write_bytes(b"y")
    return str(file)


def write(hive, key, name, data, kind=winreg.REG_SZ, view=VIEW64):
    with inventory.open_key(hive, key, view, winreg.KEY_SET_VALUE, create=True) as handle:
        winreg.SetValueEx(handle, name, 0, kind, data)


def read(hive, key, name, view=VIEW64):
    return cleanup._read_value(hive, view, key, name)


def startups(*files):
    return [s for t in find(files).values() for s in t.startups]


def only(*files) -> Startup:
    (found,) = startups(*files)
    return found


class Saved(list):
    """Takes records like the quarantine does: through a JSON file."""

    def __call__(self, record):
        self.append(json.loads(json.dumps(record)))


def never(_record):
    raise AssertionError("nothing should be saved here")


def broken(_record):
    raise OSError(28, "No space left on device")


def task(*commands, extra=""):
    actions = "".join(
        f"<Exec><Command>{c}</Command><Arguments>{a}</Arguments></Exec>" for c, a in commands
    )
    return f'<Task version="1.2" xmlns="{NAMESPACE}">\n<Actions>{actions}{extra}</Actions>\n</Task>'


# ------------------------------------------------------------------------ find


def test_nothing_to_find(evil):
    assert find([]) == {}
    assert find([evil, "", "\0", r"C:\no\such.exe"]) == {}
    assert not cleanup.Traces()


def test_other_systems(monkeypatch, evil):
    monkeypatch.setattr(paths, "IS_WINDOWS", False)
    assert find([evil]) == {}
    entry = Startup("registry", "", "", ())
    for action in (
        lambda: stop(Program(FakeProcess.pid, evil, 1)),
        lambda: remove(entry, never),
        lambda: put_back({}, evil),
    ):
        with pytest.raises(ActionError, match="on Windows"):
            action()


def test_files_are_found_under_the_name_they_were_given(evil):
    write(USER, RUN, "x", f'"{evil}"')
    odd = evil.upper().replace("\\", "/")
    found = find([odd, evil, evil])
    assert set(found) == {odd, evil} and found[odd] == found[evil]
    assert len(found[evil].startups) == 1


def test_found_even_if_the_file_is_gone_already(evil):
    write(USER, RUN, "x", f'"{evil}" /s')
    write(USER, RUN, "y", f'cmd /c start "" "{evil}"')
    os.remove(evil)
    assert [s.why_not for s in startups(evil)] == ["", ""]


def test_a_broken_source_does_not_hide_the_others(evil, monkeypatch):
    def fail(*_args, **_options):
        raise subprocess.TimeoutExpired("schtasks", 20)

    write(USER, RUN, "x", evil)
    monkeypatch.setattr(inventory.subprocess, "run", fail)
    monkeypatch.setattr(inventory, "_process_ids", fail)
    assert only(evil).kind == "registry"


def test_everything_is_read_once(evil, good, monkeypatch):
    calls = []
    for name in ("_run_keys", "_tasks", "_startup_folders", "_services", "_process_ids"):
        original = getattr(inventory, name)
        monkeypatch.setattr(inventory, name, lambda n=name, o=original: (calls.append(n), o())[1])
    find([evil, good, sys.executable])
    assert len(calls) == len(set(calls)) == 5


# -------------------------------------------------------------------- registry


@pytest.mark.parametrize("key", inventory.RUN_KEYS)
@pytest.mark.parametrize(("hive", "view"), [(USER, VIEW64), (MACHINE, VIEW64), (MACHINE, VIEW32)])
def test_registry_there_and_back(evil, key, hive, view):
    write(hive, key, "Upd", f'"{evil}" -s', view=view)
    write(hive, key, "Other", "other.exe", view=view)
    entry = only(evil)
    assert entry.kind == "registry" and entry.why_not == "" and entry.command == f'"{evil}" -s'
    assert entry.where == f"Starts with Windows (registry: {key.split('\\')[-1]}, “Upd”)"
    saved = Saved()
    remove(entry, saved)
    assert read(hive, key, "Upd", view) is None
    assert read(hive, key, "Other", view) == ("other.exe", winreg.REG_SZ)
    assert startups(evil) == []
    remove(entry, never)  # already gone
    (record,) = saved
    assert put_back(record, evil) == entry.where
    assert read(hive, key, "Upd", view) == (f'"{evil}" -s', winreg.REG_SZ)
    assert put_back(record, evil) == entry.where  # it is there already
    assert only(evil) == entry


def test_the_same_key_in_both_views_counts_once(evil, monkeypatch):
    write(USER, RUN, "x", evil)
    assert only(evil).place[1] == str(VIEW64)
    write(MACHINE, RUN, "x", evil)
    write(MACHINE, RUN, "x", evil, view=VIEW32)
    assert len(startups(evil)) == 3
    for entry in startups(evil):
        remove(entry, Saved())
    assert startups(evil) == []
    # Some keys for all users are shared by both views too. Here they really are the same key.
    original = inventory.open_key
    monkeypatch.setattr(
        inventory, "open_key", lambda h, k, _view, *a, **o: original(h, k, VIEW64, *a, **o)
    )
    write(MACHINE, POLICIES, "x", evil)
    assert only(evil).place[:2] == (MACHINE, str(VIEW64))


def test_expand_strings_keep_their_variables_and_type(evil, monkeypatch):
    monkeypatch.setenv("BAD_PLACE", os.path.dirname(evil))
    write(USER, RUN, "x", r"%BAD_PLACE%\evil.exe", winreg.REG_EXPAND_SZ)
    saved = Saved()
    remove(only(evil), saved)
    put_back(saved[0], evil)
    assert read(USER, RUN, "x") == (r"%BAD_PLACE%\evil.exe", winreg.REG_EXPAND_SZ)


@pytest.mark.parametrize("name", ["", "Zoë 工具 \U0001f600", "a\"b'c\\d%e", " ", "\ud800", "!*x"])
def test_odd_value_names(evil, name):
    write(USER, RUN, name, evil)
    entry, saved = only(evil), Saved()
    assert entry.where.isprintable()
    remove(entry, saved)
    assert read(USER, RUN, name) is None
    put_back(saved[0], evil)
    assert read(USER, RUN, name) == (evil, winreg.REG_SZ)


def test_run_once_marks_are_kept(evil):
    write(USER, RUN_ONCE, "x", f"!{evil}")
    entry, saved = only(evil), Saved()
    remove(entry, saved)
    assert saved[0]["data"] == f"!{evil}"


def test_misleading_characters_are_not_shown(evil):
    write(USER, RUN, "a\u202eb", f'"{evil}" \u202e')
    entry = only(evil)
    assert "\u202e" not in entry.where + entry.command


@pytest.mark.parametrize(
    ("data", "kind"), [("other.exe", winreg.REG_SZ), (None, winreg.REG_EXPAND_SZ)]
)
def test_changed_value_is_left_alone(evil, data, kind):
    write(USER, RUN, "x", evil)
    entry = only(evil)
    write(USER, RUN, "x", data or evil, kind)
    with pytest.raises(ActionError, match="changed"):
        remove(entry, never)
    assert read(USER, RUN, "x") == (data or evil, kind)


def test_value_changed_while_saving(evil):
    write(USER, RUN, "x", evil)
    with pytest.raises(ActionError, match="changed"):
        remove(only(evil), lambda _: write(USER, RUN, "x", "new.exe"))
    assert read(USER, RUN, "x")[0] == "new.exe"


def test_nothing_changes_if_the_record_cannot_be_saved(evil, tmp_path, scheduler):
    write(USER, RUN, "x", evil)
    link = tmp_path / "mine" / "a.url"
    link.write_text(f"[InternetShortcut]\nURL=file:///{evil}")
    scheduler.tasks["\\T"] = task((evil, ""))
    found = startups(evil)
    assert [s.kind for s in found] == ["registry", "task", "shortcut"]

    def refuse(_record):
        raise ActionError("my own message")

    for entry in found:
        with pytest.raises(ActionError, match="nothing was changed"):
            remove(entry, broken)
        with pytest.raises(ActionError, match="my own message"):
            remove(entry, refuse)
    assert startups(evil) == found


def test_too_big_to_undo(evil, monkeypatch):
    monkeypatch.setattr(cleanup, "LIMIT", 50)
    write(USER, RUN, "x", f'"{evil}" {"a" * 60}')
    with pytest.raises(ActionError, match="too unusual"):
        remove(only(evil), never)
    assert read(USER, RUN, "x")


def test_registry_without_administrator_rights(evil, monkeypatch):
    write(MACHINE, RUN, "x", evil)
    entry, saved = only(evil), Saved()
    original = inventory.open_key

    def refuse(hive, key, view, access=winreg.KEY_READ, create=False):
        if access & winreg.KEY_SET_VALUE:
            raise PermissionError(13, "Access is denied")
        return original(hive, key, view, access, create)

    with monkeypatch.context() as patch:
        patch.setattr(inventory, "open_key", refuse)
        with pytest.raises(ActionError, match="administrator"):
            remove(entry, never)
    remove(entry, saved)
    monkeypatch.setattr(inventory, "open_key", refuse)
    with pytest.raises(ActionError, match="administrator"):
        put_back(saved[0], evil)


def test_put_back_never_overwrites(evil):
    write(USER, RUN, "x", evil)
    saved = Saved()
    remove(only(evil), saved)
    write(USER, RUN, "X", "newer.exe")
    with pytest.raises(ActionError, match="different entry"):
        put_back(saved[0], evil)
    assert read(USER, RUN, "x")[0] == "newer.exe"


def test_put_back_when_the_whole_key_is_gone(evil, base):
    write(USER, POLICIES, "x", evil)
    saved = Saved()
    remove(only(evil), saved)
    winreg.DeleteKey(HKCU, f"{base}\\{USER}\\{POLICIES}")
    put_back(saved[0], evil)
    assert read(USER, POLICIES, "x")[0] == evil


# -------------------------------------------------------------- shared entries


def test_entries_that_also_serve_something_else(evil, good, tmp_path, monkeypatch):
    script = tmp_path / "go.bat"
    script.write_text("x")
    (tmp_path / "start").write_text("x")  # like the one that Git for Windows brings
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SHARE", r"\\server\share")
    sole = [
        f'"{evil}" "{good}"',  # an argument of the bad program itself
        f'"{evil}" \\\\server\\share',
        f'cmd /c start "" "{evil}"',
        f'cmd.exe /c ping -n 9 127.0.0.1 & "{evil}"',
        f'rundll32 shell32.dll,ShellExec_RunDLL "{evil}"',
        f"powershell -w hidden -c \"& '{evil}'\"",
        f"cmd /c {evil.replace('\\', '\\\\')}",
    ]
    shared = [
        f'cmd /c "{evil}" & "{good}"',
        f'cmd /c start "" "{evil}" & call "{script}"',
        f'cmd /c start "" "{evil}" & \\\\server\\share\\logon.bat',
        f'cmd /c %SHARE%\\logon.bat & "{evil}"',
        f'cmd /c notepad.exe & "{evil}"',
    ]
    for number, command in enumerate(sole + shared):
        write(USER, RUN, str(number), command)
    found = {int(s.place[3]): s for s in startups(evil)}
    assert sorted(found) == list(range(len(sole + shared)))
    reasons = [found[n].why_not for n in sorted(found)]
    assert reasons == [""] * len(sole) + [cleanup.SHARED] * len(shared)
    first = len(sole)
    # not shared any more if the other file goes as well
    assert {int(s.place[3]): s for s in startups(evil, good)}[first].why_not == ""
    with pytest.raises(ActionError, match="not being removed"):
        remove(found[first], never)
    assert read(USER, RUN, str(first))


def test_parts_of_windows_keep_their_entries(evil, part_of_windows):
    write(USER, RUN, "x", evil)
    part_of_windows.add(paths.norm(evil))
    assert "part of Windows" in only(evil).why_not


def test_risky_entries_are_only_reported(evil, scheduler):
    debugger = inventory.NT_VERSION + r"\Image File Execution Options\sethc.exe"
    write(USER, inventory.NT_VERSION + r"\Winlogon", "Shell", f"explorer.exe, {evil}")
    write(MACHINE, debugger, "Debugger", evil)
    for name, kind in (("Svc", 16), ("Drv", 1)):
        key = f"{inventory.SERVICES}\\{name}"
        write(MACHINE, key, "ImagePath", evil)
        write(MACHINE, key, "Start", 2, winreg.REG_DWORD)
        write(MACHINE, key, "Type", kind, winreg.REG_DWORD)
    write(MACHINE, r"SOFTWARE\Classes\CLSID\{1-2}\InprocServer32", "", evil)
    scheduler.tasks["\\Com"] = task(extra="<ComHandler><ClassId>{1-2}</ClassId></ComHandler>")
    found = startups(evil)
    assert len(found) == 5
    assert {s.where for s in found} == {
        "Starts when you sign in (Winlogon Shell)",
        "Runs in place of sethc.exe (debugger setting)",
        "Windows service Svc",
        "Windows driver Drv",
        "Scheduled task Com",
    }
    for entry in found:
        assert entry.kind == "other" and entry.why_not
        for candidate in (entry, Startup("other", "", "", ())):
            with pytest.raises(ActionError, match="mistake"):
                remove(candidate, never)
    assert startups(evil) == found


# -------------------------------------------------------------- startup folders


def shortcut(target: str, arguments: str = "") -> bytes:
    """A small but valid .lnk file: target and arguments only."""
    start, name = 28, target.encode("mbcs") + b"\0"
    numbers = (start + len(name) + 1, start, 1, 0, start, 0, start + len(name))
    info = b"".join(n.to_bytes(4, "little") for n in numbers) + name + b"\0"
    flags = 0x02 | 0x20 | 0x80
    text = len(arguments).to_bytes(2, "little") + arguments.encode("utf-16-le")
    header = (b"\x4c\0\0\0" + bytes(16) + flags.to_bytes(4, "little")).ljust(0x4C, b"\0")
    return header + info + text


@pytest.mark.parametrize("folder", ["mine", "everyone"])
@pytest.mark.parametrize("name", ["evil.lnk", "Zoë 工具.LNK", "page.url", "wide.url"])
def test_shortcut_there_and_back(tmp_path, evil, folder, name):
    link = tmp_path / folder / name
    if name.endswith(".url"):
        text = "[InternetShortcut]\r\nURL=file:///" + evil.replace("\\", "/").replace(" ", "%20")
        data = text.encode("utf-16" if name == "wide.url" else "ascii")
    else:
        data = shortcut(evil, "-s")
    link.write_bytes(data)
    entry, saved = only(evil), Saved()
    assert entry.kind == "shortcut" and entry.why_not == ""
    assert entry.where == f"Starts with Windows (Startup folder): {name}"
    os.chmod(link, 0o444)  # read-only
    remove(entry, saved)
    assert not link.exists() and startups(evil) == []
    remove(entry, never)  # already gone
    assert put_back(saved[0], evil) == entry.where
    assert link.read_bytes() == data
    put_back(saved[0], evil)  # it is there already
    link.write_bytes(b"newer")
    with pytest.raises(ActionError, match="different entry"):
        put_back(saved[0], evil)
    assert link.read_bytes() == b"newer"


def test_shortcut_rules(tmp_path, evil, good):
    mine = tmp_path / "mine"
    (mine / "web.url").write_text("[InternetShortcut]\nURL=https://example.test/" + evil)
    (mine / "junk.url").write_bytes(b"\xff\xfe\0")
    (mine / "good.lnk").write_bytes(shortcut(good))
    assert startups(evil) == []
    (mine / "both.lnk").write_bytes(shortcut(SYSTEM + r"\cmd.exe", f'/c "{evil}" & "{good}"'))
    assert only(evil).why_not == cleanup.SHARED


def test_bad_file_in_the_startup_folder_is_no_extra_trace(tmp_path, evil):
    direct, link = tmp_path / "mine" / "direct.exe", tmp_path / "mine" / "bad.lnk"
    direct.write_bytes(b"x")
    link.write_bytes(shortcut(evil))
    assert find([str(direct), str(link)]) == {}


def test_changed_shortcut_is_left_alone(tmp_path, evil):
    link = tmp_path / "mine" / "a.lnk"
    link.write_bytes(shortcut(evil))
    entry = only(evil)
    with pytest.raises(ActionError, match="changed"):
        remove(entry, lambda _: link.write_bytes(b"new"))
    with pytest.raises(ActionError, match="changed"):
        remove(entry, never)
    assert link.read_bytes() == b"new"


def test_shortcut_without_administrator_rights(tmp_path, evil, monkeypatch):
    link = tmp_path / "everyone" / "a.lnk"
    link.write_bytes(shortcut(evil))

    def refuse(*_args, **_options):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(cleanup, "_remove", refuse)
    with pytest.raises(ActionError, match="administrator"):
        remove(only(evil), Saved())
    assert link.exists()


# -------------------------------------------------------------- scheduled tasks


@pytest.mark.parametrize("name", ["\\Updater", "\\Some Folder\\Zoë 工具's & 100%"])
def test_task_there_and_back(evil, scheduler, name):
    definition, other = task((evil, "-s ł工")), task(("other.exe", ""))
    scheduler.tasks = {name: definition, "\\Other": other}
    entry, saved = only(evil), Saved()
    assert entry.kind == "task" and entry.why_not == "" and "ł工" in entry.command
    assert entry.where == "Scheduled task " + name.split("\\")[-1]
    remove(entry, saved)
    assert scheduler.tasks == {"\\Other": other}
    assert scheduler.calls == [["/Delete", "/TN", name, "/F"]]
    assert saved == [{"kind": "task", "name": name, "xml": definition}]
    remove(entry, never)  # already gone
    assert put_back(saved[0], evil) == entry.where
    assert scheduler.tasks == {"\\Other": other, name: definition}
    assert not os.path.exists(scheduler.calls[-1][4])
    put_back(saved[0], evil)  # it is there already
    scheduler.tasks[name] = other
    with pytest.raises(ActionError, match="different entry"):
        put_back(saved[0], evil)
    assert scheduler.tasks[name] == other


def test_tasks_with_several_actions(evil, good, scheduler):
    component = "<ComHandler><ClassId>{1-2}</ClassId></ComHandler>"
    scheduler.tasks = {
        "\\mixed": task((evil, ""), (good, "")),
        "\\missing": task((evil, ""), (r"C:\gone.exe", "")),
        "\\component": task((evil, ""), extra=component),
        "\\all bad": task((evil, "1"), ("cmd", f'/c "{evil}" 2')),
        "\\shared": task(("cmd", f'/c "{evil}" &amp; "{good}"')),
    }
    entries = startups(evil)
    assert {s.place[0][1:]: s.why_not for s in entries} == {
        "mixed": cleanup.SEVERAL,
        "missing": cleanup.SEVERAL,
        "component": cleanup.SEVERAL,
        "all bad": "",
        "shared": cleanup.SHARED,
    }
    assert len(entries) == 5
    assert [s.command.count("evil.exe") for s in entries if not s.why_not] == [2]
    assert {s.why_not for s in startups(evil, good) if s.place[0] == "\\mixed"} == {""}


def test_changed_task_is_left_alone(evil, scheduler):
    scheduler.tasks["\\T"] = task((evil, ""))
    entry = only(evil)
    scheduler.tasks["\\T"] = task((evil, "new"))
    with pytest.raises(ActionError, match="changed"):
        remove(entry, never)
    assert "\\T" in scheduler.tasks


def test_task_refused(evil, scheduler):
    scheduler.tasks["\\T"] = task((evil, ""))
    entry, saved = only(evil), Saved()
    scheduler.refuse = True
    with pytest.raises(ActionError, match="administrator"):
        remove(entry, saved)
    assert "\\T" in scheduler.tasks
    scheduler.tasks = {"\\Other": task(("a", ""))}
    with pytest.raises(ActionError, match="administrator.*password"):
        put_back(saved[0], evil)
    assert not os.path.exists(scheduler.calls[-1][4])


def test_task_scheduler_does_not_answer(evil, scheduler, monkeypatch):
    scheduler.tasks["\\T"] = task((evil, ""))
    entry = only(evil)

    def hang(command, **_options):
        raise subprocess.TimeoutExpired(command, 30)

    for answer in (hang, lambda command, **_: subprocess.CompletedProcess(command, 1)):
        monkeypatch.setattr(inventory.subprocess, "run", answer)
        with pytest.raises(ActionError, match="did not answer"):
            remove(entry, never)
        with pytest.raises(ActionError, match="did not answer"):
            put_back(TASK, NAMED)


# ------------------------------------------------------------- hostile records

NAMED = "C:\\x\\a.exe"  # what the good records start

VALUE = {
    "kind": "registry",
    "hive": USER,
    "view": VIEW64,
    "key": RUN,
    "name": "x",
    "type": 1,
    "data": "a.exe",
}
LINK = {"kind": "shortcut", "path": "{mine}\\x.lnk", "content": "YS5leGU="}
TASK = {"kind": "task", "name": "\\T", "xml": task(("a.exe", ""))}

HOSTILE_VALUES = {
    "kind": ["other", "shortcut", ["registry"], None],
    "hive": ["HKEY_CLASSES_ROOT", "KEY_READ", None, [USER]],
    "key": [
        inventory.CURRENT_VERSION + "\\RunServices",
        inventory.NT_VERSION + "\\Winlogon",
        RUN + "\\..\\x",
        RUN + "\\",
        "",
        {},
    ],
    "view": [0, 0x300, "256", 256.0, True],
    "type": [3, True, "1", None, 1.0],
    "data": [5, None, "a\0b", "a" * (cleanup.LIMIT + 1)],
    "name": [None, "a\0", "a" * 16384],
}
HOSTILE_LINKS = {
    "path": [
        "{mine}\\..\\x.lnk",
        "{mine}\\..\\mine\\x.lnk",
        "{mine}\\sub\\x.lnk",
        "{mine}/x.lnk",
        "{mine}\\x.exe",
        "{mine}\\x.lnk.",
        "{mine}\\x.exe:a.lnk",
        "{mine}\\x.exe\0.lnk",
        "{mine}\\.lnk",
        "{mine}",
        "\\\\?\\{mine}\\x.lnk",
        "C:\\x.lnk",
        "\\x.lnk",
        "x.lnk",
        "",
        7,
    ],
    "content": [None, "A", "A$AA", "ÄÄÄÄ", "A" * (cleanup.LIMIT * 2)],
}
HOSTILE_TASKS = {
    "name": [
        "T",
        "",
        "\\",
        "\\a\\",
        "\\..\\T",
        "\\a/b",
        '\\a" /F',
        "\\a\nb",
        "\\a\\\\b",
        "\\" + "a" * 260,
        "/T",
        "\\a\0",
        1,
    ],
    "xml": [
        "",
        "<Task>",
        "<Task/>",
        "<Tasks/>",
        "<Task\ud800/>",
        f'<Task xmlns="{NAMESPACE}"/>',
        '<!DOCTYPE Task [<!ENTITY a "b">]>' + TASK["xml"],
        TASK["xml"] + " " * cleanup.LIMIT,
        None,
        b"x",
    ],
}


@pytest.mark.parametrize(
    ("record", "changes"),
    [(VALUE, HOSTILE_VALUES), (LINK, HOSTILE_LINKS), (TASK, HOSTILE_TASKS)],
    ids=["registry", "shortcut", "task"],
)
def test_hostile_records(record, changes, tmp_path, base, scheduler):
    def files():
        return sorted(tmp_path.rglob("*"))

    before = snapshot(base), files()
    for name, values in changes.items():
        for value in values:
            hostile = {
                k: v.replace("{mine}", str(tmp_path / "mine")) if isinstance(v, str) else v
                for k, v in {**record, name: value}.items()
            }
            with pytest.raises(ActionError, match="damaged"):
                put_back(hostile, NAMED)
            assert (snapshot(base), files()) == before, (name, str(value)[:40])
    assert not scheduler.calls and not scheduler.tasks


def test_hostile_records_differ_from_good_ones_in_one_point_only(tmp_path, scheduler):
    scheduler.tasks["\\Other"] = task(("a", ""))
    link = tmp_path / "mine" / "x.lnk"
    put_back(VALUE, NAMED)
    put_back(TASK, NAMED)
    put_back({**LINK, "path": str(link)}, NAMED)
    assert read(USER, RUN, "x") == ("a.exe", 1) and "\\T" in scheduler.tasks
    assert link.read_bytes() == b"a.exe"


@pytest.mark.parametrize("record", [None, [], "x", 5, {}, {"kind": "registry"}, {"kind": "task"}])
def test_records_that_are_none(record):
    with pytest.raises(ActionError, match="damaged"):
        put_back(record, NAMED)


# ------------------------------------------------------------- running programs


@pytest.fixture
def running(tmp_path):
    """A harmless program of our own: a copy of ping.exe that waits for minutes."""
    copy = tmp_path / "evil ping.exe"
    shutil.copyfile(os.path.join(SYSTEM, "ping.exe"), copy)
    started = []

    def start():
        process = subprocess.Popen(
            [str(copy), "-n", "300", "127.0.0.1"],
            stdout=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        started.append(process)
        return process

    yield str(copy), start
    for process in started:
        process.kill()
        process.wait(10)


def test_finds_and_stops_a_program(running):
    path, start = running
    first, second = start(), start()
    found = {p.pid: p for p in find([path])[path].programs}
    assert set(found) == {first.pid, second.pid}
    assert all(paths.norm(p.path) == paths.norm(path) and p.started for p in found.values())
    stop(found[first.pid])
    assert first.wait(0) == 1 and second.poll() is None
    stop(found[first.pid])  # already gone
    stop(found[second.pid])
    os.remove(path)  # at once: the file is no longer in use
    assert find([path]) == {}


def test_a_program_that_has_ended_is_not_listed(running):
    path, start = running
    process = start()
    (program,) = find([path])[path].programs
    process.kill()
    process.wait(10)  # the Popen object still holds a handle, so Windows still knows the number
    assert find([path]) == {}
    stop(program)


def test_reused_process_number(running):
    path, start = running
    process = start()
    (program,) = find([path])[path].programs
    stop(Program(program.pid, program.path, program.started - 1))  # that one is gone
    with pytest.raises(ActionError, match="changed"):
        stop(Program(program.pid, r"C:\other.exe", program.started))
    with pytest.raises(ActionError, match="administrator"):
        stop(Program(program.pid, program.path, 0))
    assert process.poll() is None


class FakeProcess:
    """A process that does not exist, so that a mistake in a test cannot end a real one."""

    pid = 0x7FFFFFF1  # not a multiple of four, so Windows never uses it

    def __init__(self, monkeypatch):
        self.path = r"C:\evil.exe"
        self.access = cleanup.QUERY | cleanup.TERMINATE | cleanup.SYNCHRONIZE
        self.critical, self.ends, self.allowed, self.ended = False, True, True, False
        self.terminated = 0
        self.handles: set[int] = set()
        numbers = count(1)

        def open_process(pid, access):
            assert pid == self.pid
            if access & ~self.access:
                return 0, 5
            self.handles.add(handle := next(numbers))
            return handle, 0

        def terminate(handle):
            assert handle in self.handles
            self.terminated += 1
            self.ended = self.ends and self.allowed
            return self.allowed

        for name, fake in {
            "_open": open_process,
            "_close": self.handles.remove,
            "_times": lambda handle: (77, 0),
            "_image": lambda handle: self.path,
            "_is_critical": lambda handle: self.critical,
            "_wait": lambda handle, milliseconds: self.ended,
            "_terminate": terminate,
        }.items():
            monkeypatch.setattr(cleanup, name, fake)

    def stop(self, pid=pid, started=77):
        try:
            stop(Program(pid, self.path, started))
        finally:
            assert not self.handles


@pytest.fixture
def process(monkeypatch):
    return FakeProcess(monkeypatch)


def test_fake_process_can_be_stopped(process):
    process.stop()
    assert process.terminated == 1


def test_refuses_what_windows_needs(process, part_of_windows):
    process.critical = True
    with pytest.raises(ActionError, match="part of Windows"):
        process.stop()
    process.critical = False
    part_of_windows.add(paths.norm(process.path))
    with pytest.raises(ActionError, match="part of Windows"):
        process.stop()
    for pid in (0, 4):
        with pytest.raises(ActionError, match="Windows itself"):
            process.stop(pid=pid)
    assert process.terminated == 0


def test_refuses_clearscan_itself(process, monkeypatch):
    for name in ("getpid", "getppid"):
        with monkeypatch.context() as patch:
            patch.setattr(cleanup.os, name, lambda: process.pid)
            with pytest.raises(ActionError, match="ClearScan itself"):
                process.stop()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", process.path.upper())
    with pytest.raises(ActionError, match="ClearScan itself"):
        process.stop()
    assert process.terminated == 0


def test_stopping_without_administrator_rights(process):
    process.allowed = False
    with pytest.raises(ActionError, match="administrator"):
        process.stop()
    assert process.terminated == 1
    process.access = cleanup.QUERY
    with pytest.raises(ActionError, match="administrator"):
        process.stop()
    process.stop(started=76)  # the number belongs to another program now
    process.access = 0
    with pytest.raises(ActionError, match="administrator"):
        process.stop()
    assert process.terminated == 1


def test_program_that_does_not_end(process):
    process.ends = False
    with pytest.raises(ActionError, match="did not end in time"):
        process.stop()


def test_unknown_counts_as_critical(monkeypatch):
    class Dll:
        IsProcessCritical = staticmethod(lambda *_: 0)

    monkeypatch.setattr(cleanup, "_kernel32", lambda: Dll)
    assert cleanup._is_critical(1) is True


def test_programs_windows_does_not_let_us_open(monkeypatch, evil):
    monkeypatch.setattr(inventory, "_process_ids", lambda: [FakeProcess.pid])
    monkeypatch.setattr(inventory, "_image_path", lambda pid: "")
    monkeypatch.setattr(inventory, "_protected_image_path", lambda pid, devices: evil)
    monkeypatch.setattr(cleanup, "_open", lambda pid, access: (0, 5))
    assert find([evil])[evil].programs == (Program(FakeProcess.pid, evil, 0),)


def test_messages_are_plain():
    texts = [v for k, v in vars(cleanup).items() if k.isupper() and isinstance(v, str) and " " in v]
    assert len(texts) > 8
    for text in texts:
        assert text.endswith(".") and not re.search(r"(?i)regist|process|handle|xml|json", text)
