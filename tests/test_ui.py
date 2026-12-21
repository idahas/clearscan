"""Clicks through the real window without showing it.

Set CLEARSCAN_SHOTS to a folder to save a picture of every screen.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PyQt6.QtCore import QPoint, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QCheckBox, QPushButton  # noqa: E402

from clearscan import drives, paths, testfiles  # noqa: E402
from clearscan.app import Engine  # noqa: E402
from clearscan.hashdb import FeedError  # noqa: E402
from clearscan.inventory import Item  # noqa: E402
from clearscan.ui import window as ui  # noqa: E402
from clearscan.ui.single import SingleInstance  # noqa: E402


def until(condition, seconds=20):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        QTest.qWait(10)


def click(widget):
    assert widget.isEnabled(), widget.text()
    # A checkbox reacts on its box and label only, not on the empty space beside them.
    where = QPoint(10, widget.height() // 2) if isinstance(widget, QCheckBox) else QPoint()
    QTest.mouseClick(widget, Qt.MouseButton.LeftButton, pos=where)


def shot(window, name):
    folder = os.environ.get("CLEARSCAN_SHOTS")
    if folder:
        QTest.qWait(50)
        window.grab().save(str(Path(folder) / f"{name}.png"))


class NoDrives:
    def __init__(self, known, added, removed, held): ...

    def start(self): ...

    def stop(self): ...


@pytest.fixture(scope="session")
def app():
    return ui.build_app()  # must stay referenced, or Qt shuts down mid-test


@pytest.fixture
def window(app, tmp_path, monkeypatch):
    monkeypatch.setenv("CLEARSCAN_DATA", str(tmp_path / "state"))
    paths.data_dir.cache_clear()
    monkeypatch.setattr(drives, "DriveWatcher", NoDrives)  # not the sticks in this computer
    engine = Engine()
    w = ui.MainWindow(engine)
    w.questions = []
    w.answer = True

    def ask(parent, title, question, *rest, **kw):
        w.questions.append(question)
        return w.answer

    w.told = []
    monkeypatch.setattr(ui, "confirm", ask)
    monkeypatch.setattr("clearscan.app.cleanup.find", lambda files: {})  # see test_cleanup_ui.py
    monkeypatch.setattr("clearscan.app.lists.find", lambda folder: None)  # no internet in tests
    monkeypatch.setattr(ui, "tell", lambda p, title, text, detail="": w.told.append((text, detail)))
    w.show()
    yield w
    w.close()
    engine.close()
    paths.data_dir.cache_clear()


@pytest.fixture
def samples(tmp_path):
    folder = tmp_path / "samples"
    folder.mkdir()
    for name, (data, _) in testfiles.FILES.items():
        if "eicar" not in name:
            (folder / name).write_bytes(data)
    return folder


def scan(window, folder):
    window.start_scan("Custom Folder Scan", [str(folder)])
    until(lambda: window.job is None)


def tick(window, number):
    window.results.table.item(number, 0).setCheckState(Qt.CheckState.Checked)


def test_dashboard_has_the_three_scans(window, monkeypatch):
    shot(window, "1-dashboard")
    started = []
    monkeypatch.setattr(window, "start_scan", lambda name, targets: started.append((name, targets)))
    monkeypatch.setattr(ui.QFileDialog, "getExistingDirectory", lambda *a: "C:/some/folder")
    buttons = {b.text(): b for b in window.home.findChildren(QPushButton)}
    assert "Check programs" in buttons
    for text in ("Start Quick Scan", "Start Full Scan", "Choose folder…"):
        click(buttons[text])
    assert [n for n, _ in started] == ["Quick Scan", "Full Scan", "Custom Folder Scan"]
    assert str(paths.known_folder("Downloads")).lower() in [t.lower() for t in started[0][1]]


def test_nothing_is_touched_until_confirmed(window, samples):
    before = sorted(p.name for p in samples.iterdir())
    scan(window, samples)
    r = window.results
    assert window.scan_stack.currentWidget() is r
    assert r.title.text() == "4 threats found"
    assert r.table.checked() == []
    assert not r.quarantine.isEnabled() and not r.delete.isEnabled()
    click(r.select_all)
    assert len(r.table.checked()) == 4
    shot(window, "3-results")
    window.answer = False
    click(r.delete)
    until(lambda: window.questions)
    assert "Are you sure" in window.questions[-1]
    assert sorted(p.name for p in samples.iterdir()) == before


def test_quarantine_delete_and_restore(window, samples):
    scan(window, samples)
    r = window.results
    first = r.table.things[0]
    tick(window, 0)
    assert r.quarantine.text() == "Quarantine Selected (1)"
    click(r.quarantine)
    until(lambda: r.table.rowCount() == 3)
    assert not Path(first.path).exists() and "quarantine" in r.notice.text()

    click(r.select_all)
    click(r.delete)
    until(lambda: r.title.text() == "All threats dealt with")
    assert [p.name for p in samples.iterdir()] == ["5 clean file.txt"]
    shot(window, "4-all-handled")

    click(window.nav.button(2))
    q = window.quarantine_page
    assert q.table.rowCount() == 1
    shot(window, "5-quarantine")
    q.table.check_all(True)
    click(q.restore)
    until(lambda: q.table.rowCount() == 0)
    assert Path(first.path).exists()

    scan(window, samples)
    assert r.title.text() == "No threats found"
    assert "1 are on your exclusion list" in r.summary.text()
    shot(window, "6-clean")
    for number, name in ((3, "7-exclusions"), (4, "8-malware-list"), (5, "9-history"), (6, "10-settings")):
        click(window.nav.button(number))
        shot(window, name)
    log = window.history.text.toPlainText()
    for event in ("SCAN STARTED", "THREAT FOUND", "QUARANTINED", "DELETED", "RESTORED"):
        assert event in log


def test_controls_work_for_screen_readers(window, samples):
    scan(window, samples)
    r = window.results
    r.select_all.toggle()  # what assistive tools do instead of a mouse click
    assert len(r.table.checked()) == 4
    tick(window, 0)
    r.table.item(0, 0).setCheckState(Qt.CheckState.Unchecked)
    assert len(r.table.checked()) == 3 and not r.select_all.isChecked()
    window.nav.button(5).toggle()
    assert window.pages.currentWidget() is window.history


def test_failure_is_explained_and_row_stays(window, samples):
    scan(window, samples)
    r = window.results
    Path(r.table.things[0].path).unlink()
    click(r.select_all)
    click(r.quarantine)
    until(lambda: window.told)
    assert "no longer there" in window.told[0][1]
    assert r.table.rowCount() == 1


def test_ignore_false_alarm(window, samples):
    scan(window, samples)
    r = window.results
    name = r.table.things[0].name
    click(r.ignore)
    assert r.table.rowCount() == 3 and name in window.engine.whitelist.entries()[0][2]


def test_window_stays_responsive_while_scanning(window, tmp_path):
    folder = tmp_path / "many"
    folder.mkdir()
    for i in range(3000):
        (folder / f"{i}.txt").write_bytes(os.urandom(4000))
    (folder / "photo.jpg.exe").write_bytes(b"x")
    window.start_scan("Quick Scan", [str(folder)])
    longest, last = 0.0, time.monotonic()
    while window.job is not None:
        QTest.qWait(1)
        longest, last = max(longest, time.monotonic() - last), time.monotonic()
        if window.scan.scanned.text() not in ("0", "3,001"):
            shot(window, "2-scanning")
    assert longest < 0.5
    assert window.results.progress.scanned == 3001


def test_stop_button(window, tmp_path, monkeypatch):
    folder = tmp_path / "many"
    folder.mkdir()
    for i in range(400):
        (folder / f"{i}.txt").write_bytes(b"x")
    monkeypatch.setattr(
        window.engine.detector, "check", lambda p, s: (time.sleep(0.02), ("scanned", None))[1]
    )
    window.start_scan("Full Scan", [str(folder)])
    QTest.qWait(150)
    click(window.scan.stop)
    until(lambda: window.job is None)
    assert window.results.title.text() == "No threats found so far"


def test_update_messages(window, tmp_path, monkeypatch):
    click(window.nav.button(4))
    u = window.updates
    u.key.setText("not a key!")
    click(u.update_now)
    until(lambda: u.notice.text().startswith("Not updated"))
    assert "auth_key" not in window.engine.settings

    monkeypatch.setattr("clearscan.app.download_recent", lambda key: [("d" * 64, "X")])
    u.key.setText("k" * 40)
    click(u.update_now)
    until(lambda: u.notice.text() == "Done. 1 new fingerprint added.")

    bad = tmp_path / "bad.csv"
    bad.write_text("nothing here", "utf-8")
    monkeypatch.setattr(ui.QFileDialog, "getOpenFileName", lambda *a: (str(bad), ""))
    click(u.import_file)
    until(lambda: "No SHA-256" in u.notice.text())
    with pytest.raises(FeedError):
        window.engine.import_hashes(bad)


def test_startup_scan(window, samples, monkeypatch):
    item = Item(str(samples / "3 invoice.pdf.scr"), "Starts with Windows (test)")
    monkeypatch.setattr("clearscan.app.inventory.startup_items", lambda: [item])
    monkeypatch.setattr(
        "clearscan.app.inventory.running_programs", lambda: [Item(item.path, "Running now")]
    )
    click(window.home.startup)
    until(lambda: window.results.title.text() == "1 threat found")
    assert "Starts with Windows (test), Running now" in window.results.detail_path.text()


class FakeWatcher:
    running, problem = True, ""

    def __init__(self, folders, on_file):
        self.on_file = on_file
        FakeWatcher.last = self

    def start(self): ...

    def stop(self):
        self.running = False


def test_watching_downloads(window, samples, monkeypatch):
    monkeypatch.setattr(ui, "FolderWatcher", FakeWatcher)
    monkeypatch.setattr(ui.QSystemTrayIcon, "showMessage", lambda *a: None)
    window.settings_page.refresh()
    window.settings_page.watch.setChecked(True)
    assert window.engine.settings["watch_downloads"] is True
    watcher = FakeWatcher.last

    def arrives(name):
        worker = threading.Thread(target=watcher.on_file, args=(str(samples / name),))
        worker.start()
        worker.join()

    arrives("5 clean file.txt")
    arrives("3 invoice.pdf.scr")
    until(lambda: window.results.table.rowCount() == 1)
    arrives("4 sample ransom note.txt")  # joins the one not dealt with yet
    until(lambda: window.results.table.rowCount() == 2)
    assert (samples / "3 invoice.pdf.scr").exists()

    window.settings_page.watch.setChecked(False)
    assert not watcher.running and window.watcher is None
    assert window.engine.settings["watch_downloads"] is False


def test_watcher_that_cannot_start_is_explained(window, monkeypatch):
    class Broken(FakeWatcher):
        running, problem = False, "No such folder."

    monkeypatch.setattr(ui, "FolderWatcher", Broken)
    window.settings_page.refresh()
    window.settings_page.watch.setChecked(True)
    assert not window.settings_page.watch.isChecked()
    assert window.settings_page.notice.text() == "No such folder."


def test_arguments(window, samples):
    window.handle([str(samples), "--unknown"])
    until(lambda: window.results.title.text() == "4 threats found")


def test_several_files_from_explorer_end_up_in_one_list(window, samples):
    bad = [str(samples / n) for n in ("2 known hash sample.txt", "3 invoice.pdf.scr")]
    window.handle(bad[:1])
    window.handle(bad[1:])
    until(lambda: window.results.table.rowCount() == 2)
    window.handle([str(samples / "4 sample ransom note.txt")])  # later, while two are still open
    until(lambda: window.results.table.rowCount() == 3)
    log = "\n".join(window.engine.history.tail())
    assert log.count("THREAT FOUND") == 3


def test_watcher_that_stops_is_noticed(window, monkeypatch):
    messages = []
    monkeypatch.setattr(ui, "FolderWatcher", FakeWatcher)
    monkeypatch.setattr(ui.QSystemTrayIcon, "showMessage", lambda *a: messages.append(a[1:]))
    assert window.set_watching(True) == ""
    first = FakeWatcher.last
    first.running = False
    window._check_watcher()
    assert window.watcher is FakeWatcher.last is not first and not messages  # simply restarted

    FakeWatcher.last.running, FakeWatcher.last.problem = False, "Folder is gone."
    monkeypatch.setattr(window, "_start_watching", lambda: "Folder is gone.")
    window._check_watcher()
    assert window.watcher is None and "Folder is gone." in messages[0]


def test_quiet_weekly_scan(window, samples, monkeypatch):
    monkeypatch.setattr(paths, "quick_scan_targets", lambda: [str(samples / "5 clean file.txt")])
    left = []
    window.closed.connect(lambda: left.append(True))
    window.hide()
    window.handle(["--quick", "--tray"])
    assert not window.isVisible()
    until(lambda: left)  # nothing found: closes by itself


def test_quiet_scan_shows_itself_when_it_finds_something(window, samples, monkeypatch):
    monkeypatch.setattr(paths, "quick_scan_targets", lambda: [str(samples)])
    window.hide()
    window.handle(["--quick", "--tray"])
    until(lambda: window.isVisible())
    assert window.results.title.text() == "4 threats found"


def test_second_start_hands_over(app, tmp_path):
    first, second = SingleInstance(tmp_path, tmp_path), SingleInstance(tmp_path, tmp_path)
    assert first.hand_over(["--quick"]) == "first"
    got = []
    first.listen(got.append)
    result = []
    sender = threading.Thread(target=lambda: result.append(second.hand_over(["C:/ünï & co"])))
    sender.start()
    until(lambda: got and result)
    sender.join()
    assert got == [["C:/ünï & co"]] and result == ["sent"]
    first.close()
    assert second.hand_over([]) == "first"  # the other one is gone
    second.close()


def test_start_while_another_copy_is_closing_or_stuck(app, tmp_path, monkeypatch):
    monkeypatch.setattr("clearscan.ui.single.START_UP", 0.5)
    first, second = SingleInstance(tmp_path, tmp_path), SingleInstance(tmp_path, tmp_path)
    assert first.hand_over([]) == "first"
    first.listen(lambda args: None)
    first.stop_listening()
    assert second.hand_over([]) == "silent"
    first.close()
    assert second.hand_over([]) == "first"
    second.close()


def test_copies_in_other_folders_hand_over_too(app, tmp_path):
    first = SingleInstance(tmp_path / "Downloads", tmp_path)
    second = SingleInstance(tmp_path / "Desktop", tmp_path)
    assert first.hand_over([]) == "first"
    got = []
    first.listen(got.append)
    result = []
    sender = threading.Thread(target=lambda: result.append(second.hand_over(["--quick"])))
    sender.start()
    until(lambda: got and result)
    sender.join()
    assert got == [["--quick"]] and result == ["sent"]
    first.close()


def test_an_older_version_of_the_same_copy_hands_over(app, tmp_path):
    new = SingleInstance(tmp_path / "data", tmp_path)
    assert new.hand_over([]) == "first"
    got = []
    new.listen(got.append)
    old = SingleInstance(tmp_path / "data", tmp_path / "elsewhere")
    old._name = new._legacy  # what versions up to 2.3.1 use
    result = []
    sender = threading.Thread(target=lambda: result.append(old.hand_over(["C:/x"])))
    sender.start()
    until(lambda: got and result)
    sender.join()
    assert got == [["C:/x"]] and result == ["sent"]
    new.close()


def test_an_open_older_version_is_found(monkeypatch, tmp_path):
    from clearscan import inventory
    from clearscan.ui import single

    files = {1: r"C:\a\ClearScan-2.0.1.exe", 2: r"C:\b\ClearScan.old", 3: r"C:\c\ClearScan.exe",
             4: r"C:\d\other.exe"}
    versions = {files[1]: ("ClearScan", (2, 0, 1, 0)), files[2]: ("ClearScan", (2, 3, 1, 0)),
                files[3]: ("ClearScan", (2, 3, 2, 0)), files[4]: ("Other", (2, 1, 0, 0))}
    monkeypatch.setattr(single.paths, "IS_WINDOWS", True)
    monkeypatch.setattr(inventory, "_process_ids", lambda: list(files))
    monkeypatch.setattr(inventory, "_image_path", lambda pid: files[pid])
    monkeypatch.setattr(single, "file_version", lambda f: versions[f])
    assert single.older_copy(Path(files[2]), wait=0) == ("2.0.1", files[1])
    del files[1]
    assert single.older_copy(Path(files[2]), wait=0) is None  # 2.3.2 and later share the name
    assert single.older_copy(None, wait=0) == ("2.3.1", files[2])


def test_daily_update(window, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "clearscan.app.download_recent", lambda key: calls.append(key) or [("e" * 64, "X")]
    )
    window.update_if_due()  # no key yet
    window.engine.save_setting("auth_key", "k" * 40)
    window.update_if_due()
    until(lambda: "last_download" in window.engine.settings)
    until(lambda: not window.engine.update_is_due())
    window.update_if_due()
    assert calls == ["k" * 40]
    window.engine.save_setting("last_download", "2020-01-01T00:00:00")
    assert window.engine.update_is_due()
    window.engine.save_setting("auto_update", False)
    assert not window.engine.update_is_due()


def test_show_in_folder_starts_the_explorer_of_windows(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(ui.subprocess, "Popen", lambda line, executable: calls.append(executable))
    ui.show_in_folder(str(tmp_path))
    assert os.path.isabs(calls[0]) and paths.in_system_dir(calls[0])


def test_results_survive_when_nothing_can_be_saved(window, samples, monkeypatch):
    def fail(*_):
        raise PermissionError(13, "in use")

    monkeypatch.setattr("clearscan.app.write_json", fail)
    monkeypatch.setattr(window.engine.history, "path", samples / "missing" / "log.txt")
    window.start_scan("Custom Scan", [str(samples)])
    until(lambda: window.job is None)
    assert window.results.title.text() == "4 threats found"


def test_errors_are_shown_instead_of_ending_the_program(window, monkeypatch):
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    ui.report_crashes(window)
    try:
        raise ZeroDivisionError("test")
    except ZeroDivisionError as exc:
        sys.excepthook(type(exc), exc, exc.__traceback__)
    assert "ZeroDivisionError" in window.told[0][1]
    assert "PROBLEM" in window.engine.history.tail()[-1]


def test_quarantine_during_a_later_scan_does_not_spoil_the_log(window, samples):
    window.handle([str(samples / "3 invoice.pdf.scr")])
    until(lambda: window.results.table.rowCount() == 1)
    old = window.found[0]
    window.start_scan("Custom Scan", [str(samples / "4 sample ransom note.txt")], keep=True)
    window._drop([old])  # what happens when quarantining it finishes now
    until(lambda: window.job is None)
    assert len(window.found) == 1 and window.engine.settings["last_scan"]["threats"] == 1


def test_result_that_arrives_after_closing_is_dropped(window):
    late, go = [], threading.Event()
    ui.in_background(window, lambda: go.wait(5), lambda *a: late.append(a), online=True)
    window.close()
    go.set()
    assert ui.online_pool().waitForDone(5000)
    QTest.qWait(50)
    assert not late


def test_only_clearscans_own_unchanged_files_are_left_out(window, tmp_path):
    import hashlib
    from types import SimpleNamespace

    from clearscan.lists import Part

    engine, bad = window.engine, testfiles.FILES["4 sample ransom note.txt"][0]
    folder = engine.data / "lists"
    folder.mkdir(exist_ok=True)
    rules = folder / "rules-0123.txt"
    rules.write_bytes(bad)  # full of malware patterns, like the real rules
    part = Part("rules-0123.txt", len(bad), hashlib.sha256(bad).hexdigest())
    engine.lists = SimpleNamespace(hashes=part, rules=part)
    assert engine.check_new_file(str(rules)) is None
    (engine.data / "scan_history.log").write_bytes(bad)
    assert engine.check_new_file(str(engine.data / "scan_history.log")) is None
    planted = [engine.data / "note.txt", folder / "note.txt", engine.data / "quarantine" / "note.txt"]
    for file in planted:
        file.write_bytes(bad)
        assert engine.check_new_file(str(file)), file
    info = engine.data / "quarantine" / "x.json"
    assert not engine.own_file(str(info))
    info.with_suffix(".vault").write_bytes(b"sealed")
    assert engine.own_file(str(info))
    rules.write_bytes(bad + b" ")  # replaced by something else
    assert engine.check_new_file(str(rules))
    window.start_scan("Custom Scan", [str(engine.data)])
    until(lambda: window.job is None)
    found = {Path(t.path).name for t in window.found}
    assert found == {"note.txt", "rules-0123.txt"} and len(window.found) == 4


def test_a_file_matching_many_rules_is_described_briefly(window):
    from clearscan.rules import RuleHit
    from clearscan.scanner import MAX_SHOWN, Detector, Finding, Progress

    hits = [RuleHit(f"R{i}", f"t{i}", "word " * 60, "High") for i in range(40)]
    threat = Detector._threat("x", "0" * 64, 1, Finding(None, hits))
    assert threat.explanation.endswith(f"It also matches {40 - MAX_SHOWN} more patterns.")
    assert threat.matched.endswith(f"and {40 - MAX_SHOWN} more rules") and "R5" not in threat.matched
    window.results.show_result("Test", Progress(finished=True, threats=1), [threat])
    window.results.table.setCurrentCell(0, 0)
    assert window.results.detail_scroll.height() <= ui.DETAIL_HEIGHT
