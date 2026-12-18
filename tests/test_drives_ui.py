"""Plugging drives in and out, with folders standing in for the drives."""

from __future__ import annotations

import pytest
from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtTest import QTest
from test_ui import app, click, samples, shot, tick, until, window  # noqa: F401 - fixtures

from clearscan import drives
from clearscan.drives import Drive, DriveError
from clearscan.scanner import Progress
from clearscan.ui import drives as ui_drives
from clearscan.ui.floating import ScanPanel


class FakeBlock:
    """Records which drives are blocked. `fails` makes the next ones fail."""

    active: set[str] = set()
    fails = ""

    def __init__(self, drive):
        if FakeBlock.fails:
            raise DriveError(FakeBlock.fails)
        self.root = drive.root
        FakeBlock.active.add(self.root)

    def release(self):
        FakeBlock.active.discard(self.root)


@pytest.fixture
def stick(window, samples, monkeypatch):  # noqa: F811
    """A "drive" whose root is the folder with samples."""
    FakeBlock.active, FakeBlock.fails = set(), ""
    ejected = []
    monkeypatch.setattr(drives, "Block", FakeBlock)
    monkeypatch.setattr(drives, "eject", ejected.append)
    root = str(samples)

    def root_of(path):
        return root if str(path).lower().startswith(root.lower()) else "C:\\"

    monkeypatch.setattr(ui_drives, "root_of", root_of)
    monkeypatch.setattr("clearscan.ui.window.root_of", root_of)
    window.messages = []
    monkeypatch.setattr(window.tray, "showMessage", lambda *a: window.messages.append(a))
    drive = Drive(root, "HOLIDAY", "USB stick", 16_000_000_000, 1, 5)
    monkeypatch.setattr(Drive, "title", property(lambda d: f"E: {d.name}"))
    window.ejected = ejected
    return drive


def card(window, drive):  # noqa: F811
    return window.drives._cards[drive.root]


def plug_in(window, drive):  # noqa: F811
    window.drives._added.emit(drive)
    until(lambda: window.job is None and not window.drives.states[drive.root].busy)


def test_new_drive_is_scanned_and_blocked(window, stick, samples):  # noqa: F811
    window.open_page(6)  # the user is reading the settings
    window.drives._added.emit(stick)
    assert window.job and window.pages.currentWidget() is window.settings_page
    until(lambda: FakeBlock.active)
    r = window.results
    until(lambda: "is blocked" in r.drive.text.text())
    assert window.scan_stack.currentWidget() is r and r.title.text() == "4 threats found"
    assert not r.drive.isHidden()
    shot(window, "11-drive-blocked")
    assert len(list(samples.iterdir())) == 5  # nothing was touched
    window.open_page(1)
    assert "Blocked" in card(window, stick).text.text()
    assert card(window, stick).block.text() == "Unblock"
    shot(window, "12-drives")
    log = "\n".join(window.engine.history.tail())
    assert "DRIVE CONNECTED" in log and "DRIVE BLOCKED" in log


def test_quarantine_opens_the_drive_only_for_that(window, stick, monkeypatch):  # noqa: F811
    plug_in(window, stick)
    during = []
    real = window.engine.quarantine

    def quarantine(chosen):
        during.append(set(FakeBlock.active))
        return real(chosen)

    monkeypatch.setattr(window.engine, "quarantine", quarantine)
    r = window.results
    tick(window, 0)
    click(r.quarantine)
    until(lambda: r.table.rowCount() == 3)
    assert during == [set()] and FakeBlock.active == {stick.root}  # blocked again
    click(r.select_all)
    click(r.quarantine)
    until(lambda: r.table.rowCount() == 0 and not FakeBlock.active)  # nothing bad left: open
    assert r.drive.isHidden()
    assert window.drives.states[stick.root].block is None


def test_drive_blocked_by_the_user_stays_blocked(window, stick):  # noqa: F811
    window.engine.save_setting("scan_drives", False)
    window.drives._added.emit(stick)
    assert window.job is None
    window.open_page(1)
    click(card(window, stick).block)
    until(lambda: FakeBlock.active)
    until(lambda: card(window, stick).block.isEnabled())
    window.drives.threats_changed()
    assert FakeBlock.active
    click(card(window, stick).scan)  # unblocks and scans
    assert window.pages.currentWidget() is window.scan_stack
    until(lambda: window.job is None)


def test_drive_that_cannot_be_blocked(window, stick):  # noqa: F811
    FakeBlock.fails = "A program is using it."
    plug_in(window, stick)
    r = window.results
    until(lambda: "A program is using it." in r.drive.notice.text())
    assert "Do not open" in r.drive.text.text() and r.drive.block.isEnabled()
    assert not window.drives._held


def test_eject(window, stick, monkeypatch):  # noqa: F811
    plug_in(window, stick)
    click(window.results.drive.eject)
    until(lambda: window.ejected == [stick])
    until(lambda: "can be taken out" in window.drives.notice.text())
    assert not FakeBlock.active
    window.drives._removed.emit(stick.root)
    assert window.found == [] and window.drives.states == {}
    assert window.results.title.text() == "Drive taken out"
    assert "4 threats" in window.results.notice.text()
    shot(window, "13-taken-out")


def test_failed_eject_blocks_again(window, stick, monkeypatch):  # noqa: F811
    plug_in(window, stick)

    def in_use(drive):
        raise DriveError("In use.")

    monkeypatch.setattr(drives, "eject", in_use)
    click(window.results.drive.eject)
    until(lambda: "In use." in window.results.drive.notice.text())
    assert FakeBlock.active == {stick.root} and stick.root in window.drives._held


def slow_down(window, monkeypatch, only=""):  # noqa: F811
    """Scans take until the returned event is set or they are stopped."""
    import threading
    import time

    from clearscan.scanner import Detector

    go, real = threading.Event(), Detector.examine

    def examine(self, path, stop=lambda: False):
        while only in path and not go.is_set() and not stop():
            time.sleep(0.01)
        return real(self, path, stop)

    monkeypatch.setattr(Detector, "examine", examine)
    return go


def test_eject_and_pulling_out_during_the_scan(window, stick, monkeypatch):  # noqa: F811
    slow_down(window, monkeypatch)
    window.drives._added.emit(stick)
    window.open_page(1)
    click(card(window, stick).eject)
    until(lambda: window.ejected == [stick])  # the scan stopped first
    assert window.job is None
    window.drives._removed.emit(stick.root)

    window.drives._added.emit(stick)
    assert window.job
    window.drives._removed.emit(stick.root)
    until(lambda: window.job is None)
    assert window.found == [] and not FakeBlock.active and window.scanning_drive is None


def test_drive_waits_for_the_running_scan(window, stick, tmp_path, monkeypatch):  # noqa: F811
    go = slow_down(window, monkeypatch)
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "a.txt").write_text("x")
    window.start_scan("Custom Folder Scan", [str(tmp_path / "other")])
    window.drives._added.emit(stick)
    window.open_page(1)
    assert window.scan_name == "Custom Folder Scan"
    assert "Will be scanned" in card(window, stick).text.text()
    go.set()
    until(lambda: window.scan_name == "Drive Scan (E: HOLIDAY)" and window.job is None)
    assert len(window.found) == 4


def test_clean_drive_only_gets_a_message(window, stick, samples):  # noqa: F811
    for file in samples.iterdir():
        if "clean" not in file.name:
            file.unlink()
    window.hide()
    plug_in(window, stick)
    assert not window.isVisible() and not FakeBlock.active
    assert "no threats found" in window.messages[-1][0]


def test_known_drive_is_listed_but_not_scanned(window, stick):  # noqa: F811
    window.drives._known.emit(stick)
    assert window.job is None and "already connected" in card(window, stick).text.text()


def other_folder(tmp_path, samples, name="3 invoice.pdf.scr"):  # noqa: F811
    folder = tmp_path / "other"
    folder.mkdir()
    (folder / name).write_bytes((samples / name).read_bytes())
    return folder


def test_other_scans_do_not_open_an_infected_drive(window, stick, samples, tmp_path):  # noqa: F811
    plug_in(window, stick)
    folder = other_folder(tmp_path, samples)
    window.start_scan("Custom Folder Scan", [str(folder)])
    until(lambda: window.job is None)
    r = window.results
    assert r.table.rowCount() == 5 and not r.drive.isHidden()
    window._drop([t for t in window.found if t.path.startswith(str(folder))])
    assert FakeBlock.active == {stick.root} and r.title.text() == "4 threats found"


def test_taken_out_during_another_scan_of_it(window, stick, samples):  # noqa: F811
    window.engine.save_setting("scan_drives", False)
    window.drives._added.emit(stick)
    window.start_scan("Custom Scan", [str(samples)])
    assert window.results.name == ""  # nothing has been shown yet
    until(lambda: window.found)
    window.drives._removed.emit(stick.root)
    until(lambda: window.job is None)
    r = window.results
    assert r.title.text() == "Drive taken out" and window.found == []
    assert "4 threats still on it" in r.notice.text()
    r.say("")
    assert "taken out" in r.notice.text()  # other messages do not erase it


def test_failed_eject_during_the_scan_still_blocks(window, stick, monkeypatch):  # noqa: F811
    slow_down(window, monkeypatch, only="clean")  # so the threats are found before the end

    def in_use(drive):
        raise DriveError("In use.")

    monkeypatch.setattr(drives, "eject", in_use)
    window.drives._added.emit(stick)
    until(lambda: window.found)
    window.drives.eject(stick.root)
    until(lambda: FakeBlock.active == {stick.root})
    assert "In use." in window.drives.notice.text()


def test_no_block_or_eject_in_the_middle_of_another_scan(window, stick, samples, monkeypatch):  # noqa: F811
    go = slow_down(window, monkeypatch)
    window.engine.save_setting("scan_drives", False)
    window.drives._added.emit(stick)
    window.start_scan("Custom Scan", [str(samples)])
    for button in (card(window, stick).block, card(window, stick).eject):
        click(button)
        assert "Stop that scan first" in window.drives.notice.text()
    assert window.ejected == [] and not FakeBlock.active
    go.set()
    until(lambda: window.job is None)


def test_ejecting_one_partition_stops_the_scan_of_the_other(window, stick, tmp_path, monkeypatch):  # noqa: F811
    slow_down(window, monkeypatch)
    second = Drive(str(tmp_path / "second"), "PART2", "USB stick", 1, 2, stick.device)
    window.drives._added.emit(stick)
    window.drives._added.emit(second)
    window.drives.eject(second.root)
    until(lambda: window.ejected)
    assert window.ejected[0].device == stick.device


def test_quitting_asks_before_opening_an_infected_drive(window, stick):  # noqa: F811
    plug_in(window, stick)
    window.answer = False
    window.leave()
    assert "Quit and unblock E: HOLIDAY?" in window.questions and not window.finished
    assert FakeBlock.active == {stick.root}
    window.answer = True
    window.leave()
    assert window.finished and not FakeBlock.active
    window.drives._added.emit(stick)  # a late signal
    assert window.job is None


def test_unreadable_drive_is_not_called_clean(window, stick, monkeypatch):  # noqa: F811
    from clearscan.scanner import Detector

    def broken(self, path, stop=None):
        raise OSError("cannot read")

    monkeypatch.setattr(Detector, "examine", broken)
    window.hide()
    plug_in(window, stick)
    assert "scan incomplete" in window.messages[-1][0]
    assert window.results.title.text() == "No threats found so far"
    assert "did not cover everything" in window.drives.states[stick.root].note


def test_rescan_keeps_the_drive_shut_until_it_starts(window, stick, samples, tmp_path, monkeypatch):  # noqa: F811
    plug_in(window, stick)
    go = slow_down(window, monkeypatch)
    window.start_scan("Custom Folder Scan", [str(other_folder(tmp_path, samples, "5 clean file.txt"))])
    window.open_page(1)
    click(card(window, stick).scan)
    assert FakeBlock.active and "Blocked. Will be scanned" in card(window, stick).text.text()
    go.set()
    until(lambda: window.scanning_drive == stick)
    go.clear()
    window.stop_scan()
    until(lambda: window.job is None)
    assert len(window.found) == 4  # what was known before the stopped scan is not forgotten
    until(lambda: FakeBlock.active)


def test_block_by_hand_because_of_threats_ends_with_them(window, stick):  # noqa: F811
    FakeBlock.fails = "A program is using it."
    plug_in(window, stick)
    FakeBlock.fails = ""
    until(lambda: window.results.drive.block.isEnabled())
    click(window.results.drive.block)
    until(lambda: FakeBlock.active and not window.drives.states[stick.root].busy)
    window._drop(list(window.found))
    assert not FakeBlock.active


def test_nothing_is_lost_through_bad_timing(window, stick, samples, tmp_path, monkeypatch):  # noqa: F811
    folder = other_folder(tmp_path, samples)

    def choose(*_):
        window.drives._added.emit(stick)  # plugged in while the question is open
        return str(folder)

    monkeypatch.setattr("clearscan.ui.window.QFileDialog.getExistingDirectory", choose)
    window.custom_scan()
    until(lambda: window.results.table.rowCount() == 5 and window.job is None)

    state = window.drives.states[stick.root]
    until(lambda: not state.busy)
    state.busy = True
    window.results.table.check_all(True)
    window.quarantine_selected()
    assert "One moment" in window.results.notice.text() and len(window.found) == 5
    state.busy = False


# ------------------------------------------------------------ the floating panel


def test_panel_only_during_a_scan_and_out_of_sight(window, stick, monkeypatch):  # noqa: F811
    go = slow_down(window, monkeypatch)
    window.drives._added.emit(stick)
    QTest.qWait(250)
    assert not window.panel.isVisible()  # the window itself shows the scan
    window.showMinimized()
    until(window.panel.isVisible)
    shot(window.panel, "14-panel")
    click(window.panel.open)
    until(lambda: not window.panel.isVisible())
    assert not window.isMinimized()
    window.hide()
    until(window.panel.isVisible)
    click(window.panel.close_button)
    QTest.qWait(250)
    assert not window.panel.isVisible() and window.job  # stays away, and the scan goes on
    go.set()
    until(lambda: window.job is None)
    assert not window.panel.isVisible() and window.isVisible()  # threats bring the window back


def test_panel_stops_the_scan(window, stick, monkeypatch):  # noqa: F811
    slow_down(window, monkeypatch)
    window.hide()
    window.drives._added.emit(stick)
    until(window.panel.isVisible)
    click(window.panel.stop)
    until(lambda: window.job is None)
    assert not window.panel.isVisible()


def test_panel_can_be_dragged_and_remembers_where(app):  # noqa: F811
    places = []
    p = ScanPanel(lambda: None, lambda: None, places.append)
    running = Progress(found=10, done=3, scanned=3, threats=1, listing_done=True, current="E:\\a.txt")
    p.begin("Drive Scan (E: HOLIDAY)")
    p.update_from(running, True)
    start = p.pos()
    QTest.mousePress(p, Qt.MouseButton.LeftButton, pos=QPoint(5, 5))
    QTest.mouseMove(p, QPoint(5, 5) - QPoint(60, 40))
    QTest.mouseRelease(p, Qt.MouseButton.LeftButton, pos=QPoint(5, 5))
    assert p.pos() != start and places == [[p.x(), p.y()]]
    p.hide()

    again = ScanPanel(lambda: None, lambda: None, places.append, places[-1])
    again.update_from(running, True)
    assert again.pos() == p.pos()
    assert again.counts.text() == "3 files, 1 threat"
    again.hide()
    for junk in ("x", [1], [1, "2"], [10**30, 0], {"x": 1}, [50_000, 50_000]):
        other = ScanPanel(lambda: None, lambda: None, places.append, junk)
        other.update_from(running, True)
        assert other.pos() == start
        other.hide()


def test_quiet_weekly_scan_shows_no_panel(window, stick, samples, monkeypatch):  # noqa: F811
    from clearscan import paths

    go = slow_down(window, monkeypatch)
    monkeypatch.setattr(paths, "quick_scan_targets", lambda: [str(samples / "5 clean file.txt")])
    window.hide()
    window._resident = True
    window.handle(["--quick", "--tray"])
    QTest.qWait(250)
    assert window.job and not window.panel.isVisible()
    go.set()
    until(lambda: window.job is None)
    assert not window.finished  # it was open next to the clock before, so it stays
    window.drives._added.emit(stick)  # later scans are shown again
    until(lambda: window.job is None and window.isVisible())


def test_settings_switches(window):  # noqa: F811
    page = window.settings_page
    window.open_page(6)
    assert page.scan_drives.isChecked() and page.block_drives.isChecked()
    click(page.scan_drives)
    assert window.engine.settings["scan_drives"] is False
    assert not page.block_drives.isEnabled() and not window.background
    click(page.scan_drives)
    click(page.block_drives)
    assert window.engine.settings["block_drives"] is False and window.background

