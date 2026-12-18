"""How updates are offered, downloaded and installed, with a made-up server and .exe."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from PyQt6.QtTest import QTest
from test_ui import app, click, samples, scan, shot, until, window  # noqa: F401 - fixtures

from clearscan import __version__, updater
from clearscan.ui import update as ui_update
from clearscan.updater import Update, UpdateError, UpdateStopped

NEW = Update("99.0.0", "ClearScan-99.0.0.exe", 44_000_000, "0" * 64, "New:\n• One\n• Two")


@pytest.fixture
def server(monkeypatch, tmp_path):
    s = SimpleNamespace(
        newest=NEW, downloads=0, installed=0, dropped=0, problem=None, install_problem=None,
        go=threading.Event(), exe=tmp_path / "ClearScan.exe",
    )
    s.go.set()

    def download(update, exe, stop, progress):
        s.downloads += 1
        progress(40)
        while not s.go.wait(0.01):
            if stop():
                raise UpdateStopped("stopped")
        if s.problem:
            raise UpdateError(s.problem)
        progress(100)

    def install(update, exe):
        if s.install_problem:
            raise UpdateError(s.install_problem)
        s.installed += 1

    monkeypatch.setattr(updater, "own_exe", lambda: s.exe)
    monkeypatch.setattr(updater, "find", lambda: s.newest)
    monkeypatch.setattr(updater, "download", download)
    monkeypatch.setattr(updater, "install", install)
    monkeypatch.setattr(updater, "discard", lambda exe: setattr(s, "dropped", s.dropped + 1))
    yield s
    s.go.set()


@pytest.fixture
def updates(window, server):  # noqa: F811
    window.resident = True  # as after a normal start
    window.messages = []
    window.tray.showMessage = lambda *a: window.messages.append(a[0])
    u = window.app_updates
    u.wait.setInterval(10)  # a "second" of the countdown
    return u


def look(u, report=None):
    u.check(report)
    until(lambda: not u._checking)


def automatic(u):
    u.window_.engine.save_setting("update_mode", "auto")


def test_nothing_is_downloaded_before_the_user_says_yes(window, server, updates):  # noqa: F811
    look(updates)
    view = updates.view
    assert view.isVisible() and "99.0.0 is available" in view.heading.text()
    assert "44 MB" in view.text.text() and __version__ in view.text.text()
    assert view.notes.text() == NEW.notes and not view.bar.isVisible()
    shot(view, "update-1-offer")
    assert server.downloads == 0
    click(view.no)
    assert not view.isVisible() and server.downloads == 0
    assert "available" in window.home.new_version_text.text()  # still offered there
    window.close()
    assert server.installed == 0


def test_yes_downloads_and_restarts(window, server, updates):  # noqa: F811
    server.go.clear()
    look(updates)
    click(updates.view.yes)
    until(lambda: updates.view.bar.value() == 40)
    assert updates.view.bar.isVisible() and "40%" in window.home.new_version_text.text()
    shot(updates.view, "update-2-download")
    server.go.set()
    until(lambda: window.finished)
    assert server.installed == 1
    assert window.restart_exe == server.exe and window.restart_args == []
    assert updates.mode == "ask"


def test_yes_for_ever(window, server, updates):  # noqa: F811
    look(updates)
    updates.view.always.setChecked(True)
    click(updates.view.yes)
    until(lambda: window.finished)
    assert updates.mode == "auto" and server.installed == 1 and server.downloads == 1


def test_asked_once_a_day(window, server, updates):  # noqa: F811
    look(updates)
    updates.view.reject()  # the X in the corner
    look(updates)
    assert not updates.view.isVisible()
    said = []
    look(updates, said.append)  # but always when the user wants to know
    assert updates.view.isVisible() and "available" in said[-1]
    updates.view.reject()
    for when in (datetime.now() - timedelta(hours=25), datetime.now() + timedelta(days=9)):
        window.engine.save_setting(
            "update_asked", {"version": "99.0.0", "when": when.isoformat(timespec="seconds")}
        )
        look(updates)
        assert updates.view.isVisible()
        updates.view.reject()
    window.engine.save_setting("update_asked", ["junk"])
    look(updates)
    assert updates.view.isVisible()


def test_no_question_during_a_scan(window, server, updates):  # noqa: F811
    window.job = object()
    look(updates)
    assert not updates.view.isVisible() and not window.home.new_version.isHidden()
    window.job = None
    look(updates)
    assert updates.view.isVisible()


def test_offer_next_to_the_clock(window, server, updates):  # noqa: F811
    window.tray.isVisible = lambda: True
    window.hide()
    look(updates)
    assert window.messages == ["ClearScan 99.0.0 is available"] and not updates.view.isVisible()
    window.bring_forward()
    assert updates.view.isVisible()
    updates.view.reject()
    window.bring_forward()
    assert not updates.view.isVisible()


def test_cancelled_download(window, server, updates):  # noqa: F811
    server.go.clear()
    look(updates)
    click(updates.view.yes)
    until(lambda: server.downloads == 1)
    click(updates.view.no)
    until(lambda: not updates.downloading)
    assert server.dropped == 1 and updates.ready is None
    assert "available" in window.home.new_version_text.text()
    assert not any("FAILED" in line for line in window.engine.history.tail())


def test_closing_the_progress_window_does_not_cancel(window, server, updates):  # noqa: F811
    server.go.clear()
    look(updates)
    click(updates.view.yes)
    updates.view.reject()
    assert not updates.view.isVisible() and updates.agreed
    click(window.home.new_version_go)
    assert updates.view.isVisible() and updates.view.bar.isVisible()
    server.go.set()
    until(lambda: window.finished)
    assert server.installed == 1


def test_wanted_again_right_after_cancelling(window, server, updates):  # noqa: F811
    server.go.clear()
    look(updates)
    click(updates.view.yes)
    until(lambda: server.downloads == 1)
    updates._stop()
    updates.show_offer()
    QTest.qWait(50)  # the worker has noticed, or will not any more
    click(updates.view.yes)
    server.go.set()
    until(lambda: window.finished)
    assert server.installed == 1


def test_failed_download_can_be_tried_again(window, server, updates):  # noqa: F811
    server.problem = "The server was struck by lightning."
    look(updates)
    click(updates.view.yes)
    until(lambda: "did not work" in updates.view.heading.text())
    assert "lightning" in updates.view.text.text() and __version__ in updates.view.text.text()
    shot(updates.view, "update-4-failed")
    server.problem = None
    click(updates.view.yes)
    until(lambda: window.finished)
    assert server.installed == 1


def test_failed_install_keeps_clearscan_open(window, server, updates):  # noqa: F811
    server.install_problem = "The folder is read-only."
    look(updates)
    click(updates.view.yes)
    until(lambda: "did not work" in updates.view.heading.text())
    assert window.isVisible() and not window.finished and window.restart_exe is None
    assert "read-only" in updates.view.text.text() and updates.offered == NEW
    server.install_problem = None
    click(updates.view.yes)
    until(lambda: window.finished)
    assert server.installed == 1


def test_restart_waits_for_threats_on_the_list(window, server, updates, samples):  # noqa: F811
    look(updates)
    scan(window, samples)
    assert window.found
    click(updates.view.yes)
    until(lambda: "ready" in updates.view.heading.text())
    QTest.qWait(100)
    assert "threats you have not dealt with" in updates.view.text.text()
    assert not window.finished
    shot(updates.view, "update-3-waiting")
    window._drop(window.found)
    until(lambda: window.finished)
    assert server.installed == 1


def test_not_now_installs_when_quitting(window, server, updates):  # noqa: F811
    window.found = ["something"]
    look(updates, print)
    click(updates.view.yes)
    until(lambda: "ready" in updates.view.heading.text())
    click(updates.view.no)
    window.found = []
    QTest.qWait(100)
    assert not window.finished and "when you quit" in window.home.new_version_text.text()
    window.close()
    assert server.installed == 1 and window.restart_exe is None


def test_automatic_restart_counts_down(window, server, updates, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ui_update, "COUNTDOWN", 5)
    automatic(updates)
    look(updates)
    until(lambda: updates._left == 3)
    assert updates.view.isVisible() and "in 3 seconds" in updates.view.text.text()
    shot(updates.view, "update-5-countdown")
    until(lambda: window.finished)
    assert server.installed == 1 and window.restart_args == []


def test_automatic_restart_can_be_put_off(window, server, updates):  # noqa: F811
    automatic(updates)
    look(updates)
    until(lambda: updates.view.isVisible())
    click(updates.view.no)
    QTest.qWait(100)
    look(updates)
    QTest.qWait(50)
    assert not window.finished and not updates.view.isVisible() and server.downloads == 1
    window.close()
    assert server.installed == 1


def test_countdown_stops_for_a_scan(window, server, updates):  # noqa: F811
    automatic(updates)
    look(updates)
    until(lambda: updates._left)
    window._queued = ["x"]
    until(lambda: not updates.view.isVisible())
    assert not updates._left and not window.finished
    window._queued = []
    until(lambda: updates._left)


def test_hidden_window_comes_back_hidden(window, server, updates):  # noqa: F811
    automatic(updates)
    window.hide()
    look(updates)
    until(lambda: window.finished)
    assert window.restart_args == ["--tray"] and server.installed == 1


def test_minimised_window_is_left_alone(window, server, updates):  # noqa: F811
    automatic(updates)
    window.showMinimized()
    look(updates)
    until(lambda: updates.ready)
    QTest.qWait(100)
    assert not updates.view.isVisible() and not window.finished


def test_no_restart_for_a_blocked_drive(window, server, updates):  # noqa: F811
    automatic(updates)
    window.drives.states["E:"] = SimpleNamespace(busy=False, block=object())
    look(updates)
    until(lambda: updates.ready)
    QTest.qWait(100)
    assert not updates.view.isVisible() and "drive is blocked" in window.interrupts()
    window.drives.states.clear()
    until(lambda: updates._left)


def test_no_endless_restarts(window, server, updates):  # noqa: F811
    """The version that was installed still says it is the old one."""
    automatic(updates)
    window.engine.save_setting("update_tried", "99.0.0")
    look(updates)
    QTest.qWait(50)
    assert server.downloads == 0 and not window.home.new_version.isHidden()
    click(window.home.new_version_go)  # the user may still try
    click(updates.view.yes)
    until(lambda: window.finished)


def test_weekly_scan_is_not_restarted(window, server, updates):  # noqa: F811
    automatic(updates)
    window.resident = False
    window.hide()
    look(updates)
    until(lambda: updates.ready)
    QTest.qWait(100)
    assert not window.finished
    window.leave()
    assert server.installed == 1 and window.restart_exe is None


def test_settings(window, server, updates):  # noqa: F811
    window.open_page(6)
    modes = window.settings_page.update_modes
    assert modes["ask"].isChecked()
    modes["off"].click()
    look(updates)
    assert updates.mode == "off" and window.home.new_version.isHidden()
    look(updates, print)  # the button next to it still works
    assert updates.view.isVisible()
    click(updates.view.no)
    assert updates.mode == "off"
    modes["auto"].click()  # already offered, so it begins at once
    until(lambda: updates.ready)
    modes["off"].click()
    assert updates.ready is None and server.dropped and window.home.new_version.isHidden()
    window.close()
    assert server.installed == 0


def test_yes_once_does_not_switch_updates_on(window, server, updates):  # noqa: F811
    updates.set_mode("off")
    look(updates, print)
    click(updates.view.yes)
    until(lambda: window.finished)
    assert updates.mode == "off" and server.installed == 1


def test_switched_off_during_a_download(window, server, updates):  # noqa: F811
    automatic(updates)
    server.go.clear()
    look(updates)
    until(lambda: server.downloads == 1)
    updates.set_mode("off")
    until(lambda: not updates.downloading)
    assert server.dropped == 1 and updates.ready is None and window.home.new_version.isHidden()


@pytest.mark.parametrize("old, mode", [(None, "ask"), (True, "ask"), (False, "off")])
def test_setting_of_earlier_versions(window, updates, old, mode):  # noqa: F811
    if old is not None:
        window.engine.save_setting("app_updates", old)
    assert updates.mode == mode


def test_welcome_after_an_update(window, server, updates):  # noqa: F811
    window.engine.settings.clear()
    updates.welcome()
    assert not updates.view.isVisible()  # first use
    window.engine.save_setting("version", "2.1.0")
    updates.welcome()
    assert updates.view.isVisible() and __version__ in updates.view.heading.text()
    assert updates.view.notes.text() == ui_update.whats_new()
    QTest.qWait(50)
    for text in (updates.view.heading, updates.view.text, updates.view.notes):
        assert text.height() >= text.heightForWidth(text.width())  # nothing is cut off
    assert updates.view.height() < 400
    shot(updates.view, "update-6-welcome")
    click(updates.view.yes)
    updates.welcome()
    assert not updates.view.isVisible()


def test_whats_new_fits_the_release():
    text = ui_update.whats_new()
    assert __version__ in text and len(text) <= 500
