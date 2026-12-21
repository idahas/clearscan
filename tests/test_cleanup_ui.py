"""Cleaning up around a file, and ClearScan's own lists, through the real window.

Programs, startup entries and downloads are stand-ins: nothing of this computer is touched."""

from __future__ import annotations

import gzip
import sqlite3
import threading
from dataclasses import replace
from pathlib import Path

import pytest
from test_ui import app, click, samples, scan, tick, until, window  # noqa: F401 - fixtures

from clearscan import cleanup, lists, paths
from clearscan.app import OWN_LIST, Plan
from clearscan.cleanup import Program, Startup, Traces
from clearscan.hashdb import HashDatabase
from clearscan.quarantine import ActionError
from clearscan.ui import window as ui

ENTRY = Startup("registry", "Registry: Run", "evil.exe", ("evil",), "")
RECORD = {"kind": "registry", "name": "evil"}


@pytest.fixture
def traces(window, samples, monkeypatch):  # noqa: F811
    """The first threat runs and starts with Windows."""
    scan(window, samples)
    threat = window.results.table.things[0]
    program = Program(4321, threat.path, 1)
    found = {threat.path: Traces((program,), (ENTRY,))}
    window.steps, window.asked = [], []
    window.plan = Plan((program,), (ENTRY,))
    steps = window.steps

    def remove(entry, save):
        assert not Path(threat.path).exists()  # only once the file is gone
        save(RECORD)
        steps.append("remove")

    def ask(parent, threats, seen, delete):
        window.asked.append(delete)
        return window.plan

    def put_back(record, file):
        assert record == RECORD and file == threat.path and Path(threat.path).exists()
        steps.append("put back")
        return "evil"

    monkeypatch.setattr(cleanup, "find", lambda files: found)
    monkeypatch.setattr(cleanup, "stop", lambda p: steps.append("stop"))
    monkeypatch.setattr(cleanup, "remove", remove)
    monkeypatch.setattr(cleanup, "put_back", put_back)
    monkeypatch.setattr(ui, "ask_clean_up", ask)
    return threat


def test_program_is_stopped_and_startup_comes_back_with_the_file(window, traces):  # noqa: F811
    r, q = window.results, window.quarantine_page
    tick(window, 0)
    click(r.quarantine)
    until(lambda: r.table.rowCount() == 3)
    assert window.steps == ["stop", "remove"] and window.asked == [False] and not window.told
    window.open_page(2)
    q.table.check_all(True)
    click(q.restore)
    until(lambda: q.table.rowCount() == 0)
    assert window.steps[2:] == ["put back"] and Path(traces.path).exists()
    assert not list(window.engine.vault.folder.glob("*.startup"))
    log = "\n".join(window.engine.history.tail())
    for event in ("STOPPED", "STARTUP REMOVED", "STARTUP RESTORED"):
        assert event in log


def test_cancel_changes_nothing(window, traces):  # noqa: F811
    window.plan = None
    tick(window, 0)
    for choice in (window.results.quarantine, window.results.delete):
        click(choice)
        until(lambda: window.results.quarantine.isEnabled())
    assert window.asked == [False, True] and window.steps == [] and Path(traces.path).exists()


def test_only_what_was_ticked_is_cleaned_up(window, traces):  # noqa: F811
    window.plan = Plan()
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.table.rowCount() == 3)
    assert window.steps == []


def test_deleting_asks_once_and_keeps_no_record(window, traces):  # noqa: F811
    tick(window, 0)
    click(window.results.delete)
    until(lambda: window.results.table.rowCount() == 3)
    assert window.asked == [True] and window.questions == []
    assert window.steps == ["stop", "remove"]
    assert not list(window.engine.vault.folder.glob("*.startup"))


def test_program_that_cannot_be_stopped_keeps_its_file(window, traces, monkeypatch):  # noqa: F811
    def stop(program):
        raise ActionError("Run ClearScan as administrator.")

    monkeypatch.setattr(cleanup, "stop", stop)
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.told)
    assert "administrator" in window.told[0][1]
    assert Path(traces.path).exists() and window.steps == []


def test_entry_of_two_files_goes_only_with_both(window, traces, monkeypatch):  # noqa: F811
    engine = window.engine
    first, second = window.results.table.things[:2]
    found = {t.path: Traces((), (ENTRY,)) for t in (first, second)}
    changed = replace(first, sha256="0" * 64)
    outcome = engine.quarantine([changed, second], found, Plan((), (ENTRY,)))
    assert window.steps == [] and outcome.done == [second]
    assert "also starts a file" in outcome.leftovers[0][1]
    assert "still start with Windows" in outcome.failed[0][1]


def test_both_files_remember_their_common_entry(window, traces, monkeypatch):  # noqa: F811
    first, second = window.results.table.things[:2]
    found = {t.path: Traces((), (ENTRY,)) for t in (first, second)}
    assert len(window.engine.quarantine([first, second], found, Plan((), (ENTRY,))).done) == 2
    vault = window.engine.vault
    assert window.steps == ["remove"]
    assert [vault.startup_records(i) for i in vault.items()] == [[RECORD], [RECORD]]


def test_file_stays_in_quarantine_if_only_an_administrator_can_undo(window, traces, monkeypatch):  # noqa: F811
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.table.rowCount() == 3)
    engine, real = window.engine, cleanup.put_back

    def denied(record, file):
        raise ActionError("Start ClearScan as administrator and try again.")

    monkeypatch.setattr(cleanup, "put_back", denied)
    monkeypatch.setattr(cleanup, "is_admin", lambda: False)
    outcome = engine.restore(engine.vault.items(), False)
    assert "administrator" in outcome.failed[0][1] and not Path(traces.path).exists()
    assert engine.vault.startup_records(engine.vault.items()[0]) == [RECORD]
    monkeypatch.setattr(cleanup, "put_back", real)
    assert engine.restore(engine.vault.items(), False).done and Path(traces.path).exists()
    assert window.steps[-1] == "put back"


def test_an_administrator_gets_the_file_back_in_any_case(window, traces, monkeypatch):  # noqa: F811
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.table.rowCount() == 3)

    def denied(record, file):
        raise ActionError("This task needs a password.")

    monkeypatch.setattr(cleanup, "put_back", denied)
    monkeypatch.setattr(cleanup, "is_admin", lambda: True)
    outcome = window.engine.restore(window.engine.vault.items(), False)
    assert outcome.done and "password" in outcome.leftovers[0][1] and Path(traces.path).exists()


def test_entries_go_though_another_antivirus_was_faster(window, traces):  # noqa: F811
    Path(traces.path).unlink()
    found, plan = {traces.path: Traces((), (ENTRY,))}, Plan((), (ENTRY,))
    outcome = window.engine.quarantine([traces], found, plan)
    assert "still start with Windows" in outcome.failed[0][1] and window.steps == []
    outcome = window.engine.delete([traces], found, plan)
    assert "no longer there" in outcome.failed[0][1] and window.steps == ["remove"]


def test_nothing_is_stopped_for_a_file_that_has_changed(window, traces):  # noqa: F811
    Path(traces.path).write_bytes(b"something else")
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.told)
    assert window.steps == [] and "changed since the scan" in window.told[0][1]


def test_scans_wait_for_the_answer(window, traces, samples, monkeypatch):  # noqa: F811
    def ask(*args):
        window.start_scan("Custom Scan", [str(samples)], keep=True)
        assert window.job is None
        return None

    monkeypatch.setattr(ui, "ask_clean_up", ask)
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.job is not None)  # as soon as the answer, here "Cancel", is there
    until(lambda: window.job is None)
    assert Path(traces.path).exists() and window.results.threat_area.isEnabled()


def test_file_whose_drive_is_gone_after_the_question_is_left_alone(window, traces, monkeypatch):  # noqa: F811
    def ask(*args):
        window.found = []
        return window.plan

    monkeypatch.setattr(ui, "ask_clean_up", ask)
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.threat_area.isEnabled())
    assert window.steps == [] and Path(traces.path).exists()


def test_leftovers_are_reported_though_the_file_is_gone(window, traces, monkeypatch):  # noqa: F811
    def remove(entry, save):
        raise ActionError("Windows denied access.")

    monkeypatch.setattr(cleanup, "remove", remove)
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.told)
    assert "still there" in window.told[0][0] and "denied" in window.told[0][1]
    assert not Path(traces.path).exists() and window.results.table.rowCount() == 3


def test_a_failed_search_does_not_stop_the_quarantine(window, traces, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cleanup, "find", lambda files: 1 / 0)
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.table.rowCount() == 3)
    assert window.asked == []


def test_file_restored_under_another_name_does_not_start_again(window, traces):  # noqa: F811
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.table.rowCount() == 3)
    Path(traces.path).write_bytes(b"something new")
    outcome = window.engine.restore(window.engine.vault.items(), False)
    assert outcome.done and "another name" in outcome.leftovers[0][1]
    assert "put back" not in window.steps


# ---------------------------------------------------------------- the lists


@pytest.fixture
def server(window, monkeypatch):  # noqa: F811
    """What ClearScan's own server offers: nothing at first."""
    offer = {"lists": None, "hashes": {"a" * 64: "Evil"}, "downloads": 0}
    offer["rules"] = (paths.resource_dir() / "data" / "rules" / "community.yar.gz").read_bytes()
    part = lists.Part("x", 1, "0" * 64)

    def download(newest, folder, stop, try_rules):
        try_rules(offer["rules"])
        offer["downloads"] += 1

    offer["new"] = lambda number: lists.Lists(number, "2026-12-18", part, part, b"")
    monkeypatch.setattr(lists, "find", lambda folder: offer["lists"])
    monkeypatch.setattr(lists, "download", download)
    monkeypatch.setattr(lists, "read_hashes", lambda newest, folder: [*offer["hashes"].items()])
    monkeypatch.setattr(lists, "read_rules", lambda newest, folder: offer["rules"])
    return offer


def test_new_lists_are_used_at_once(window, server):  # noqa: F811
    page, engine = window.updates, window.engine
    window.open_page(4)
    click(page.check_lists)
    until(lambda: page.check_lists.isEnabled())
    assert "newest" in page.notice.text() and not server["downloads"]

    server["lists"], before = server["new"](2099010101), engine.detector.rules
    click(page.check_lists)
    until(lambda: page.check_lists.isEnabled())
    assert "1 new fingerprint" in page.notice.text()
    assert engine.hashes.lookup("a" * 64) and engine.detector.rules is engine.rules is not before

    server["lists"], server["hashes"] = server["new"](2099010102), {"b" * 64: "Other"}
    engine.update_lists()
    assert not engine.hashes.lookup("a" * 64)  # withdrawn, for example a false alarm
    assert engine.hashes.lookup("b" * 64) and engine.hashes.count_of(OWN_LIST) == 1


def test_lists_are_looked_for_once_a_day_without_a_key(window, server):  # noqa: F811
    server["lists"] = server["new"](2099010101)
    assert window.engine.lists_are_due()
    window.update_if_due()
    until(lambda: not window._updating_lists)
    assert server["downloads"] == 1 and not window.engine.lists_are_due()
    window.engine.save_setting("last_lists_check", "2020-01-01T00:00:00")
    assert window.engine.lists_are_due()
    window.engine.save_setting("auto_update", False)
    assert not window.engine.lists_are_due()


def test_no_internet_is_explained_and_not_shown_unasked(window, server, monkeypatch):  # noqa: F811
    def find(folder):
        raise lists.ListsUnreachable("There is no internet connection.")

    monkeypatch.setattr(lists, "find", find)
    window.update_if_due()
    until(lambda: not window._updating_lists)
    assert window.updates.notice.text() == "" and not window.told
    assert "UPDATE FAILED" not in "".join(window.engine.history.tail())
    window.open_page(4)
    click(window.updates.check_lists)
    until(lambda: window.updates.check_lists.isEnabled())
    assert "no internet" in window.updates.notice.text()


def test_one_download_at_a_time(window, server, monkeypatch):  # noqa: F811
    go = threading.Event()
    monkeypatch.setattr(lists, "find", lambda folder: go.wait(10) and None)
    window.update_if_due()
    window.open_page(4)
    click(window.updates.check_lists)
    assert "right now" in window.updates.notice.text()
    go.set()
    until(lambda: not window._updating_lists)


def test_hashes_stay_while_damaged_lists_are_fetched_again(window, server):  # noqa: F811
    engine = window.engine
    engine.hashes.replace([("a" * 64, "Evil")], OWN_LIST)
    engine._lists_checked()
    assert not engine.lists_are_due()
    engine._load_missing_hashes()
    assert engine.hashes.lookup("a" * 64) and engine.lists_are_due()


def test_rules_for_a_newer_clearscan_change_nothing(window, server):  # noqa: F811
    engine, rules = window.engine, window.engine.rules
    server["lists"], server["rules"] = server["new"](2099010101), gzip.compress(b"rule New { what }")
    for _ in range(2):  # the second time without downloading
        with pytest.raises(lists.ListsError, match="newer version of ClearScan"):
            engine.update_lists()
        assert engine.rules is rules and not engine.lists and not engine.lists_are_due()
        server["rules"] = None
    assert not engine.hashes.count_of(OWN_LIST)


def test_lists_that_could_not_be_used_at_first_are_used_later(window, server, monkeypatch):  # noqa: F811
    engine, newest = window.engine, server["new"](2099010101)
    server["lists"] = newest
    with monkeypatch.context() as patch:
        patch.setattr(engine.hashes, "replace", lambda *a: (_ for _ in ()).throw(OSError("busy")))
        with pytest.raises(OSError, match="busy"):
            engine.update_lists()
    server["lists"] = None
    monkeypatch.setattr(lists, "installed", lambda folder: newest)
    assert engine.update_lists() == 1 and engine.hashes.lookup("a" * 64)
    assert engine.update_lists() is None


def test_a_full_disk_does_not_keep_clearscan_closed(window, server, monkeypatch):  # noqa: F811
    def full(*a):
        raise sqlite3.OperationalError("database or disk is full")

    window.engine.lists = server["new"](2099010101)
    monkeypatch.setattr(window.engine.hashes, "replace", full)
    window.engine._load_missing_hashes()
    assert "disk is full" in window.engine.history.tail()[-1]
    state = window.engine.data / "hashes.db"
    changes = window.engine.hashes._db.total_changes
    HashDatabase(state, paths.resource_dir() / "data" / "starter_hashes.csv").close()
    assert changes == window.engine.hashes._db.total_changes


def test_scheduler_that_does_not_answer_keeps_the_file_even_for_an_administrator(
    window, traces, monkeypatch  # noqa: F811
):
    tick(window, 0)
    click(window.results.quarantine)
    until(lambda: window.results.table.rowCount() == 3)

    def silent(record, file):
        raise cleanup.TryAgain(cleanup.TASKS_SILENT)

    monkeypatch.setattr(cleanup, "put_back", silent)
    monkeypatch.setattr(cleanup, "is_admin", lambda: True)
    outcome = window.engine.restore(window.engine.vault.items(), False)
    assert "Try again later" in outcome.failed[0][1] and not Path(traces.path).exists()
    assert window.engine.vault.startup_records(window.engine.vault.items()[0]) == [RECORD]


def test_planted_records_are_not_put_back():
    task = {"kind": "task", "name": "\\Updater", "xml": "<Task><Actions><Exec><Command>cmd.exe"
            "</Command><Arguments>/c unrelated</Arguments></Exec></Actions></Task>"}
    value = {"kind": "registry", "data": '"C:\\x\\Evil.exe" -s'}
    assert not cleanup._names(task, "C:\\x\\evil.exe")
    assert cleanup._names(value, "C:\\x\\evil.exe")
    assert not cleanup._names(value, "C:\\x\\other.exe")
