"""Watcher tests. They only use pytest's temp folder, and wait for conditions, not for time."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import watcher  # noqa: E402
from clearscan.watcher import FolderWatcher  # noqa: E402

SETTLE = 0.2
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows notifications")


def until(condition, seconds=20):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "waited too long"
        time.sleep(0.01)


class Watch:
    """A running watcher that keeps what it reports."""

    def __init__(self, *folders, on_file=None):
        self.folder = folders[0]
        self.paths: list[str] = []
        self.react = on_file or (lambda path: None)
        self.watcher = FolderWatcher([str(f) for f in folders], self._on_file, SETTLE)
        self.watcher.start()

    def _on_file(self, path):
        self.paths.append(path)
        self.react(path)

    @property
    def names(self):
        return [os.path.relpath(p, self.folder).replace(os.sep, "/") for p in self.paths]

    def is_blocked(self):
        """Whether a finished file is waiting because another program has it open."""
        arrivals = list(self.watcher._session._inbox._arrivals.values())
        return any(a.pause > SETTLE for a in arrivals)

    def finish(self):
        """Everything reported so far, after all that happened until now has been handled."""
        marker = self.folder / f"marker{len(self.paths)}"
        marker.write_bytes(b"m")
        until(lambda: marker.name in self.names)
        inbox = self.watcher._session._inbox
        until(lambda: not inbox._arrivals and not inbox._rescans)
        return [n for n in self.names if not n.startswith("marker")]


@pytest.fixture(params=["notifications", "polling"])
def mode(request, monkeypatch):
    if request.param == "polling":
        monkeypatch.setattr(watcher, "_listen_windows", watcher._listen_polling)
        monkeypatch.setattr(watcher, "POLL", 0.1)
    elif sys.platform != "win32":
        pytest.skip("Windows only")
    return request.param


@pytest.fixture
def folder(tmp_path):
    f = tmp_path / "watched ünï"
    f.mkdir()
    return f


@pytest.fixture
def watch(folder):
    started = []

    def start(*folders, **options):
        started.append(Watch(*(folders or (folder,)), **options))
        return started[-1]

    yield start
    for w in started:
        w.watcher.stop()


# ------------------------------------------------------------- what is reported


def test_new_and_changed_files_once_each(mode, folder, watch):
    (folder / "old.txt").write_bytes(b"old")
    (folder / "untouched.txt").write_bytes(b"old")
    (folder / "sub").mkdir()
    w = watch()
    assert w.watcher.running and w.watcher.problem == ""
    (folder / "new 日本.exe").write_bytes(b"new")
    (folder / "sub" / "deep.txt").write_bytes(b"new")
    (folder / "old.txt").write_bytes(b"changed")
    assert sorted(w.finish()) == ["new 日本.exe", "old.txt", "sub/deep.txt"]


def test_file_changed_again_is_reported_again(mode, folder, watch):
    w = watch()
    (folder / "a.txt").write_bytes(b"1")
    until(lambda: w.names == ["a.txt"])
    (folder / "a.txt").write_bytes(b"22")
    until(lambda: w.names == ["a.txt", "a.txt"])


def test_change_while_the_file_is_being_checked_is_not_lost(mode, folder, watch):
    target = folder / "a.txt"
    changed = []

    def change_once(path):
        if not changed:
            changed.append(path)
            target.write_bytes(b"swapped during the check")
            waiting = w.watcher._session._inbox._arrivals
            until(lambda: os.path.normcase(target) in waiting)

    w = watch(on_file=change_once)
    target.write_bytes(b"1")
    until(lambda: w.names == ["a.txt", "a.txt"])


@pytest.mark.parametrize("suffix", [".crdownload", ".part", ".tmp"])
def test_browser_download_is_reported_under_its_final_name(mode, folder, watch, suffix):
    w = watch()
    (folder / "setup.exe").touch()  # some browsers reserve the name first
    partial = folder / f"Unconfirmed 1{suffix}"
    with open(partial, "wb") as file:
        for _ in range(10):
            file.write(b"x" * 1000)
            file.flush()
            time.sleep(SETTLE / 5)
    w.finish()
    os.replace(partial, folder / "setup.exe")
    assert w.finish() == ["setup.exe"]


def test_growing_file_is_reported_when_complete(folder, watch):
    sizes = []
    w = watch(on_file=lambda path: sizes.append(os.path.getsize(path)))
    for _ in range(12):  # reopened every time, so only size and date tell that it still grows
        with open(folder / "big.iso", "ab") as file:
            file.write(b"x" * 1000)
        time.sleep(SETTLE / 4)
    until(lambda: w.names)
    assert sizes == [12_000] and w.names == ["big.iso"]


@windows_only
def test_file_open_for_writing_waits_until_closed(folder, watch):
    w = watch()
    with open(folder / "a.bin", "wb") as file:
        file.write(b"first half")
        file.flush()
        until(w.is_blocked)
        assert w.names == []
    until(lambda: "a.bin" in w.names)


@windows_only
def test_file_kept_open_for_writing_is_reported_in_the_end(folder, watch, monkeypatch):
    monkeypatch.setattr(watcher, "WRITER_PATIENCE", 0.5)
    w = watch()
    with open(folder / "a.log", "wb") as file:
        file.write(b"a program that never closes its log")
        file.flush()
        until(lambda: w.names == ["a.log"])


def test_unpacking_many_files(mode, folder, watch):
    w = watch()
    expected = set()
    for d in range(10):
        (folder / f"d{d}").mkdir()
        for n in range(60):
            (folder / f"d{d}" / f"{n}.txt").write_bytes(b"x")
            expected.add(f"d{d}/{n}.txt")
    until(lambda: expected <= set(w.names))
    assert Counter(w.finish()) == Counter(expected)


def test_moved_in_tree(mode, folder, watch, tmp_path):
    tree = tmp_path / "tree"
    (tree / "a" / "b").mkdir(parents=True)
    for name in ("1.txt", "a/2.txt", "a/b/3.txt"):
        (tree / name).write_bytes(b"x")
        os.utime(tree / name, (1_000_000_000, 1_000_000_000))
    w = watch()
    os.rename(tree, folder / "tree")
    assert sorted(w.finish()) == ["tree/1.txt", "tree/a/2.txt", "tree/a/b/3.txt"]


def test_deleted_renamed_and_empty_files(mode, folder, watch):
    w = watch()
    (folder / "gone.txt").write_bytes(b"x")
    (folder / "gone.txt").unlink()
    (folder / "before.txt").write_bytes(b"x")
    (folder / "before.txt").rename(folder / "after.txt")
    (folder / "empty.txt").touch()
    assert w.finish() == ["after.txt"]


@windows_only
def test_repeated_events_and_attribute_changes(folder, watch):
    file = folder / "a.txt"
    file.write_bytes(b"old")
    w = watch()
    ctypes.windll.kernel32.SetFileAttributesW(str(file), 0x2)  # hidden
    assert w.finish() == []
    other = folder / "b.txt"
    other.write_bytes(b"x")
    until(lambda: "b.txt" in w.names)
    ctypes.windll.kernel32.SetFileAttributesW(str(other), 0x1)  # read-only
    ctypes.windll.kernel32.SetFileAttributesW(str(other), 0x80)
    w.watcher._session._inbox.add([(str(other), True)] * 3)
    assert w.finish() == ["b.txt"]


@windows_only
def test_short_names_are_reported_in_full(folder, watch):
    file = folder / "a rather long name.pdf.exe"
    file.write_bytes(b"x")
    short = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(file), short, len(short))
    if "~" not in os.path.basename(short.value):
        pytest.skip("this drive has no short names")
    w = watch()
    with open(folder / os.path.basename(short.value), "ab") as same_file:
        same_file.write(b"more")
    assert w.finish() == [file.name]


@windows_only
def test_links_are_not_followed(folder, watch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"x")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "real.txt").write_bytes(b"x")
    for link in (folder / "link", tree / "link"):
        command = ["cmd", "/c", "mklink", "/J", str(link), str(outside)]
        assert subprocess.run(command, capture_output=True).returncode == 0
    w = watch()
    os.rename(folder / "link", folder / "renamed link")
    os.rename(tree, folder / "tree")
    assert w.finish() == ["tree/real.txt"]


@windows_only
def test_cloud_only_files_are_never_opened(folder, watch, monkeypatch):
    opened = []
    can_open = watcher._can_open
    monkeypatch.setattr(
        watcher, "_can_open", lambda path, alone: opened.append(path) or can_open(path, alone)
    )
    w = watch()
    (folder / "cloud.txt").write_bytes(b"x")
    ctypes.windll.kernel32.SetFileAttributesW(str(folder / "cloud.txt"), 0x1000)  # offline
    assert w.finish() == []
    assert not [p for p in opened if p.endswith("cloud.txt")]


@windows_only
def test_locked_file_is_reported_once_it_is_free(folder, watch):
    file = folder / "a.txt"
    w = watch()
    file.write_bytes(b"x")
    with watcher._open(str(file), watcher.GENERIC_READ, 0, 0):  # nobody else may open it
        until(w.is_blocked)
        assert w.names == []
    until(lambda: w.names == ["a.txt"])


@windows_only
def test_lost_notifications_lead_to_a_search(folder, watch, monkeypatch, tmp_path):
    (folder / "old").mkdir()
    (folder / "old" / "old.txt").write_bytes(b"x")
    moved = tmp_path / "moved.txt"
    moved.write_bytes(b"x")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "in tree.txt").write_bytes(b"x")
    long_ago = time.time() - 100
    for path in (moved, tree / "in tree.txt"):
        os.utime(path, (long_ago, long_ago))
    monkeypatch.setattr(watcher, "CLOCK_MARGIN", 0.1)
    until(lambda: time.time() > watcher._change_time(str(tree / "in tree.txt")) + 0.3)
    take = watcher._ChangeReader.take

    def overflow(self, wait=False):
        take(self, wait)
        return b""

    monkeypatch.setattr(watcher._ChangeReader, "take", overflow)
    w = watch()
    (folder / "new.txt").write_bytes(b"x")
    os.rename(moved, folder / "moved.txt")
    os.rename(tree, folder / "tree")
    assert sorted(w.finish()) == ["moved.txt", "new.txt", "tree/in tree.txt"]


@windows_only
def test_real_overflow_loses_nothing(folder, watch, monkeypatch):
    monkeypatch.setattr(watcher, "BUFFER", 256)
    ask = watcher._ChangeReader.ask
    monkeypatch.setattr(watcher._ChangeReader, "ask", lambda self: time.sleep(0.02) or ask(self))
    rescans = []
    rescan = watcher._Inbox.rescan
    monkeypatch.setattr(
        watcher._Inbox, "rescan", lambda self, *a: rescans.append(a) or rescan(self, *a)
    )
    w = watch()
    expected = {f"some rather long file name {n}.txt" for n in range(500)}
    for name in expected:
        (folder / name).write_bytes(b"x")
    until(lambda: expected <= set(w.names))
    assert rescans
    assert Counter(w.finish()) == Counter(expected)


# ------------------------------------------------------------ starting, stopping


def test_stop_is_quick_and_final(mode, folder, watch):
    w = watch()
    (folder / "a.txt").write_bytes(b"x")
    until(lambda: w.names == ["a.txt"])
    threads = [*w.watcher._session._threads, w.watcher._session._reporter]
    (folder / "b.txt").write_bytes(b"x")
    started = time.monotonic()
    w.watcher.stop()
    w.watcher.stop()
    assert time.monotonic() - started < 1
    assert not any(t.is_alive() for t in threads)
    assert not w.watcher.running and w.watcher.problem == ""
    assert w.names == ["a.txt"]


def test_stop_before_start_and_start_again(mode, folder, watch):
    reported = []
    w = FolderWatcher([str(folder)], reported.append, SETTLE)
    assert not w.running and w.problem == ""
    w.stop()
    for name in ("1.txt", "2.txt"):
        w.start()
        w.start()
        assert w.running
        (folder / name).write_bytes(b"x")
        until(lambda n=name: str(folder / n) in reported)
        w.stop()
    assert len(reported) == 2


def test_stop_while_a_check_hangs_or_from_inside_it(folder, watch):
    release = threading.Event()
    w = watch(on_file=lambda path: release.wait(30))
    (folder / "a.txt").write_bytes(b"x")
    until(lambda: w.names)
    started = time.monotonic()
    w.watcher.stop()
    assert time.monotonic() - started < 2
    release.set()

    inside = watch(on_file=lambda path: inside.watcher.stop())
    (folder / "b.txt").write_bytes(b"x")
    until(lambda: inside.names and not inside.watcher.running)


def test_error_in_on_file_does_not_end_the_watching(mode, folder, watch):
    def fail(path):
        raise RuntimeError("broken check")

    w = watch(on_file=fail)
    (folder / "a.txt").write_bytes(b"x")
    assert w.finish() == ["a.txt"]
    assert w.watcher.running


def test_missing_folder(mode, tmp_path, folder, watch):
    w = watch(tmp_path / "missing")
    until(lambda: w.watcher.problem)
    assert "missing" in w.watcher.problem and not w.watcher.running
    both = watch(folder, tmp_path / "missing")
    until(lambda: both.watcher.problem)
    assert both.watcher.running
    (folder / "a.txt").write_bytes(b"x")
    assert both.finish() == ["a.txt"]


def test_watched_folder_deleted(mode, folder, watch):
    w = watch()
    folder.rmdir()
    until(lambda: not w.watcher.running)
    assert "cannot be found" in w.watcher.problem


@windows_only
def test_watched_folder_moved_away(folder, watch, monkeypatch):
    monkeypatch.setattr(watcher, "FOLDER_CHECK", 0.1)
    w = watch()
    folder.rename(folder.with_name("elsewhere"))
    folder.mkdir()  # another folder under the old name is not the watched one
    until(lambda: not w.watcher.running)
    assert "cannot be found" in w.watcher.problem


def test_same_folder_twice(folder, watch):
    w = watch(folder, Path(str(folder).upper()) if sys.platform == "win32" else folder)
    (folder / "a.txt").write_bytes(b"x")
    assert w.finish() == ["a.txt"]


@windows_only
def test_idle_watcher_sleeps_until_woken(folder, watch):
    w = watch()
    w.finish()
    looks = []
    wait = w.watcher._session._inbox._changed.wait
    w.watcher._session._inbox._changed.wait = lambda t=None: looks.append(t) or wait(t)
    (folder / "a.txt").write_bytes(b"x")
    until(lambda: "a.txt" in w.names and looks and looks[-1] is None)
