"""Cache tests. Harmless data only, inside pytest's temp folder."""

from __future__ import annotations

import ctypes
import io
import os
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import cache, paths  # noqa: E402
from clearscan.cache import Fingerprint, ScanCache, fingerprint  # noqa: E402

FP = Fingerprint(volume=1, file_id=b"i" * 16, size=5, written=10, changed=20, journal=30)
windows = pytest.mark.skipif(not paths.IS_WINDOWS, reason="Windows only")


@pytest.fixture
def db(tmp_path):
    return tmp_path / "state" / "cache.db"


@pytest.fixture
def store(db):
    db.parent.mkdir()
    made = ScanCache(db)
    made.begin("v1")
    yield made
    made.close()


@pytest.fixture
def file(tmp_path):
    path = tmp_path / "file.bin"
    path.write_bytes(b"clean")
    with open(path, "rb") as opened:
        if paths.IS_WINDOWS and fingerprint(opened) is None:
            pytest.skip("this drive has no change journal")
    return path


def take(path) -> Fingerprint:
    with open(path, "rb") as file:
        result = fingerprint(file)
    assert result is not None
    return result


def rows(path) -> int:
    connection = sqlite3.connect(path)
    try:
        return connection.execute("SELECT COUNT(*) FROM clean").fetchone()[0]
    finally:
        connection.close()


# ---------------------------------------------------------------- fingerprints


@windows
def test_unchanged_file_keeps_its_fingerprint(file):
    first = take(file)
    file.read_bytes()
    assert take(file) == first


@windows
def test_restoring_size_and_modified_time_is_noticed(store, file):
    before = os.stat(file)
    store.remember_clean(str(file), take(file))
    assert store.is_clean(str(file), take(file))

    file.write_bytes(b"dirty")
    os.utime(file, ns=(before.st_atime_ns, before.st_mtime_ns))

    after = os.stat(file)
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
    assert not store.is_clean(str(file), take(file))


@windows
def test_restoring_every_timestamp_is_noticed(store, file):
    """Any program can put back ChangeTime too; only the journal number gives it away."""
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.SetFileInformationByHandle.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
    ]  # fmt: skip
    import msvcrt

    first = take(file)
    store.remember_clean(str(file), first)
    with open(file, "r+b") as opened:
        handle = msvcrt.get_osfhandle(opened.fileno())
        times = cache._query(handle, cache._BASIC_INFO, 40)
        opened.write(b"dirty")
        opened.flush()
        assert kernel32.SetFileInformationByHandle(handle, cache._BASIC_INFO, times, len(times))

    second = take(file)
    assert replace(second, journal=first.journal) == first  # everything else was restored
    assert not store.is_clean(str(file), second)


@windows
def test_replaced_file_is_noticed(store, file, tmp_path):
    before = os.stat(file)
    store.remember_clean(str(file), take(file))
    other = tmp_path / "other.bin"
    other.write_bytes(b"dirty")
    os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns))
    os.replace(other, file)
    assert not store.is_clean(str(file), take(file))


def test_no_fingerprint_without_a_real_file():
    assert fingerprint(io.BytesIO(b"x")) is None


@windows
def test_no_fingerprint_for_closed_file(file):
    with open(file, "rb") as opened:
        pass
    assert fingerprint(opened) is None


@windows
def test_no_fingerprint_without_journal(file, monkeypatch):
    monkeypatch.setattr(cache, "_journal_number", lambda handle: 0)
    with open(file, "rb") as opened:
        assert fingerprint(opened) is None


@windows
def test_no_fingerprint_on_network_or_without_change_time(file, monkeypatch):
    real = cache._query

    def pretend(special, answer):
        return lambda handle, kind, size: answer if kind == special else real(handle, kind, size)

    with open(file, "rb") as opened:
        monkeypatch.setattr(cache, "_query", pretend(cache._REMOTE_INFO, b"\0" * 116))
        assert fingerprint(opened) is None
        monkeypatch.setattr(cache, "_query", pretend(cache._BASIC_INFO, b"\0" * 40))
        assert fingerprint(opened) is None


# ----------------------------------------------------------------------- cache


@pytest.mark.parametrize(
    "change",
    [
        {"volume": 2},
        {"file_id": b"j" * 16},
        {"size": 6},
        {"written": 11},
        {"changed": 21},
        {"journal": 31},
    ],
)
def test_every_part_counts(store, change):
    store.remember_clean("a", FP)
    assert store.is_clean("a", FP)
    assert not store.is_clean("a", replace(FP, **change))
    assert not store.is_clean("b", FP)


def test_nothing_is_trusted_before_begin(db):
    db.parent.mkdir()
    store = ScanCache(db)
    store.remember_clean("a", FP)
    assert not store.is_clean("a", FP)
    store.close()


def test_survives_reopening(store, db):
    store.remember_clean("a", FP)
    store.close()
    again = ScanCache(db)
    again.begin("v1")
    assert again.is_clean("a", FP)
    again.close()


@pytest.mark.parametrize("saved", [False, True])
def test_new_stamp_empties_the_cache(store, db, saved):
    store.remember_clean("a", FP)
    if saved:
        store.flush()
    store.begin("v2")
    assert not store.is_clean("a", FP)
    assert rows(db) == 0
    store.begin("v1")
    assert not store.is_clean("a", FP)


def test_entry_from_other_stamp_never_matches(store, db):
    """Two copies of ClearScan with different rules may share one database."""
    other = ScanCache(db)
    other.begin("v2")
    store.remember_clean("a", FP)  # store still uses the v1 rules
    store.flush()
    assert rows(db) == 1
    assert not other.is_clean("a", FP)
    other.close()


def test_clear(store, db):
    store.remember_clean("a", FP)
    store.flush()
    store.remember_clean("b", FP)
    store.clear()
    assert not store.is_clean("a", FP)
    assert not store.is_clean("b", FP)
    assert rows(db) == 0
    store.remember_clean("a", FP)
    store.begin("v1")
    assert store.is_clean("a", FP)


def test_old_and_future_entries_are_dropped(store, db, monkeypatch):
    today = cache._today()
    for name, day in [("old", -31), ("recent", -30), ("now", 0), ("future", 5)]:
        monkeypatch.setattr(cache, "_today", lambda day=day: today + day)
        store.remember_clean(name, FP)
        store.flush()
    monkeypatch.setattr(cache, "_today", lambda: today)
    store.begin("v1")
    kept = [n for n in ("old", "recent", "now", "future") if store.is_clean(n, FP)]
    assert kept == ["recent", "now"]
    assert rows(db) == 2


def test_writes_in_batches(store, db):
    for i in range(cache.BATCH - 1):
        store.remember_clean(str(i), FP)
    assert rows(db) == 0
    store.remember_clean("last", FP)
    assert rows(db) == cache.BATCH


def test_newer_state_replaces_older(store, db):
    store.remember_clean("a", FP)
    store.flush()
    store.remember_clean("a", replace(FP, size=6))
    store.flush()
    assert rows(db) == 1
    assert store.is_clean("a", replace(FP, size=6))
    assert not store.is_clean("a", FP)


def other_table(path):
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE clean(something)")
    connection.close()


def newer_layout(path):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 99")
    connection.close()


@pytest.mark.parametrize(
    "damage",
    [lambda p: p.write_bytes(b"not a database" * 500), other_table, newer_layout],
)
def test_unusable_database_is_replaced(db, damage):
    db.parent.mkdir()
    damage(db)
    store = ScanCache(db)
    store.begin("v1")
    assert not store.is_clean("a", FP)
    store.remember_clean("a", FP)
    store.close()
    assert rows(db) == 1


def test_damage_inside_the_database_is_survived(store, db):
    for i in range(2000):
        store.remember_clean(str(i), FP)
    store.close()
    data = bytearray(db.read_bytes())
    for start in range(4096, len(data), 4096):  # keep the first page, so it still opens
        data[start : start + 4096] = b"\xff" * len(data[start : start + 4096])
    db.write_bytes(data)
    again = ScanCache(db)
    again.begin("v1")
    assert not any(again.is_clean(str(i), FP) for i in range(50))
    again.remember_clean("new", FP)
    again.flush()
    assert again.is_clean("new", FP)
    again.close()


def test_works_without_a_usable_place(tmp_path):
    store = ScanCache(tmp_path)  # a folder, not a file
    store.begin("v1")
    store.remember_clean("a", FP)
    store.flush()
    assert not store.is_clean("a", FP)
    store.clear()
    store.close()


def test_busy_database_is_not_thrown_away(store, db):
    store.remember_clean("a", FP)
    store.flush()
    blocker = sqlite3.connect(db, isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    store._db.execute("PRAGMA busy_timeout = 10")
    store.remember_clean("b", FP)
    store.flush()  # cannot be written and is dropped
    assert store.is_clean("a", FP)
    blocker.execute("ROLLBACK")
    blocker.close()
    store.remember_clean("c", FP)
    store.flush()
    assert store.is_clean("c", FP)
    assert rows(db) == 2


def test_harmless_after_close(store):
    store.close()
    store.begin("v1")
    store.remember_clean("a", FP)
    assert not store.is_clean("a", FP)
    store.clear()
    store.flush()
    store.close()


def test_many_threads(store, db):
    def work(worker: int) -> bool:
        ok = True
        for i in range(1500):
            name, fp = f"{worker}-{i}", replace(FP, size=i)
            ok &= not store.is_clean(name, fp)
            store.remember_clean(name, fp)
            ok &= store.is_clean(name, fp)
        return ok

    with ThreadPoolExecutor(6) as pool:
        assert all(pool.map(work, range(6)))
    store.flush()
    assert rows(db) == 9000
    assert store.is_clean("3-700", replace(FP, size=700))
