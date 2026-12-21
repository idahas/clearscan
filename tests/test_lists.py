"""Tests for the malware lists. The network is replaced by a dictionary, the key is made up, and
the lists hold invented hashes and harmless rules."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import sqlite3
import sys
import threading
from http.client import IncompleteRead
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from clearscan import hashdb, lists, paths, updater  # noqa: E402
from clearscan.hashdb import HashDatabase  # noqa: E402
from clearscan.lists import ListsError, ListsStopped  # noqa: E402

KEY, OTHER = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
A, B, C = "a" * 64, "b" * 64, "c" * 64
SHIPPED, OLD, NEW = 2026010101, 2026010201, 2026010301
BUILT_IN_RULES = gzip.compress(b"rule Built_in { condition: false }", mtime=0)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def pack(*rows: str) -> bytes:
    return gzip.compress("\n".join(("sha256,name", *rows, "")).encode(), mtime=0)


def sign(fields, key=KEY, context=lists.CONTEXT) -> bytes:
    payload = json.dumps(fields).encode()
    signature = key.sign(context + payload)
    return json.dumps(
        {
            "payload": base64.b64encode(payload).decode(),
            "signature": base64.b64encode(signature).decode(),
        }
    ).encode()


def rules(text="New") -> bytes:
    return gzip.compress(f"rule {text} {{ condition: false }}".encode(), mtime=0)


class Server:
    """What the main branch would serve, and what was asked for."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.asked: list[str] = []

    def open(self, name: str):
        self.asked.append(name)
        if name not in self.files:
            raise updater.UpdateError("The update server answered with error 404.")
        return io.BytesIO(self.files[name])

    def publish(self, number: int, hashes: bytes, rule_file: bytes) -> dict:
        names = f"hashes-{number}.csv.gz", f"rules-{sha(rule_file)[:16]}.yar.gz"
        parts = [
            {"file": name, "size": len(raw), "sha256": sha(raw)}
            for name, raw in zip(names, (hashes, rule_file), strict=True)
        ]
        self.files.update(zip(names, (hashes, rule_file), strict=True))
        fields = {"number": number, "date": "2026-01-03", "hashes": parts[0], "rules": parts[1]}
        self.files[lists.MANIFEST] = sign(fields)
        return fields


@pytest.fixture
def server(monkeypatch, tmp_path):
    shipped = tmp_path / "app" / "data"
    (shipped / "rules").mkdir(parents=True)
    (shipped / "lists_number.txt").write_text(f"{SHIPPED}\n")
    (shipped / "rules" / "community.yar.gz").write_bytes(BUILT_IN_RULES)
    monkeypatch.setattr(paths, "resource_dir", lambda: tmp_path / "app")
    monkeypatch.setattr(updater, "public_key", KEY.public_key)
    fake = Server()
    monkeypatch.setattr(updater, "_open", fake.open)
    return fake


@pytest.fixture
def folder(tmp_path):
    return tmp_path / "lists"  # not there yet, as on a new computer


@pytest.fixture
def old(server, folder):
    """Lists that were downloaded earlier, with newer ones waiting on the server."""
    server.publish(OLD, pack(f"{A},One"), rules("Old"))
    lists.download(lists.find(folder), folder)
    current = lists.installed(folder)
    assert current.number == OLD
    server.files.clear()
    server.publish(NEW, pack(f"{A},One", f"{B},Two"), rules())
    server.asked.clear()
    return current


def contents(folder: Path) -> dict[str, bytes]:
    return {f.name: f.read_bytes() for f in folder.iterdir()} if folder.exists() else {}


# ---------------------------------------------------------------- the normal way


def test_lists_from_start_to_finish(server, folder):
    assert lists.installed(folder) is None
    server.publish(NEW, pack(f"{A},One", f'{B.upper()},"Two, too"'), rules())
    newest = lists.find(folder)
    assert (newest.number, newest.date) == (NEW, "2026-01-03")
    assert not folder.exists()  # looking changes nothing
    lists.download(newest, folder)
    assert lists.installed(folder) == newest
    assert lists.read_hashes(newest, folder) == [(A, "One"), (B, "Two, too")]
    assert lists.read_rules(newest, folder) == rules()
    assert lists.find(folder) is None


def test_newer_lists_replace_older_ones(server, folder, old):
    (folder / "notes.txt").write_text("not ours")
    (folder / "hashes-2026010299.csv.gz.part").write_bytes(b"left over from a crash")
    newest = lists.find(folder)
    lists.download(newest, folder)
    assert set(contents(folder)) == {
        "lists.json", newest.hashes.file, newest.rules.file, "notes.txt"
    }


def test_the_lists_this_copy_was_built_with_are_accepted(server, folder):
    server.publish(SHIPPED, pack(f"{A},One"), rules())
    lists.download(lists.find(folder), folder)
    assert lists.installed(folder).number == SHIPPED and lists.find(folder) is None


def test_no_lists_on_the_server_is_nothing_new(server, folder, monkeypatch):
    def nothing(name):
        raise updater.NotThere("The update server answered with error 404.")

    monkeypatch.setattr(updater, "_open", nothing)
    assert lists.find(folder) is None


def test_rules_that_cannot_be_used_leave_the_older_lists_in_place(server, folder, old):
    def try_rules(packed):
        assert packed == rules()
        raise ListsError("too new")

    before = contents(folder)
    with pytest.raises(ListsError, match="too new"):
        lists.download(lists.find(folder), folder, try_rules=try_rules)
    assert contents(folder) == before


def test_rules_changed_after_the_check_are_not_read(server, folder, old):
    (folder / old.rules.file).write_bytes(rules("Evil"))
    with pytest.raises(ListsError, match="changed"):
        lists.read_rules(old, folder)


@pytest.mark.parametrize("number", [SHIPPED - 2, SHIPPED - 1])
def test_lists_older_than_the_built_in_ones(server, folder, number):
    server.publish(number, pack(f"{A},One"), rules())
    assert lists.find(folder) is None
    built_in = lists.read_manifest(server.files[lists.MANIFEST], KEY.public_key())
    with pytest.raises(ListsError, match="not newer"):
        lists.download(built_in, folder)
    assert not folder.exists()


@pytest.mark.parametrize("number", [OLD - 1, OLD])
def test_lists_not_newer_than_the_installed_ones(server, folder, old, number):
    server.publish(number, pack(f"{C},Three"), rules())
    assert lists.find(folder) is None
    with pytest.raises(ListsError, match="not newer"):
        lists.download(lists.read_manifest(server.files[lists.MANIFEST], KEY.public_key()), folder)
    assert lists.installed(folder) == old


def test_a_newer_clearscan_makes_the_downloaded_lists_obsolete(server, folder, old, tmp_path):
    (tmp_path / "app" / "data" / "lists_number.txt").write_text(str(OLD + 1))
    assert lists.installed(folder) is None


def test_discard(server, folder, old):
    (folder / "notes.txt").write_text("not ours")
    lists.discard(folder)
    assert lists.installed(folder) is None and set(contents(folder)) == {"notes.txt"}
    lists.discard(folder)
    lists.discard(folder / "missing")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows does not remove files in use")
def test_files_in_use_are_left_for_later(server, folder, old):
    with open((folder / old.rules.file), "rb"):
        lists.download(lists.find(folder), folder)
        assert lists.installed(folder).number == NEW
        assert old.rules.file in contents(folder)
    server.publish(NEW + 1, pack(f"{A},One"), rules("Third"))
    lists.download(lists.find(folder), folder)
    assert len(contents(folder)) == 3


# --------------------------------------------------------- rules that are here already


def test_unchanged_rules_are_not_downloaded_again(server, folder, old):
    server.publish(NEW, pack(f"{B},Two"), rules("Old"))
    lists.download(lists.find(folder), folder)
    assert server.asked == [lists.MANIFEST, f"hashes-{NEW}.csv.gz"]
    assert lists.installed(folder).rules == old.rules


def test_built_in_rules_are_not_downloaded(server, folder):
    server.publish(NEW, pack(f"{A},One"), BUILT_IN_RULES)
    newest = lists.find(folder)
    lists.download(newest, folder)
    assert server.asked == [lists.MANIFEST, newest.hashes.file]
    assert lists.read_rules(newest, folder) == BUILT_IN_RULES
    assert lists.installed(folder) == newest


def test_damaged_rules_are_not_reused(server, folder, old):
    server.publish(NEW, pack(f"{B},Two"), rules("Old"))
    file = (folder / old.rules.file)
    file.write_bytes(bytes(file.stat().st_size))
    newest = lists.find(folder)
    lists.download(newest, folder)
    assert newest.rules.file in server.asked and lists.installed(folder) == newest


# ------------------------------------------------------------------ hostile manifests


def test_signature_must_be_the_publishers_and_for_lists(server, folder):
    fields = server.publish(NEW, pack(f"{A},One"), rules())
    good = json.loads(server.files[lists.MANIFEST])
    edited = good | {"payload": json.loads(sign(fields | {"number": NEW + 5}))["payload"]}
    for raw in (
        sign(fields, key=OTHER),
        sign(fields, context=updater.CONTEXT),  # the right key, but for updates of ClearScan
        sign(fields, context=b""),
        json.dumps(edited).encode(),
        json.dumps(good | {"signature": ""}).encode(),
    ):
        server.files[lists.MANIFEST] = raw
        with pytest.raises(ListsError, match="not signed"):
            lists.find(folder)


def test_list_signature_is_not_valid_for_an_update_of_clearscan():
    update = {"version": "99.0.0", "size": 1, "sha256": A}
    with pytest.raises(updater.UpdateError, match="not signed"):
        updater.read_manifest(sign(update), KEY.public_key())


def test_contents_are_not_looked_at_before_the_signature(server, folder):
    payload = base64.b64encode(b"not json").decode()
    signature = base64.b64encode(bytes(64)).decode()
    server.files[lists.MANIFEST] = json.dumps({"payload": payload, "signature": signature}).encode()
    with pytest.raises(ListsError, match="not signed"):
        lists.find(folder)


@pytest.mark.parametrize(
    "raw",
    [
        b"", b"[]", b"{}", b"null", b"<html>", b"\xff\xfe", b"[" * 60_000,
        b'{"payload":"x","signature":"y"}', b'{"payload":[1],"signature":{}}',
        b'{"payload":"\\u00e9","signature":""}', b" " * lists.MAX_MANIFEST + b"{}",
    ],
)  # fmt: skip
def test_garbage_manifest_is_rejected(server, folder, raw):
    server.files[lists.MANIFEST] = raw
    with pytest.raises(ListsError):
        lists.find(folder)
    folder.mkdir()
    (folder / lists.MANIFEST).write_bytes(raw)
    assert lists.installed(folder) is None


BAD_FIELDS = [
    {"number": value}
    for value in (True, None, float(NEW), str(NEW), [NEW], -NEW, 0, 99, NEW * 10, "2026010301\n")
]
BAD_FIELDS += [
    {"date": value} for value in (None, 20260103, "", "2026-1-3", "2026-13-01", "20260103", "x")
]
BAD_PARTS = [{"size": value} for value in (True, 5.0, "5", None, 0, -1, lists.MAX_PACKED + 1)]
BAD_PARTS += [{"sha256": value} for value in (None, 5, "", "zz", "A" * 64, A + "\n", A + "0")]


@pytest.mark.parametrize("bad", BAD_FIELDS + [{"hashes": None}, {"rules": []}, {"hashes": "x"}])
def test_signed_nonsense_is_rejected(server, folder, bad):
    fields = server.publish(NEW, pack(f"{A},One"), rules())
    server.files[lists.MANIFEST] = sign(fields | bad)
    with pytest.raises(ListsError, match="could not be read"):
        lists.find(folder)


@pytest.mark.parametrize("which", ["hashes", "rules"])
@pytest.mark.parametrize("bad", BAD_PARTS)
def test_signed_nonsense_about_a_file_is_rejected(server, folder, which, bad):
    fields = server.publish(NEW, pack(f"{A},One"), rules())
    server.files[lists.MANIFEST] = sign(fields | {which: fields[which] | bad})
    with pytest.raises(ListsError, match="could not be read"):
        lists.find(folder)


@pytest.mark.parametrize("missing", ["number", "date", "hashes", "rules"])
def test_missing_field_is_rejected(server, folder, missing):
    fields = server.publish(NEW, pack(f"{A},One"), rules())
    del fields[missing]
    server.files[lists.MANIFEST] = sign(fields)
    with pytest.raises(ListsError):
        lists.find(folder)


@pytest.mark.parametrize("payload", [[], "x", 5, None])
def test_signed_payload_of_another_kind_is_rejected(server, folder, payload):
    server.files[lists.MANIFEST] = sign(payload)
    with pytest.raises(ListsError):
        lists.find(folder)


GOOD_RULES = "rules-0123456789abcdef.yar.gz"


@pytest.mark.parametrize(
    ("which", "name"),
    [
        ("hashes", name)
        for name in (
            f"../hashes-{NEW}.csv.gz", f"x/hashes-{NEW}.csv.gz", f"C:\\hashes-{NEW}.csv.gz",
            f"hashes-{NEW}.csv.gz\n", f"hashes-{NEW}.csv.gz:x", f"hashes-{NEW}.csv.gz.exe",
            f"hashes-{NEW}xcsv.gz", f"hashes-{OLD}.csv.gz", "hashes-.csv.gz", "", None, 5, [],
        )
    ]
    + [
        ("rules", name)
        for name in (
            "../" + GOOD_RULES, "..\\" + GOOD_RULES, "/" + GOOD_RULES, GOOD_RULES + " ",
            GOOD_RULES.upper(), "rules-0123.yar.gz", "rules-../../../../abcde.yar.gz",
            "lists.json", None,
        )
    ],
)  # fmt: skip
def test_only_expected_file_names(server, folder, which, name):
    fields = server.publish(NEW, pack(f"{A},One"), rules())
    server.files[lists.MANIFEST] = sign(fields | {which: fields[which] | {"file": name}})
    with pytest.raises(ListsError, match="could not be read"):
        lists.find(folder)


# ----------------------------------------------------------------- hostile downloads


@pytest.mark.parametrize("which", ["hashes", "rules"])
@pytest.mark.parametrize(
    "damage",
    [lambda raw: raw[:-1], lambda raw: raw + b"x", lambda raw: bytes(len(raw)), lambda raw: b""],
    ids=["cut off", "too long", "other contents", "empty"],
)
def test_damaged_download_is_dropped(server, folder, old, which, damage):
    newest, before = lists.find(folder), contents(folder)
    file = getattr(newest, which).file
    server.files[file] = damage(server.files[file])
    with pytest.raises(ListsError, match="damaged"):
        lists.download(newest, folder)
    assert contents(folder) == before and lists.installed(folder) == old


def test_endless_download_is_cut_off(server, folder, monkeypatch):
    server.publish(NEW, pack(f"{A},One"), rules())
    newest = lists.find(folder)

    class Endless(io.BytesIO):
        reads = 0

        def read1(self, size):
            Endless.reads += 1
            return b"x" * size

    monkeypatch.setattr(updater, "_open", lambda name: Endless())
    with pytest.raises(ListsError, match="damaged"):
        lists.download(newest, folder)
    assert Endless.reads == 1


@pytest.mark.parametrize(
    "hashes",
    [
        b"not gzip",
        pack(f"{A},One")[:-5],
        gzip.compress(f"{A},One\n".encode()),
        gzip.compress(b"PK\x03\x04"),
        gzip.compress(f'["{A}"]'.encode()),
        pack(),
        pack(f'{A},"{"x" * 200_000}"'),  # more than the csv module takes
    ],
    ids=["not gzip", "cut off", "no header", "zip", "json", "no hashes", "huge name"],
)
def test_signed_but_unusable_hashes_are_not_installed(server, folder, old, hashes):
    server.publish(NEW, hashes, rules())
    before = contents(folder)
    with pytest.raises(ListsError, match="damaged"):
        lists.download(lists.find(folder), folder)
    assert contents(folder) == before


@pytest.mark.parametrize("which", ["hashes", "rules"])
def test_gzip_bomb_is_refused(server, folder, old, monkeypatch, which):
    monkeypatch.setattr(lists, "MAX_HASHES", 10_000)
    monkeypatch.setattr(lists, "MAX_COMMUNITY", 10_000)
    good = {"hashes": pack(f"{A},One"), "rules": rules()}
    bomb = gzip.compress(f"sha256,name\n{A},One\n".encode() + b"\n" * 1_000_000)
    server.publish(NEW, *(good | {which: bomb}).values())
    with pytest.raises(ListsError, match="damaged"):
        lists.download(lists.find(folder), folder)
    assert lists.installed(folder) == old


# --------------------------------------------------------------- stopping and crashing


@pytest.mark.parametrize("after", range(6))
def test_download_can_be_stopped_at_any_point(server, folder, old, after):
    newest, before, asked = lists.find(folder), contents(folder), []

    def stop():
        asked.append(1)
        return len(asked) > after

    try:
        lists.download(newest, folder, stop)
    except ListsStopped:
        assert len(asked) == after + 1  # at once
        assert contents(folder) == before and lists.installed(folder) == old
    else:
        assert len(asked) == 5 and after == 5
        assert lists.installed(folder) == newest


@pytest.mark.parametrize("step", range(6))
def test_crash_between_steps(server, folder, old, monkeypatch, step):
    """Each file takes two steps: writing it under another name, and renaming it."""
    newest, steps = lists.find(folder), []
    real_write, real_replace = Path.write_bytes, os.replace

    class Crash(BaseException):
        pass

    def counted(action):
        def run(*args):
            if len(steps) == step:
                raise Crash
            steps.append(args)
            return action(*args)

        return run

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_bytes", counted(real_write))
        patch.setattr(os, "replace", counted(real_replace))
        with pytest.raises(Crash):
            lists.download(newest, folder)
    assert lists.installed(folder) == old
    assert lists.read_hashes(old, folder) == [(A, "One")]
    lists.download(newest, folder)  # the next start
    assert lists.installed(folder) == newest and len(contents(folder)) == 3


def test_full_disk(server, folder, old, monkeypatch):
    newest = lists.find(folder)

    def full(self, raw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_bytes", full)
    with pytest.raises(ListsError, match="could not be saved: No space"):
        lists.download(newest, folder)
    assert lists.installed(folder) == old


@pytest.mark.parametrize("problem", [TimeoutError("timed out"), IncompleteRead(b"")])
def test_lost_connection(server, folder, old, monkeypatch, problem):
    newest, before = lists.find(folder), contents(folder)

    class Broken(io.BytesIO):
        def read(self, *_):
            raise problem

        read1 = read

    monkeypatch.setattr(updater, "_open", lambda name: Broken())
    with pytest.raises(ListsError, match="could not be reached"):
        lists.find(folder)
    with pytest.raises(ListsError, match="could not be reached"):
        lists.download(newest, folder)
    assert contents(folder) == before


def test_file_missing_on_the_server(server, folder):
    with pytest.raises(ListsError, match="error 404"):
        lists.find(folder)


# ------------------------------------------------------ the folder is open to other programs


def test_installed_lists_are_checked_again(server, folder, old):
    good = contents(folder)
    fields = server.publish(OLD, pack(f"{A},One"), rules("Old"))
    manifests = (b"", b"{}", sign(fields, OTHER), sign(fields | {"number": SHIPPED}))
    changes = [(lists.MANIFEST, raw) for raw in manifests]
    for name in (old.hashes.file, old.rules.file):
        changes += [(name, good[name][:-1]), (name, bytes(len(good[name]))), (name, None)]
    changes.append((lists.MANIFEST, None))
    for name, raw in changes:
        (folder / name).unlink() if raw is None else (folder / name).write_bytes(raw)
        assert lists.installed(folder) is None, (name, raw)
        (folder / name).write_bytes(good[name])
        assert lists.installed(folder) == old


def test_folders_in_place_of_files(server, folder, old):
    for name in (lists.MANIFEST, old.hashes.file):
        (folder / name).unlink()
        (folder / name).mkdir()
        assert lists.installed(folder) is None
    lists.discard(folder)
    assert lists.installed(folder / lists.MANIFEST) is None


def test_hashes_changed_after_the_check_are_not_read(server, folder, old):
    (folder / old.hashes.file).write_bytes(pack(f"{C},Bad"))
    with pytest.raises(ListsError, match="changed or removed"):
        lists.read_hashes(old, folder)


def test_damaged_lists_are_downloaded_again(server, folder, old):
    newest = lists.find(folder)
    lists.download(newest, folder)
    (folder / newest.hashes.file).write_bytes(b"")
    again = lists.find(folder)
    lists.download(again, folder)
    assert lists.installed(folder) == again == newest


# --------------------------------------------------------------------- how it was built


def test_copy_without_key(server, folder, old, monkeypatch):
    monkeypatch.setattr(updater, "public_key", lambda: None)
    assert lists.installed(folder) is None
    with pytest.raises(ListsError, match="without automatic updates"):
        lists.find(folder)


@pytest.mark.parametrize("text", [None, "", "x"])
def test_copy_without_number_takes_no_lists(server, folder, old, tmp_path, text):
    file = tmp_path / "app" / "data" / "lists_number.txt"
    file.unlink() if text is None else file.write_text(text)
    assert lists.installed(folder) is None
    with pytest.raises(ListsError, match="without list updates"):
        lists.find(folder)


def test_shipped_number():
    assert 2026010100 < lists.shipped_number() < 2100000000


def test_address_is_read_when_it_is_used(monkeypatch, folder):
    seen = []

    def urlopen(request, timeout):
        seen.append(request.full_url)
        raise OSError("offline")

    monkeypatch.setattr(updater, "SOURCE", "https://example.test/")
    monkeypatch.setattr(updater, "public_key", KEY.public_key)
    monkeypatch.setattr(updater.urllib.request, "urlopen", urlopen)
    with pytest.raises(ListsError, match="could not be reached: offline"):
        lists.find(folder)
    assert seen == ["https://example.test/lists.json"]


# ------------------------------------------------------------------- the hash database


@pytest.fixture
def db(tmp_path):
    database = HashDatabase(tmp_path / "h.db")
    yield database
    database.close()


def test_replace_adds_and_withdraws(db):
    assert db.replace([(A, "One"), (B, "Two"), (B, "Two")], "L") == 2
    assert (db.count(), db.count_of("L")) == (2, 2)
    assert db.replace([(B, "Renamed"), (C, "Three"), (hashdb.EMPTY_FILE, "oops")], "L") == 1
    assert [db.lookup(h) for h in (A, B, C)] == [None, "Renamed", "Three"]
    assert db.lookup(hashdb.EMPTY_FILE) is None
    assert db.replace([], "L") == 0 and db.count() == 0


@pytest.mark.parametrize("list_first", [True, False])
def test_withdrawn_hash_stays_if_another_source_has_it(db, list_first):
    steps = [
        lambda: db.replace([(A, "List"), (B, "List")], "L"),
        lambda: db.add([(A, "Mine")], "M"),
    ]
    added = [step() for step in (steps if list_first else steps[::-1])]
    assert added == ([2, 0] if list_first else [1, 1])  # a known hash is not new
    assert (db.lookup(A), db.count(), db.count_of("L"), db.count_of("M")) == ("Mine", 2, 2, 1)
    db.replace([], "L")
    assert (db.lookup(A), db.lookup(B), db.count()) == ("Mine", None, 1)


def test_two_lists_do_not_disturb_each_other(db):
    db.replace([(A, "x")], "L")
    assert db.replace([(A, "y"), (B, "y")], "K") == 1
    assert db.count() == 2
    db.replace([], "L")
    assert db.lookup(A) == "y" and db.count_of("K") == 2


def test_replace_also_covers_what_was_added_before(db):
    db.add([(A, "x"), (B, "x")], "L")
    assert db.replace([(B, "y")], "L") == 0
    assert db.lookup(A) is None and db.lookup(B) == "y" and db.count_of("L") == 1


def test_failed_replace_changes_nothing(db, monkeypatch):
    db.replace([(A, "One")], "L")
    with pytest.raises(ValueError):
        db.replace([(B, "Two"), ("not a hash", "")], "L")
    with pytest.raises(sqlite3.Error):
        db.replace([(B, "Two")], object())  # cannot be stored, which shows half way
    assert (db.lookup(A), db.lookup(B)) == ("One", None)
    assert db.replace([(B, "Two")], "L") == 1  # and the next one works


def test_lookups_during_replace_see_one_list_or_the_other(db):
    """A and B are in every version of the list, so they may never be missing."""
    filler = [[(f"{n:064x}", "x") for n in range(start, start + 3000)] for start in (1, 9001)]
    both = [(A, "One"), (B, "Two")]
    db.replace(both + filler[0], "L")
    done, wrong = threading.Event(), []

    def look():
        while not done.is_set():
            if db.lookup(A) != "One" or db.lookup(B) != "Two" or db.count() != 3002:
                wrong.append(1)

    threads = [threading.Thread(target=look) for _ in range(4)]
    for thread in threads:
        thread.start()
    for turn in range(10):
        db.replace(both + filler[turn % 2], "L")
    done.set()
    for thread in threads:
        thread.join()
    assert not wrong


OLD_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS hashes"
    "(sha256 BLOB PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL) WITHOUT ROWID"
)


def test_database_of_an_earlier_version_and_back(tmp_path):
    file = tmp_path / "h.db"
    old_db = sqlite3.connect(file)
    old_db.execute(OLD_SCHEMA)
    old_db.execute("INSERT INTO hashes VALUES (?, 'Mine', 'M')", (bytes.fromhex(A),))
    old_db.commit()
    old_db.close()
    new = HashDatabase(file)
    assert not new.problem and new.lookup(A) == "Mine"
    assert new.replace([(A, "List"), (B, "List")], "L") == 1
    new.close()
    old_db = sqlite3.connect(file)  # what earlier versions do
    old_db.execute(OLD_SCHEMA)
    old_db.execute("INSERT OR IGNORE INTO hashes VALUES (?, 'x', 'M')", (bytes.fromhex(C),))
    old_db.commit()
    assert old_db.execute("SELECT COUNT(*) FROM hashes").fetchone() == (2,)
    old_db.close()
    new = HashDatabase(file)
    assert (new.count(), new.count_of("L")) == (3, 2)
    new.close()
