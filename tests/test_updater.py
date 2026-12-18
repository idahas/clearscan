"""Update tests. The network is replaced by a folder, and the .exe by small harmless files."""

from __future__ import annotations

import hashlib
import io
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

import release  # noqa: E402
from clearscan import updater  # noqa: E402
from clearscan.updater import Update, UpdateError, UpdateStopped  # noqa: E402

KEY, OTHER = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
NEW = b"new program" * 1000


def fields(**changes) -> dict:
    digest = hashlib.sha256(NEW).hexdigest()
    return {"version": "99.0.0", "size": len(NEW), "sha256": digest, "notes": "n"} | changes


@pytest.fixture
def server(monkeypatch):
    files = {updater.MANIFEST: release.sign(KEY, fields()), "ClearScan-99.0.0.exe": NEW}
    monkeypatch.setattr(updater, "public_key", KEY.public_key)
    monkeypatch.setattr(updater, "_open", lambda name: io.BytesIO(files[name]))
    return files


@pytest.fixture
def exe(tmp_path):
    file = tmp_path / "ClearScan.exe"
    file.write_bytes(b"current program")
    return file


def test_update_from_start_to_finish(server, exe):
    update = updater.find()
    assert update.version == "99.0.0"
    updater.download(update, exe)
    assert exe.read_bytes() == b"current program"  # nothing changes before install
    updater.install(update, exe)
    assert exe.read_bytes() == NEW
    updater.clean_up(exe)
    assert [p.name for p in exe.parent.iterdir()] == ["ClearScan.exe"]


@pytest.mark.parametrize("version", ["0.0.1", updater.__version__])
def test_same_or_older_version_is_not_offered(server, version):
    server[updater.MANIFEST] = release.sign(KEY, fields(version=version))
    assert updater.find() is None


def test_versions_compare_as_numbers():
    assert updater.version_key("2.10.0") > updater.version_key("2.9.9")


def test_wrong_key_is_rejected(server):
    server[updater.MANIFEST] = release.sign(OTHER, fields())
    with pytest.raises(UpdateError, match="not signed"):
        updater.find()


def test_edited_manifest_is_rejected(server):
    good = json.loads(release.sign(KEY, fields()))
    good["payload"] = json.loads(release.sign(OTHER, fields(sha256="0" * 64)))["payload"]
    server[updater.MANIFEST] = json.dumps(good).encode()
    with pytest.raises(UpdateError, match="not signed"):
        updater.find()


@pytest.mark.parametrize("raw", [b"", b"[]", b"{}", b"<html>", b'{"payload":"x","signature":"y"}'])
def test_garbage_manifest_is_rejected(server, raw):
    server[updater.MANIFEST] = raw
    with pytest.raises(UpdateError):
        updater.find()


@pytest.mark.parametrize(
    "bad", [{"version": "../../x"}, {"size": 0}, {"size": 10**12}, {"sha256": "zz"}]
)
def test_signed_nonsense_is_rejected(server, bad):
    server[updater.MANIFEST] = release.sign(KEY, fields(**bad))
    with pytest.raises(UpdateError):
        updater.find()


@pytest.mark.parametrize("body", [NEW[:-1], NEW + b"x", b"y" * len(NEW), b""])
def test_wrong_download_is_dropped(server, exe, body):
    server["ClearScan-99.0.0.exe"] = body
    with pytest.raises(UpdateError, match="damaged"):
        updater.download(updater.find(), exe)
    assert [p.name for p in exe.parent.iterdir()] == ["ClearScan.exe"]


def test_update_changed_after_download_is_not_installed(server, exe):
    update = updater.find()
    updater.download(update, exe)
    updater._staged(exe).write_bytes(b"swapped")
    with pytest.raises(UpdateError, match="changed"):
        updater.install(update, exe)
    assert exe.read_bytes() == b"current program"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file swap")
def test_failed_swap_keeps_the_current_version(server, exe):
    update = updater.find()
    updater.download(update, exe)
    with open(updater._staged(exe), "rb"), pytest.raises(UpdateError):  # in use
        updater.install(update, exe)
    assert exe.read_bytes() == b"current program"


def test_update_left_over_from_a_shutdown(server, exe):
    assert updater.pending(exe) is None
    updater.download(updater.find(), exe)
    waiting = updater.pending(exe)
    assert waiting.version == "99.0.0"
    updater.install(waiting, exe)
    assert exe.read_bytes() == NEW
    assert updater.pending(exe) is None  # so it cannot restart again and again
    assert sorted(f.name for f in exe.parent.iterdir()) == ["ClearScan.exe", "ClearScan.old"]


def test_left_over_update_is_checked_again(server, exe):
    updater.download(updater.find(), exe)
    note = updater._note(exe)
    good = note.read_bytes()
    updater._staged(exe).write_bytes(b"swapped")
    assert updater.pending(exe) is None
    updater._staged(exe).write_bytes(NEW)
    assert updater.pending(exe)
    for bad in (b"", b"{}", release.sign(OTHER, fields()), release.sign(KEY, fields(version="0.1.0"))):
        note.write_bytes(bad)
        assert updater.pending(exe) is None
    note.write_bytes(good)
    updater.discard(exe)
    assert [f.name for f in exe.parent.iterdir()] == ["ClearScan.exe"]


def test_download_can_be_stopped(server, exe):
    with pytest.raises(UpdateStopped):
        updater.download(updater.find(), exe, lambda: True)
    assert updater.pending(exe) is None
    assert [f.name for f in exe.parent.iterdir()] == ["ClearScan.exe"]


def test_download_reports_its_progress(server, exe, monkeypatch):
    class Slow(io.BytesIO):
        def read1(self, size):
            return super().read1(len(NEW) // 10)

    monkeypatch.setattr(updater, "_open", lambda name: Slow(server[name]))
    seen = []
    updater.download(updater.find(), exe, progress=seen.append)
    assert seen == list(range(10, 101, 10))


def test_copy_without_key_says_so(monkeypatch, tmp_path):
    monkeypatch.setattr(updater.paths, "resource_dir", lambda: tmp_path)
    with pytest.raises(UpdateError, match="without automatic updates"):
        updater.find()


def test_release_folder_is_accepted_by_the_updater(monkeypatch, tmp_path):
    exe = tmp_path / "built.exe"
    exe.write_bytes(NEW)
    folder = tmp_path / "release"
    folder.mkdir()
    (folder / "ClearScan-0.0.1.exe").write_bytes(b"old")
    monkeypatch.setattr(release, "exe_version", lambda p: release.__version__)
    monkeypatch.setattr(updater, "public_key", KEY.public_key)
    release.make("notes", exe, folder, KEY)
    update = updater.read_manifest((folder / "latest.json").read_bytes(), KEY.public_key())
    expected = Update(release.__version__, updater.file_name(release.__version__), len(NEW),
                      hashlib.sha256(NEW).hexdigest(), "notes")
    assert update == expected
    assert sorted(p.name for p in folder.iterdir()) == [expected.file, "latest.json"]


def test_release_refuses_a_stale_build(monkeypatch, tmp_path):
    monkeypatch.setattr(release, "exe_version", lambda p: "0.0.1")
    with pytest.raises(SystemExit):
        release.make("n", tmp_path / "x.exe", tmp_path / "release", KEY)
