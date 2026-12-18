"""Files of Windows stay, strangers in its folder may go. Real system files are only read."""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import paths, quarantine, system_files  # noqa: E402
from clearscan.quarantine import ActionError  # noqa: E402
from clearscan.signatures import Signature  # noqa: E402

pytestmark = pytest.mark.skipif(not paths.IS_WINDOWS, reason="Windows only")
WINDOWS = Path(os.environ.get("SystemRoot", r"C:\Windows"))


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A folder that stands in for C:\\Windows."""
    root = tmp_path / "Win"
    monkeypatch.setattr(paths, "windows_dir", lambda: paths.norm(root))
    (root / "System32").mkdir(parents=True)
    shutil.copy(WINDOWS / "System32" / "cmd.exe", root / "System32")  # never started

    def make(name: str) -> str:
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"not a real program")
        return str(file)

    return make


def test_a_stranger_in_a_made_up_folder_can_be_quarantined_but_not_deleted(fake, tmp_path):
    miner = fake(r"SystemHealth\Update\xmrig-v2\xmrig.exe")
    assert paths.is_protected(miner) and not system_files.is_part_of_windows(miner)
    digest = hashlib.sha256(b"not a real program").hexdigest()
    with pytest.raises(ActionError, match="Quarantine it instead"):
        quarantine.delete_permanently(miner, digest)
    vault = quarantine.Vault(tmp_path / "vault")
    item = vault.add(miner, digest, "Coin miner")
    assert not os.path.exists(miner)
    vault.restore(item)
    assert os.path.exists(miner)


@pytest.mark.parametrize(
    "name",
    [
        r"WinSxS\x\a.dll",
        r"assembly\NativeImages\a.ni.dll",
        r"System32\DriverStore\a.dll",
        r"System32\config\SYSTEM",
        r"System32\drivers\a.sys",
        r"explorer.dat",
        r"System32\printer.dll",
        r"SysWOW64\printer.dll",
    ],
)
def test_places_and_kinds_that_are_never_touched(fake, name):
    file = fake(name)
    assert system_files.is_part_of_windows(file)
    with pytest.raises(ActionError, match="operating system"):
        quarantine.delete_permanently(file, "0" * 64)


@pytest.mark.parametrize("status", ["valid", "invalid", "unknown"])
def test_any_doubt_about_the_signature_protects_the_file(fake, monkeypatch, status):
    def check(path):
        return Signature("valid" if path.endswith("cmd.exe") else status, "")

    monkeypatch.setattr(system_files.signatures, "check", check)
    assert system_files.is_part_of_windows(fake("a.exe"))


def test_nothing_is_a_stranger_while_windows_cannot_check_signatures(fake, monkeypatch):
    monkeypatch.setattr(system_files.signatures, "check", lambda p: Signature("unsigned", ""))
    assert system_files.is_part_of_windows(fake("a.exe"))


def test_a_file_that_is_gone_is_not_called_part_of_windows(fake):
    miner = fake(r"SystemHealth\xmrig.exe")
    os.remove(miner)
    with pytest.raises(ActionError, match="no longer there"):
        quarantine.check_removable(miner)


@pytest.mark.parametrize("owner", ["", system_files._INSTALLER])
def test_files_installed_by_windows_are_protected_without_a_signature(fake, monkeypatch, owner):
    monkeypatch.setattr(system_files, "_owner", lambda p: owner)
    assert system_files.is_part_of_windows(fake("a.exe"))


def test_real_windows_programs_are_recognised(tmp_path):
    assert system_files._owner(str(WINDOWS / "System32" / "notepad.exe")) == system_files._INSTALLER
    assert system_files._owner(str(tmp_path)).startswith("S-1-")
    assert system_files._owner(str(tmp_path / "missing")) == ""
    vital = "ntoskrnl winlogon wininit csrss lsass services svchost smss cmd notepad userinit dwm"
    for file in [WINDOWS / "explorer.exe"] + [WINDOWS / f"System32/{n}.exe" for n in vital.split()]:
        assert file.exists() and system_files.is_part_of_windows(str(file)), file
    for file in sorted((WINDOWS / "System32").glob("*.dll"))[:200]:
        assert system_files.is_part_of_windows(str(file)), file


def test_files_elsewhere_are_not_part_of_windows(tmp_path):
    (tmp_path / "a.exe").write_bytes(b"x")
    assert not system_files.is_part_of_windows(str(tmp_path / "a.exe"))
