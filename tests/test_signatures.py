"""Signature tests. System files are only read or copied, and the copies are never started."""

from __future__ import annotations

import ctypes
import os
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import paths, signatures  # noqa: E402
from clearscan.signatures import UNKNOWN, UNSIGNED, check  # noqa: E402

pytestmark = pytest.mark.skipif(not paths.IS_WINDOWS, reason="Windows only")

SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
CATALOG_SIGNED = SYSTEM / "cmd.exe"


def certificate_table(data: bytes) -> tuple[int, int, int]:
    """Where the program header stores the table's position and size, and both values."""
    start = struct.unpack_from("<I", data, 0x3C)[0]
    wide = struct.unpack_from("<H", data, start + 24)[0] == 0x20B
    field = start + (136 if wide else 120) + 32
    return field, *struct.unpack_from("<II", data, field)


@pytest.fixture(scope="module")
def embedded() -> Path:
    """Some valid program that carries its own signature."""
    places = [
        (SYSTEM / "drivers", "*.sys"),
        (Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft", "Edge/Application/*.exe"),
        (SYSTEM, "*.exe"),
    ]
    for folder, pattern in places:
        for path in list(folder.glob(pattern))[:150]:
            try:
                if path.stat().st_size > 8_000_000:
                    continue
                data = path.read_bytes()
                if data[:2] == b"MZ" and certificate_table(data)[2]:
                    if signatures.check(str(path)).status == "valid":
                        return path
            except (OSError, struct.error):
                continue
    pytest.skip("no program with its own signature on this computer")


def test_catalog_signed():
    result = check(str(CATALOG_SIGNED))
    assert certificate_table(CATALOG_SIGNED.read_bytes())[2] == 0  # nothing in the file itself
    assert result.status == "valid"
    assert "Microsoft" in result.signer


def test_embedded_signed(embedded, tmp_path):
    copy = tmp_path / "copy.exe"
    copy.write_bytes(embedded.read_bytes())
    result = check(str(copy))
    assert result.status == "valid"
    assert result.signer


@pytest.mark.parametrize(
    "content", [b"", b"x", b"MZ", b"MZ" + b"\xff" * 5000, b"just text\r\n"]
)
def test_unsigned(tmp_path, content):
    file = tmp_path / "file.exe"
    file.write_bytes(content)
    assert check(str(file)) == UNSIGNED


def test_one_changed_byte_breaks_embedded_signature(embedded, tmp_path):
    data = bytearray(embedded.read_bytes())
    data[len(data) // 2 if certificate_table(data)[1] > len(data) // 2 else 0x400] ^= 1
    copy = tmp_path / "changed.exe"
    copy.write_bytes(data)
    assert check(str(copy)).status == "invalid"


def test_one_changed_byte_breaks_catalog_signature(tmp_path):
    data = bytearray(CATALOG_SIGNED.read_bytes())
    copy = tmp_path / "copy.exe"
    copy.write_bytes(data)
    assert check(str(copy)).status == "valid"
    data[len(data) // 2] ^= 1
    copy.write_bytes(data)
    assert check(str(copy)) == UNSIGNED  # no catalog lists it any more


def test_data_hidden_behind_the_signature(embedded, tmp_path):
    data = bytearray(embedded.read_bytes())
    field, position, size = certificate_table(data)
    assert position + size == len(data)
    data += b"hidden!!"
    struct.pack_into("<I", data, field + 4, size + 8)
    struct.pack_into("<I", data, position, struct.unpack_from("<I", data, position)[0] + 8)
    copy = tmp_path / "padded.exe"
    copy.write_bytes(data)
    assert check(str(copy)).status == "invalid"


def test_data_appended_to_signed_file(embedded, tmp_path):
    copy = tmp_path / "appended.exe"
    copy.write_bytes(embedded.read_bytes() + b"appended")
    assert check(str(copy)).status != "valid"


def test_cannot_be_checked(tmp_path):
    for path in (tmp_path / "missing.exe", tmp_path, "", "bad\0name", "x" * 40000):
        assert check(str(path)) == UNKNOWN


def test_never_raises(monkeypatch):
    def broken(*_):
        raise RuntimeError

    monkeypatch.setattr(signatures, "_check_embedded", broken)
    assert check(str(CATALOG_SIGNED)) == UNKNOWN


def test_long_path(tmp_path):
    folder = tmp_path / ("a" * 120) / ("b" * 120)
    os.makedirs(paths.io_path(folder))
    target = str(folder / "cmd.exe")
    with open(paths.io_path(target), "wb") as file:
        file.write(CATALOG_SIGNED.read_bytes())
    assert len(target) > 260
    assert check(target).status == "valid"


@pytest.mark.parametrize(
    ("code", "status"),
    [
        (0, "valid"),
        (0x800B0100, "unsigned"),  # no signature
        (0x800B0101, "invalid"),  # expired
        (0x800B0109, "invalid"),  # root not trusted
        (0x800B010C, "invalid"),  # withdrawn
        (0x80096010, "invalid"),  # contents changed
        (0x80092003, "unknown"),  # file could not be read
        (0x80070005, "unknown"),  # access denied
        (0x800B0109 - 2**32, "invalid"),  # as ctypes returns it
    ],
)
def test_meaning_of_windows_answers(code, status):
    assert signatures._status(code) == status


def test_concurrent(embedded, tmp_path):
    plain = tmp_path / "plain.txt"
    plain.write_text("plain")
    jobs = [str(CATALOG_SIGNED), str(embedded), str(plain)] * 30
    with ThreadPoolExecutor(8) as pool:
        results = [r.status for r in pool.map(check, jobs)]
    assert results == ["valid", "valid", "unsigned"] * 30


def test_no_handle_leak(embedded, tmp_path):
    changed = tmp_path / "changed.exe"
    data = bytearray(embedded.read_bytes())
    data[-100] ^= 1  # damages the signature itself
    changed.write_bytes(data)
    plain = tmp_path / "plain.txt"
    plain.write_text("plain")
    files = [str(f) for f in (CATALOG_SIGNED, embedded, changed, plain, tmp_path / "missing")]

    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]

    def handles() -> int:
        count = ctypes.c_ulong()
        assert kernel32.GetProcessHandleCount(
            kernel32.GetCurrentProcess(), ctypes.byref(count)
        )
        return count.value

    for file in files * 5:  # Windows loads its libraries first
        check(file)
    before = handles()
    for file in files * 60:
        check(file)
    assert handles() - before < 20
