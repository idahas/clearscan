"""Tests for looking inside archives and Office files. All fixtures are harmless and made here."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import random
import struct
import sys
import tarfile
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clearscan import archives  # noqa: E402
from clearscan.archives import MB, Container, is_container  # noqa: E402

TEXT = b"hello from inside\r\n" * 20


# -------------------------------------------------------------------- fixtures


def make_zip(files, method=zipfile.ZIP_DEFLATED) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as z:
        for name, data in files.items() if isinstance(files, dict) else files:
            z.writestr(name, data)
    return out.getvalue()


def make_tar(files, mode="w", **options) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode, **options) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def ovba(text: bytes) -> bytes:
    """MS-OVBA compression, with the simplest possible search for repeats."""
    out = bytearray(b"\x01")
    for start in range(0, len(text), 4096):
        chunk, body, pos = text[start : start + 4096], bytearray(), 0
        while pos < len(chunk):
            flags, items = 0, bytearray()
            for bit in range(8):
                if pos >= len(chunk):
                    break
                bits = max(4, (pos - 1).bit_length()) if pos else 4
                length = 0
                for size in range(min(len(chunk) - pos, (0xFFFF >> bits) + 3, 40), 2, -1):
                    at = chunk.rfind(chunk[pos : pos + size], max(0, pos - (1 << bits)), pos + size - 1)
                    if at >= 0:
                        length = size
                        break
                if length:
                    flags |= 1 << bit
                    items += struct.pack("<H", (pos - at - 1) << (16 - bits) | (length - 3))
                    pos += length
                else:
                    items.append(chunk[pos])
                    pos += 1
            body += bytes([flags]) + items
        out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)


def make_ole(streams, shift=9) -> bytes:
    """A minimal compound file. Streams under 4096 bytes go to the mini stream, as they must."""
    sector, free, last = 1 << shift, 0xFFFFFFFF, 0xFFFFFFFE
    body, fat, mini, mini_fat = bytearray(), [], bytearray(), []

    def store(data: bytes) -> int:
        count = -(-len(data) // sector)
        first = len(fat)
        fat.extend([*range(first + 1, first + count), last])
        body.extend(data.ljust(count * sector, b"\0"))
        return first

    def entry(name, kind, start, size):
        raw = name.encode("utf-16-le")
        head = raw.ljust(64, b"\0") + struct.pack("<HBB", len(raw) + 2, kind, 1)
        links = struct.pack("<III", free, free, free)
        return (head + links + bytes(36) + struct.pack("<IQ", start, size)).ljust(128, b"\0")

    entries = []
    for name, data in streams:
        if len(data) >= 4096:
            start = store(data)
        else:
            count = -(-len(data) // 64)
            start = len(mini_fat)
            mini_fat.extend([*range(start + 1, start + count), last])
            mini.extend(data.ljust(count * 64, b"\0"))
        entries.append(entry(name, 2, start, len(data)))
    root = entry("Root Entry", 5, store(bytes(mini)) if mini else last, len(mini))
    directory = store(root + b"".join(entries))
    numbers = struct.pack(f"<{len(mini_fat)}I", *mini_fat)
    mini_start = store(numbers.ljust(-(-len(numbers) // sector) * sector, b"\xff")) if mini else last

    per = sector // 4
    count = 1
    while count * per < len(fat) + count:
        count += 1
    assert count <= 109
    first = len(fat)
    fat += [0xFFFFFFFD] * count
    fat += [free] * (count * per - len(fat))
    body += struct.pack(f"<{len(fat)}I", *fat)
    header = archives.OLE_MAGIC + bytes(16)
    header += struct.pack("<HHHHH", 0x3E, 3 if shift == 9 else 4, 0xFFFE, shift, 6) + bytes(10)
    header += struct.pack("<IIIIIIII", count, directory, 0, 4096, mini_start, 1, last, 0)
    header += struct.pack("<109I", *range(first, first + count), *[free] * (109 - count))
    return header.ljust(sector, b"\0") + bytes(body)


def record(kind: int, value: bytes) -> bytes:
    return struct.pack("<HI", kind, len(value)) + value


def vba_streams(modules, junk=b"compiled code \x01\x02" * 40, listing=True):
    """What Office stores for a VBA project: compiled code, then the source, in each module."""
    names = record(0x01, struct.pack("<I", 1))
    names += struct.pack("<HI", 0x09, 4) + bytes(6)  # states 4 bytes, has 6
    names += record(0x0F, struct.pack("<H", len(modules)))
    for name in modules:
        names += record(0x19, name.encode()) + record(0x1A, name.encode())
        names += record(0x32, name.encode("utf-16-le")) + record(0x31, struct.pack("<I", len(junk)))
        names += record(0x21, b"") + record(0x2B, b"")
    streams = [("dir", ovba(names))] if listing else []
    return streams + [(name, junk + ovba(text)) for name, text in modules.items()]


MODULES = {
    "ThisDocument": b'Attribute VB_Name = "ThisDocument"\r\nSub Document_Open()\r\n  Helper\r\nEnd Sub\r\n',
    "Module1": b'Attribute VB_Name = "Module1"\r\nSub Helper()\r\n  MsgBox "harmless"\r\nEnd Sub\r\n'
    + b"' a comment that makes this module longer\r\n" * 300,
}


def read(data, name="top.bin"):
    box = Container(data, name)
    return {m.name: m.data for m in box}, box


# -------------------------------------------------------------- ordinary files


@pytest.mark.parametrize(
    "method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA]
)
def test_zip_methods(method):
    big = random.Random(1).randbytes(300_000) + bytes(300_000)
    data = make_zip({"a/b.js": TEXT, "big.bin": big, "empty.txt": b"", "dir/": b""}, method)
    found, box = read(data)
    assert found == {"a/b.js": TEXT, "big.bin": big, "empty.txt": b""}
    assert (box.encrypted, box.incomplete) == (0, False)
    assert read(data)[0] == {m.name: m.data for m in box}  # can be read again


def test_zip_with_sizes_written_after_the_data_and_zip64():
    class Pipe(io.BytesIO):
        def seekable(self):
            return False

        def seek(self, *_):
            raise OSError

        tell = seek

    pipe = Pipe()
    with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("streamed.txt", TEXT)
    found, box = read(pipe.getvalue())
    assert found == {"streamed.txt": TEXT} and not box.incomplete

    large = io.BytesIO()
    with zipfile.ZipFile(large, "w") as z, z.open("large.txt", "w", force_zip64=True) as f:
        f.write(TEXT)
    assert read(large.getvalue())[0] == {"large.txt": TEXT}

    # All numbers moved to the zip64 fields, as in an archive over 4 GB.
    normal = make_zip({"a.txt": TEXT}, zipfile.ZIP_STORED)
    start = normal.index(b"PK\1\2")
    entry = bytearray(normal[start : normal.index(b"PK\5\6")])
    entry[20:28] = b"\xff" * 8
    entry[42:46] = b"\xff" * 4
    entry[30:32] = struct.pack("<H", 28)
    entry += struct.pack("<HHQQQ", 1, 24, len(TEXT), len(TEXT), 0)
    end = struct.pack("<4sQHHIIQQQQ", b"PK\6\6", 44, 45, 45, 0, 0, 1, 1, len(entry), start)
    end += struct.pack("<4sIQI", b"PK\6\7", 0, start + len(entry), 1)
    end += struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 0xFFFF, 0xFFFF, 2**32 - 1, 2**32 - 1, 0)
    raw = normal[:start] + entry + end
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        assert z.read("a.txt") == TEXT
    found, box = read(raw)
    assert found == {"a.txt": TEXT} and not box.incomplete


@pytest.mark.parametrize(
    ("pack", "ending"), [(gzip.compress, "gz"), (bz2.compress, "bz2"), (lzma.compress, "xz")]
)
def test_single_file_compression(pack, ending):
    for data in (TEXT, b"", random.Random(2).randbytes(200_000)):
        found, box = read(pack(data), f"C:\\x\\notes.js.{ending}")
        assert found == {"notes.js": data} and not box.incomplete
    joined = pack(b"one ") + pack(b"two")  # all three formats allow this
    assert read(joined, f"a.{ending}")[0] == {"a": b"one two"}


def test_gzip_uses_the_name_stored_inside():
    out = io.BytesIO()
    with gzip.GzipFile("evil.js", "wb", fileobj=out) as f:
        f.write(TEXT)
    assert read(out.getvalue(), "photo.gz")[0] == {"evil.js": TEXT}


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
@pytest.mark.parametrize("layout", [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT, tarfile.USTAR_FORMAT])
def test_tar(mode, layout):
    files = {
        "a.txt": TEXT,
        "deep/" * 24 + "long.js": b"x" * 5000,
        "empty": b"",
        "big": random.Random(3).randbytes(700_001),
    }
    if layout != tarfile.USTAR_FORMAT:
        files |= {"n" * 300 + ".js": b"1", "ünïcode.txt": b"2"}
    found, box = read(make_tar(files, mode, format=layout))
    long_parts = {("..." + n[-497:] if "/" not in n and len(n) > 500 else n): d for n, d in files.items()}
    expected = {"/".join(n.split("/")[-20:]): d for n, d in long_parts.items()}
    assert found == expected and not box.incomplete


def test_tar_links_and_folders_are_not_followed():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE):
            info = tarfile.TarInfo("entry")
            info.type, info.linkname = kind, "/etc/passwd"
            t.addfile(info)
        info = tarfile.TarInfo("../../up.txt")
        info.size = 2
        t.addfile(info, io.BytesIO(b"ok"))
    found, box = read(out.getvalue())
    assert found == {"../../up.txt": b"ok"} and not box.incomplete


def test_large_tar_gz_is_read_straight_through():
    files = {f"{i}.bin": random.Random(i).randbytes(9 * MB) for i in range(5)}
    found, box = read(make_tar(files, "w:gz", compresslevel=0), "a.tgz")
    assert found == files and not box.incomplete  # 45 MB, more than one member may have


def test_nested_archives_and_names():
    inner = make_zip({"evil.js": TEXT})
    data = make_zip({"inner.zip": inner, "t.tgz": make_tar({"x/inner.zip": inner}, "w:gz")})
    assert list(read(data)[0]) == [
        "inner.zip",
        "inner.zip/evil.js",
        "t.tgz",
        "t.tgz/x/inner.zip",
        "t.tgz/x/inner.zip/evil.js",
    ]


@pytest.mark.parametrize(
    "data", [b"", b"PK", b"MZ" + bytes(600), TEXT, bytes(2000), b"BZh9 is a word", b"\x1f\x8b"]
)
def test_other_files_are_not_containers(data):
    assert not is_container(data)
    assert read(data)[0] == {}


def test_is_container():
    for data in (
        make_zip({"a": b""}),
        make_tar({"a": b""}),
        gzip.compress(b""),
        bz2.compress(b""),
        bz2.compress(b"1"),
        lzma.compress(b""),
        make_ole([("x", b"1")]),
    ):
        assert is_container(data)


# -------------------------------------------------------------- Office and OLE


@pytest.mark.parametrize(
    ("packed", "text"),
    [  # the three examples in the MS-OVBA specification, 3.2
        (
            "01 19 B0 00 61 62 63 64 65 66 67 68 00 69 6A 6B 6C 6D 6E 6F 70 00 71 72 73 74 75 76 2E",
            b"abcdefghijklmnopqrstuv.",
        ),
        (
            "01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 "
            "30 6D 6E 6F 70 06 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C",
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa",
        ),
        ("01 03 B0 02 61 45 00", b"a" * 73),
    ],
)
def test_vba_decompression_matches_the_specification(packed, text):
    assert archives._vba_decompress(bytes.fromhex(packed), 0, MB) == (text, True)


def test_vba_decompression_round_trip():
    rng = random.Random(4)
    for size in (1, 15, 16, 17, 33, 4095, 4096, 4097, 20_000):
        text = bytes(rng.choice(b"abcd ") for _ in range(size))
        assert archives._vba_decompress(ovba(text), 0, MB) == (text, True)
    raw = b"\x01" + struct.pack("<H", 0x3FFF) + bytes(range(256)) * 16  # an uncompressed chunk
    assert archives._vba_decompress(raw, 0, MB) == (bytes(range(256)) * 16, True)


@pytest.mark.parametrize("shift", [9, 12])
def test_macros_in_an_old_office_file(shift):
    streams = [("WordDocument", bytes(9000)), *vba_streams(MODULES)]
    found, box = read(make_ole(streams, shift), "C:\\x\\report.doc")
    assert list(found) == ["report.doc (macros)"] and not box.incomplete
    assert found["report.doc (macros)"] == b"\r\n".join(MODULES.values())


def test_macros_in_a_new_office_file():
    project = make_ole(vba_streams(MODULES))
    data = make_zip({"[Content_Types].xml": b"<x/>", "word/vbaProject.bin": project})
    found, box = read(data, "a.docm")
    assert b"Sub Document_Open" in found["word/vbaProject.bin (macros)"]
    assert found["word/vbaProject.bin"] == project and not box.incomplete


def test_macros_are_found_without_the_list_of_modules():
    found, _ = read(make_ole(vba_streams(MODULES, listing=False)), "a.doc")
    assert found["a.doc (macros)"] == b"\r\n".join(MODULES.values())
    wrong = [("dir", ovba(record(0x32, b"M\0") + record(0x31, b"\xff\xff\xff\xff")))]
    found, _ = read(make_ole(wrong + vba_streams(MODULES, listing=False)), "a.doc")
    assert b"Document_Open" in found["a.doc (macros)"]


def test_macros_in_powerpoint():
    project = make_ole(vba_streams(MODULES))
    packed = zlib.compress(project)
    atom = struct.pack("<HHII", 0x10, 0x1011, len(packed) + 4, len(project)) + packed
    found, box = read(make_ole([("PowerPoint Document", bytes(5000) + atom + bytes(50))]), "a.ppt")
    assert b"Document_Open" in found["embedded object (macros)"] and not box.incomplete


def test_embedded_package():
    content = b"WScript.Echo 1\r\n"
    body = b"\x02\0run.vbs\0C:\\x\\run.vbs\0\0\0\3\0" + struct.pack("<I", 9) + b"C:\\t.vbs\0"
    body += struct.pack("<I", len(content)) + content + bytes(6)
    stream = struct.pack("<I", len(body)) + body
    ole = make_ole([("\x01Ole10Native", stream)])
    found, _ = read(make_zip({"word/embeddings/oleObject1.bin": ole}), "a.docx")
    assert found["word/embeddings/oleObject1.bin/run.vbs"] == content
    found, _ = read(make_ole([("\x01Ole10Native", b"\x05\0\0\0other")]), "a.doc")
    assert found == {"embedded object": b"other"}


def test_office_file_with_a_password():
    _, box = read(make_ole([("EncryptionInfo", b"x" * 50), ("EncryptedPackage", b"y" * 5000)]))
    assert box.encrypted == 1


# --------------------------------------------------------------- hostile input


def test_encrypted_and_unsupported_members_do_not_hide_the_rest():
    raw = bytearray(make_zip({"secret.txt": TEXT, "odd.txt": TEXT, "fine.txt": TEXT}))
    first = raw.index(b"PK\1\2")
    raw[first + 8] |= 1
    second = raw.index(b"PK\1\2", first + 4)
    raw[second + 10] = 99
    found, box = read(bytes(raw))
    assert found == {"fine.txt": TEXT}
    assert (box.encrypted, box.incomplete) == (1, True)


def test_damaged_member_does_not_hide_the_rest():
    raw = bytearray(make_zip({"a.txt": random.Random(5).randbytes(500), "b.txt": TEXT}))
    raw[35] = 0xFF  # not a valid start
    found, box = read(bytes(raw))
    assert found["b.txt"] == TEXT and box.incomplete


@pytest.mark.parametrize("settings", [b"\xff", b"\x08\xff", b"\xe0\xff\xff\xff\xff"])
def test_bad_lzma_settings(settings):
    raw = bytearray(make_zip([("a.txt", TEXT)], zipfile.ZIP_LZMA))
    at = 30 + len("a.txt") + 4
    raw[at : at + len(settings)] = settings
    tail = make_zip({"b.txt": TEXT})
    found, box = read(bytes(raw) + tail)
    assert found["b.txt"] == TEXT


def test_lzma_dictionary_size_is_not_trusted():
    raw = bytearray(make_zip({"a.txt": TEXT}, zipfile.ZIP_LZMA))
    at = 30 + len("a.txt") + 5
    raw[at : at + 4] = b"\xff" * 4  # 4 GB
    assert read(bytes(raw))[0] == {"a.txt": TEXT}


def test_cut_off_zip_and_glued_zips():
    data = make_zip({"a.txt": TEXT, "b.txt": TEXT[::-1]})
    found, box = read(data[: data.index(b"PK\1\2")])
    assert found == {"a.txt": TEXT, "b.txt": TEXT[::-1]} and box.incomplete
    found, _ = read(make_zip({"first.js": b"1"}) + make_zip({"second.js": b"2"}))
    assert found == {"first.js": b"1", "second.js": b"2"}


def test_end_record_hidden_in_a_comment():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("a.js", TEXT)
        z.comment = b"PK\5\6" + b"\xee" * 30
    assert read(out.getvalue())[0] == {"a.js": TEXT}


def test_duplicate_and_strange_names():
    with pytest.warns(UserWarning, match="Duplicate"):
        data = make_zip([("a.txt", b"1"), ("a.txt", b"2"), ("../..\\C:\\x\x1b[2J\r\n.txt", b"3")])
    members = list(Container(data, "z.zip"))
    assert [m.data for m in members] == [b"1", b"2", b"3"]
    assert members[2].name == "../../C:/x\ufffd[2J\ufffd\ufffd.txt"
    # The character that reverses text has to survive, because a rule looks for it.
    assert list(read(make_zip({"photo\u202egpj.exe": b"x"}))[0]) == ["photo\u202egpj.exe"]
    long = list(read(make_zip({"a" * 5000 + ".pdf.exe": b"x"}))[0])[0]
    assert len(long) == archives.MAX_NAME and long.endswith(".pdf.exe")


def test_nesting_stops():
    data = TEXT
    for _ in range(archives.MAX_DEPTH + 3):
        data = make_zip({"z": data})
    found, box = read(data)
    assert len(found) == archives.MAX_DEPTH and box.incomplete


def test_member_count_is_limited(monkeypatch):
    monkeypatch.setattr(archives, "MAX_MEMBERS", 50)
    found, box = read(make_zip({str(i): b"" for i in range(60)}))
    assert len(found) == 50 and box.incomplete
    inner = make_tar({str(i): b"" for i in range(30)})
    found, box = read(make_zip({"a": inner, "b": inner}))
    assert len(found) == 50 and box.incomplete  # counted over all levels


def test_huge_member_list_is_not_loaded_at_once():
    one = make_zip({"a": b""}, zipfile.ZIP_STORED)
    start, stop = one.index(b"PK\1\2"), one.index(b"PK\5\6")
    count = 400_000
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 0, 0, (stop - start) * count, start, 0)
    data = one[:start] + one[start:stop] * count + end
    members, box, peak, seconds = consume(data)
    assert members == archives.MAX_MEMBERS and box.incomplete
    assert peak < 1 * MB and seconds < 5


def consume(data):
    """Iterates like the scanner does. Returns (members, container, peak memory, seconds)."""
    box = Container(data, "x")
    count, started = 0, time.monotonic()
    tracemalloc.start()
    try:
        for _ in box:
            count += 1
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return count, box, peak, time.monotonic() - started


def zeros(pack, megabytes):
    block = bytes(MB)
    return b"".join([*(pack.compress(block) for _ in range(megabytes)), pack.flush()])


def test_zip_bomb_uses_little_memory():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(3):
            with z.open(f"{i}.bin", "w") as f:
                for _ in range(30):
                    f.write(bytes(MB))
        z.writestr("after.js", TEXT)
    data = out.getvalue()  # 90 MB in under 1 MB
    assert len(data) < MB
    members, box, peak, seconds = consume(data)
    assert members == 4 and box.incomplete  # each is cut off, and what follows is still seen
    assert peak < 40 * MB and seconds < 10


@pytest.mark.parametrize(
    "pack", [zlib.compressobj(9, zlib.DEFLATED, 31), bz2.BZ2Compressor(), lzma.LZMACompressor()]
)
def test_other_bombs_use_little_memory(pack):
    members, box, peak, seconds = consume(zeros(pack, 30))
    assert members == 1 and box.incomplete
    assert peak < 40 * MB and seconds < 10


def test_nested_archives_share_one_memory_limit():
    layer = random.Random(6).randbytes(26 * MB)
    for _ in range(5):
        layer = make_zip({"z": layer}, zipfile.ZIP_STORED)
    _, box, peak, _ = consume(layer)
    assert box.incomplete and peak < archives.MAX_HELD + 40 * MB


def test_members_that_share_their_data():
    """Many list entries pointing at one block: the usual way to build a very large bomb."""
    one = make_zip({"a": bytes(7 * MB)})
    start, stop = one.index(b"PK\1\2"), one.index(b"PK\5\6")
    count = 2000
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 0, 0, (stop - start) * count, start, 0)
    members, box, peak, seconds = consume(one[:start] + one[start:stop] * count + end)
    assert members < 20 and box.incomplete and peak < 40 * MB and seconds < 10


def test_streams_that_produce_nothing_still_cost_budget(monkeypatch):
    monkeypatch.setattr(archives, "MAX_TOTAL", 20 * MB)
    nothing = b"\0\0\0\xff\xff" * 400_000 + b"\3\0"  # 2 MB of empty blocks
    one = make_zip({"a": nothing}, zipfile.ZIP_STORED)
    start, stop = one.index(b"PK\1\2"), one.index(b"PK\5\6")
    entry = bytearray(one[start:stop])
    entry[10] = 8
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 0, 0, len(entry) * 5000, start, 0)
    members, box, _, seconds = consume(one[:start] + bytes(entry) * 5000 + end)
    assert members < 15 and box.incomplete and seconds < 5
    members, box, _, seconds = consume(gzip.compress(b"") * 300_000)
    assert members == 1 and box.incomplete and seconds < 5


def test_archive_that_contains_itself_is_bounded():
    """A real quine is hard to make; the same member offered at every level does the same."""
    data = make_zip({str(i): b"" for i in range(10)})
    for _ in range(8):
        data = make_zip([(str(i), data) for i in range(10)])
    members, box, _, seconds = consume(data)
    assert box.incomplete and members <= archives.MAX_MEMBERS and seconds < 10


@pytest.mark.parametrize("size", ["-0000000001", "77777777777", "not a number"])
def test_tar_with_a_wrong_size(size):
    raw = bytearray(make_tar({"a.txt": TEXT}))
    raw[124:136] = size.encode().ljust(12, b"\0")
    raw[148:156] = b" " * 8
    raw[148:156] = b"%06o\0 " % sum(raw[:512])
    _, box = read(bytes(raw))
    assert box.incomplete


def patched(data, at, value):
    return data[:at] + struct.pack("<I", value) + data[at + 4 :]


def test_ole_files_with_loops_and_wrong_numbers():
    good = make_ole([("big", bytes(60_000)), *vba_streams(MODULES)])
    fat = 512 * (struct.unpack_from("<I", good, 76)[0] + 1)
    looped = good
    for i in range(0, 400, 4):
        looped = patched(looped, fat + i, 0)  # every sector is followed by the first
    for data in (
        looped,
        patched(good, 44, 0xFFFFFFFF),  # number of table sectors
        patched(good, 48, 0xFFFFFFF0),  # start of the directory
        patched(good, 60, 0),
        patched(good, 68, 0),  # more table sectors, in a loop
        patched(good, 72, 0xFFFFFFFF),
        patched(good, 76, 0x7FFFFFFF),
        good[:600],
        good[:8],
        good[:30] + b"\x1f\0" + good[32:],  # sectors of 2 GB
    ):
        _, _, peak, seconds = consume(data)
        assert peak < 5 * MB and seconds < 1
    assert read(looped)[1].incomplete
    # The stated numbers are not needed as long as the rest is fine.
    assert b"Document_Open" in read(patched(good, 44, 0xFFFFFFFF), "a")[0]["a (macros)"]


def test_ole_streams_that_share_their_data():
    good = make_ole([("a", bytes(100_000))] + [(f"s{i}", b"") for i in range(8000)])
    at = good.index("a\0".encode("utf-16-le"))
    entry = good[at : at + 128]
    first = at - 128
    data = good[: first + 128] + entry * 8000 + good[first + 128 * 8001 :]
    _, box, peak, seconds = consume(data)
    assert box.incomplete and peak < 20 * MB and seconds < 10


def test_macro_text_is_limited(monkeypatch):
    monkeypatch.setattr(archives, "MAX_MACROS", 100_000)
    code = b"\x01" + (b"\x03\xb0\x02a\xfd\x0f") * 1000  # 4096 times "a" from 6 bytes
    streams = [(str(i), b"\x01" + ovba(b"Attribute VB_Name")[1:] + code[1:]) for i in range(5)]
    found, box = read(make_ole(streams), "a.doc")
    assert 0 < len(found["a.doc (macros)"]) <= 100_010 and box.incomplete


def test_random_damage_never_raises():
    rng = random.Random(20261218)
    project = make_ole(vba_streams(MODULES) + [("\x01Ole10Native", b"\x09\0\0\0\2\0a\0b\0" + bytes(40))])
    small = {"a.txt": TEXT, "b.js": rng.randbytes(50)}
    samples = [
        make_zip(small),
        make_zip(small, zipfile.ZIP_LZMA),
        make_zip({"word/vbaProject.bin": project, "c.tar": make_tar(small)}, zipfile.ZIP_STORED),
        make_tar(small, format=tarfile.PAX_FORMAT),
        make_tar(small, "w:gz"),
        bz2.compress(TEXT),
        lzma.compress(TEXT),
        project,
        project,
        make_ole(vba_streams(MODULES), 12),
        ovba(MODULES["Module1"]),
    ]
    special = [b"\0", b"\xff", b"\xff\xff\xff\xff", b"\0\0\0\0", b"\x7f", b"\xfe\xff\xff\xff", b"PK\5\6"]
    slowest = 0.0
    for round_ in range(5000):
        data = bytearray(samples[round_ % len(samples)])
        for _ in range(rng.choice((1, 1, 3, 10))):
            # Half of the damage goes where the headers are.
            at = rng.randrange(min(len(data), 600) if rng.random() < 0.5 else len(data))
            value = rng.choice(special) if rng.random() < 0.5 else rng.randbytes(rng.randint(1, 4))
            data[at : at + len(value)] = value
        if rng.random() < 0.2:
            del data[rng.randrange(len(data)) :]
        started = time.perf_counter()
        if round_ % len(samples) == len(samples) - 1:
            archives._vba_decompress(bytes(data), 0, MB)
        else:
            for member in Container(bytes(data), "x"):
                assert isinstance(member.name, str) and isinstance(member.data, bytes)
        slowest = max(slowest, time.perf_counter() - started)
    assert slowest < 2


def test_zip_after_something_else_is_opened():
    inside = make_zip({"a.txt": b"one", "b.txt": b"two"})
    for before in (b"x", b"PK00", b"MZ" + bytes(5000) + b"PK\x03\x04" + bytes(40)):
        found, box = read(before + inside, "setup.exe")
        assert list(found) == ["a.txt", "b.txt"] and not box.incomplete
    assert not is_container(b"MZ" + bytes(5000) + b"PK\x05\x06" + bytes(18))


def test_wrong_directory_size_hides_nothing():
    data = make_zip({"a.txt": b"one", "b.txt": b"two"})
    end = data.rindex(b"PK\x05\x06")
    last = data.rindex(b"PK\x01\x02")  # a size that leaves out the first member
    for size in (0, 5, end - last, 0xFFFFFF00):
        wrong = data[: end + 12] + struct.pack("<I", size) + data[end + 16 :]
        found, _ = read(wrong, "x.zip")
        assert set(found) == {"a.txt", "b.txt"}, size


def test_zip_behind_another_archive():
    found, _ = read(gzip.compress(b"hello") + make_zip({"b.txt": b"two"}), "x.gz")
    assert found["b.txt"] == b"two" and b"hello" in found.values()
