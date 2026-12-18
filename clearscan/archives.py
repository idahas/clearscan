"""Looks inside archives and Office documents, in memory. Nothing is ever written to disk.

    box = Container(data, "invoice.zip")
    for member in box:
        check(member.name, member.data)
    if box.encrypted or box.incomplete: ...

Every input is treated as hostile: sizes and positions stated in the file are only hints, and
what is really read and unpacked is counted while it happens.

Member names:
  - ordinary members carry their path, "docs/a.js"; inside a nested archive "inner.zip/docs/a.js".
    A nested archive is itself a member, followed by its contents.
  - the macros of an Office file are one member holding the readable source code of all its VBA
    modules. Its name is that of the file plus " (macros)": "word/vbaProject.bin (macros)" in a
    .docm, "report.doc (macros)" for a report.doc. So it does not have a usual extension; rules
    should test for a file name ending in " (macros)".
"""

from __future__ import annotations

import bz2
import io
import lzma
import os
import re
import struct
import unicodedata
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass

MB = 1024 * 1024

# Entries looked at per top-level file. Big .jar and source archives have several thousand.
MAX_MEMBERS = 20_000
# A larger member is cut off here; its beginning is still handed out.
MAX_MEMBER = 32 * MB
# Archives inside archives: a macro in a .docm in a .zip in a .tar.gz needs 4.
MAX_DEPTH = 6
# Nested archives stay in memory while their contents are read. This bounds all of them
# together, so that a hostile file needs about 250 MB at most, including the file itself.
MAX_HELD = 96 * MB
# Bytes read plus bytes unpacked per top-level file. This bounds the time: about 2 seconds for
# deflate, 20 for the slowest hostile bz2 file. Members keep coming, so a scan can be cancelled.
# Counting what is read as well stops files that make us read the same part over and over.
MAX_TOTAL = 512 * MB
# Small files get less: RATIO times their size, but never less than MIN_TOTAL.
MIN_TOTAL = 64 * MB
# Real files shrink 2 to 20 times, bombs about 1000 times. Short runs may shrink more (an empty
# bitmap does), so a member is only cut off for this once it exceeds RATIO_FREE.
MAX_RATIO = 100
RATIO_FREE = 8 * MB
# Macro code is unpacked in Python, which is slow. Real projects are well below 2 MB.
MAX_MACROS = 8 * MB
# Streams in one OLE file. Ordinary documents have fewer than 100.
MAX_OLE_ENTRIES = 10_000
# xz and LZMA files can demand gigabytes for their dictionary. "xz -9" needs 65 MB.
XZ_MEMORY = 80 * MB
MAX_NAME = 500  # characters per path part; the end is kept, because it has the extension

READ, WRITE = 16 * 1024, 64 * 1024  # step sizes while unpacking
READ_COST = 1024  # opening a stream costs time even if it is empty

ZIP_LOCAL, ZIP_CENTRAL, ZIP_END = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
GZIP_MAGIC, XZ_MAGIC = b"\x1f\x8b\x08", b"\xfd7zXZ\x00"
BZ2_START = re.compile(rb"BZh[1-9](1AY&SY|\x17\x72\x45\x38\x50\x90)")
# Stricter than ZIP_LOCAL, which programs that handle zips contain too:
# also a known method and a name of sensible length.
ZIP_MEMBER = re.compile(rb"PK\x03\x04.{4}[\x00\x08\x09\x0c\x0e\x14\x5d\x5f\x62\x63]\x00.{16}(?!\x00\x00).[\x00-\x04]", re.S)
TAR_BLOCK = 512


@dataclass(frozen=True)
class Member:
    name: str
    data: bytes


class _Stop(Exception):
    """A limit for the whole file was reached."""


def is_container(data: bytes) -> bool:
    return bool(_kinds(data))


def _kinds(data: bytes) -> list[str]:
    """Mostly none or one. A zip is recognised by its end, so it can follow something else, such
    as the program part of a self-extracting archive."""
    kinds = []
    if data.startswith(OLE_MAGIC):
        kinds.append("ole")
    elif data.startswith((GZIP_MAGIC, XZ_MAGIC)) or BZ2_START.match(data):
        kinds.append("packed")
    elif _is_tar(data[:TAR_BLOCK]):
        kinds.append("tar")
    directory = _zip_directory(data, len(data))
    if data.startswith(ZIP_LOCAL) or (directory and directory[0] < directory[1]):
        kinds.append("zip")
    return kinds


class Container:
    def __init__(self, data: bytes, name: str):
        self._data = data
        self._name = _clean(os.path.basename(name))
        self._reset()

    def _reset(self) -> None:
        self.encrypted = 0
        self.incomplete = False
        self._members = 0
        self._depth = 0
        self._held = 0
        self._left = min(MAX_TOTAL, max(MIN_TOTAL, MAX_RATIO * len(self._data)))
        self._macros_left = MAX_MACROS

    def __iter__(self) -> Iterator[Member]:
        self._reset()
        try:
            yield from self._open(self._data, self._name, "")
        except _Stop:
            self.incomplete = True

    # --------------------------------------------------------------- shared parts

    def _open(self, data: bytes, name: str, prefix: str) -> Iterator[Member]:
        """Yields what is inside `data`, or nothing if it is not a container."""
        kinds = _kinds(data)
        if kinds and self._depth >= MAX_DEPTH:
            self.incomplete = True
            return
        for kind in kinds:
            yield from self._open_as(kind, data, name, prefix)

    def _open_as(self, kind: str, data: bytes, name: str, prefix: str) -> Iterator[Member]:
        self._depth += 1
        try:
            if kind == "zip":
                yield from self._zip(data, prefix)
            elif kind == "ole":
                yield from self._ole(data, name, prefix)
            elif kind == "tar":
                yield from self._tar(_Stream(self, _Stored, data), prefix)
            else:
                yield from self._packed(data, name, prefix)
        except _Stop:
            raise
        except Exception:  # noqa: BLE001 - a damaged part must not hide the members after it
            self.incomplete = True
        finally:
            self._depth -= 1

    def _emit(self, path: str, data: bytes) -> Iterator[Member]:
        if path.endswith("/") and not data:
            return  # a folder. (With data it is a trick: Java runs a class named "x.class/".)
        yield Member(path, data)
        self._held += len(data)
        yield from self._open(data, path, path + "/")
        self._held -= len(data)

    def _admit(self) -> None:
        """Called for every entry, before any work is done for it."""
        self._members += 1
        if self._members > MAX_MEMBERS or self._left <= 0:
            raise _Stop

    def _spend(self, amount: int) -> None:
        self._left -= amount

    def _take(self, stream: _Stream, size: int | None = None) -> bytes:
        """Reads one member: `size` bytes, or everything. Notes if it had to be cut off."""
        limit = max(0, min(MAX_MEMBER, MAX_HELD - self._held))
        data = stream.read(limit if size is None else min(limit, size))
        if stream.peek(1) if size is None else len(data) < size:
            self.incomplete = True
        return data

    # ------------------------------------------------------------- gzip, bz2, xz

    def _packed(self, data: bytes, name: str, prefix: str) -> Iterator[Member]:
        inner = re.sub(r"\.(gz|bz2|xz)$", "", name.rpartition("/")[2], flags=re.I)
        inner = re.sub(r"\.(tgz|tbz2?|txz)$", ".tar", inner, flags=re.I)
        if data.startswith(GZIP_MAGIC):
            inner = _gzip_name(data) or inner
            stream = _Stream(self, lambda: _Inflate(31), data, magic=GZIP_MAGIC)
        elif data.startswith(XZ_MAGIC):
            stream = _Stream(self, _xz_decoder, data, magic=XZ_MAGIC)
        else:
            stream = _Stream(self, bz2.BZ2Decompressor, data, magic=b"BZh")
        self._admit()
        if _is_tar(stream.peek(TAR_BLOCK)):
            # Read straight through, so that a large tar never has to be in memory as a whole.
            yield from self._tar(stream, prefix)
        else:
            yield from self._emit(prefix + (inner or "unnamed"), self._take(stream))

    # ----------------------------------------------------------------------- tar

    def _tar(self, stream: _Stream, prefix: str) -> Iterator[Member]:
        long_name, long_size = b"", None
        while True:
            header = stream.read(TAR_BLOCK)
            if not header.strip(b"\0"):
                return
            if not _is_tar(header):
                self.incomplete = True
                return
            self._admit()
            size, kind = _tar_number(header[124:136]), header[156:157]
            if kind in b"xgLKXV":  # describes the next entry
                about = stream.read(min(size, WRITE))
                stream.skip(size - len(about) + -size % TAR_BLOCK)
                if kind == b"L":
                    long_name = about.rstrip(b"\0")
                elif kind in b"xX":
                    if found := re.search(rb"\d+ path=([^\n]*)\n", about):
                        long_name = found[1]
                    if found := re.search(rb"\d+ size=(\d{1,15})\n", about):
                        long_size = int(found[1])
                continue
            name = header[:100].split(b"\0")[0]
            if header[257:263] == b"ustar\0" and header[345]:
                name = header[345:500].split(b"\0")[0] + b"/" + name
            name, size = long_name or name, size if long_size is None else long_size
            long_name, long_size = b"", None
            if kind in b"123456":
                continue  # links, devices and folders have no data
            if kind == b"S":  # stored with the empty parts left out
                self.incomplete = True
            data = self._take(stream, size)
            stream.skip(size - len(data) + -size % TAR_BLOCK)
            yield from self._emit(prefix + _clean(_decode(name)), data)

    # ----------------------------------------------------------------------- zip

    def _zip(self, data: bytes, prefix: str) -> Iterator[Member]:
        end = len(data)
        while end > 0:
            self._spend(READ)
            directory = _zip_directory(data, end)
            if directory is None:
                # What comes before a zip is usually a program. Only if it has members of its
                # own is the list wrong, and then the whole file is searched for them.
                if end == len(data) or ZIP_MEMBER.search(data, 0, end):
                    self.incomplete = True
                    yield from self._zip_without_directory(data, len(data), prefix)
                return
            yield from self._zip_entries(data, *directory, prefix)
            # If two zips are glued together, programs disagree on which one they open. Read both.
            end = directory[2]

    def _zip_entries(
        self, data: bytes, pos: int, stop: int, base: int, prefix: str
    ) -> Iterator[Member]:
        while pos < stop:
            if data[pos : pos + 4] != ZIP_CENTRAL or pos + 46 > stop:
                self.incomplete = True
                return
            self._admit()
            flags, method = struct.unpack_from("<HH", data, pos + 8)
            packed, size, n_name, n_extra, n_comment = struct.unpack_from("<IIHHH", data, pos + 20)
            (offset,) = struct.unpack_from("<I", data, pos + 42)
            name = data[pos + 46 : pos + 46 + n_name]
            extra = data[pos + 46 + n_name : pos + 46 + n_name + n_extra]
            pos += 46 + n_name + n_extra + n_comment
            size, packed, offset = _zip64(extra, size, packed, offset)
            start = offset + base
            if data[start : start + 4] != ZIP_LOCAL:
                start = offset
            if data[start : start + 4] != ZIP_LOCAL or start + 30 > len(data):
                self.incomplete = True
                continue
            start += 30 + sum(struct.unpack_from("<HH", data, start + 26))
            yield from self._zip_member(
                data, start, start + packed, flags, method, prefix + _clean(_decode(name))
            )

    def _zip_member(
        self, data: bytes, start: int, end: int, flags: int, method: int, path: str
    ) -> Iterator[Member]:
        if flags & 1:
            self.encrypted += 1
            return
        stream = self._zip_stream(data, start, end, method)
        if stream is None or end > len(data):
            self.incomplete = True
        if stream is not None:
            yield from self._emit(path, self._take(stream))

    def _zip_stream(self, data: bytes, start: int, end: int, method: int) -> _Stream | None:
        if method == 0:
            return _Stream(self, _Stored, data, start, end)
        if method == 8:
            return _Stream(self, lambda: _Inflate(-15), data, start, end)
        if method == 12:
            return _Stream(self, bz2.BZ2Decompressor, data, start, end)
        if method == 14 and start + 9 <= min(end, len(data)):
            setting, dictionary = struct.unpack_from("<BI", data, start + 4)
            if setting >= 225 or setting % 9 + setting // 9 % 5 > 4:
                return None
            lzma1 = {
                "id": lzma.FILTER_LZMA1,
                "lc": setting % 9,
                "lp": setting // 9 % 5,
                "pb": setting // 45,
                # Never needs to be larger than what we are willing to unpack.
                "dict_size": max(4096, min(dictionary, MAX_MEMBER)),
            }
            return _Stream(
                self,
                lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[lzma1]),
                data,
                start + 9,
                end,
                has_end=False,
            )
        return None

    def _zip_without_directory(self, data: bytes, end: int, prefix: str) -> Iterator[Member]:
        """For cut-off or damaged files: goes from one member to the next."""
        pos = data.find(ZIP_LOCAL, 0, end)
        while 0 <= pos <= end - 30:
            self._admit()
            flags, method = struct.unpack_from("<HH", data, pos + 6)
            packed, _, n_name, n_extra = struct.unpack_from("<IIHH", data, pos + 18)
            name = data[pos + 30 : pos + 30 + n_name]
            start = pos + 30 + n_name + n_extra
            if packed in (0, 0xFFFFFFFF):  # not known yet when the header was written
                following = data.find(ZIP_LOCAL, start, end)
                stop = following if following >= 0 else end
            else:
                stop = min(start + packed, end)
            path = prefix + _clean(_decode(name))
            yield from self._zip_member(data, start, stop, flags, method, path)
            pos = data.find(ZIP_LOCAL, max(stop, pos + 4), end)

    # ---------------------------------------------- old Office files and macros

    def _ole(self, data: bytes, name: str, prefix: str) -> Iterator[Member]:
        ole = _OleFile(data)
        if any(entry.name.lower() == "encryptedpackage" for entry in ole.entries):
            self.encrypted += 1
        macros = self._ole_macros(ole)
        self.incomplete |= ole.damaged
        if macros:
            yield from self._emit(f"{name} (macros)", macros)
        for entry in ole.entries:
            if entry.name.lower() == "\x01ole10native":
                self._admit()
                label, content = _package(self._ole_read(ole, entry))
                yield from self._emit(prefix + _clean(label), content)
            elif entry.name.lower() == "powerpoint document":
                yield from self._powerpoint(self._ole_read(ole, entry), prefix)
        self.incomplete |= ole.damaged

    def _ole_read(self, ole: _OleFile, entry: _OleEntry) -> bytes:
        if self._left <= 0:
            self.incomplete = True
            return b""
        stream = ole.read(entry, MAX_MEMBER)
        self._spend(len(stream) + READ_COST)
        return stream

    def _ole_macros(self, ole: _OleFile) -> bytes:
        """The source of all VBA modules together: the part that starts by itself and the part
        that does the damage are often in different modules."""
        offsets: dict[str, list[int]] = {}
        for entry in ole.entries:
            if entry.name.lower() == "dir":
                _module_offsets(self._vba(self._ole_read(ole, entry), 0), offsets)
        sources = []
        for entry in ole.entries:
            stream = self._ole_read(ole, entry)
            found = [self._vba(stream, at) for at in offsets.get(entry.name.lower(), ())]
            if not any(found):
                # The list of modules may be damaged on purpose. Module source always begins
                # with "Attribute VB_...", which looks like this when compressed.
                at = stream.find(b"\x00Attribut") - 3
                found = [self._vba(stream, at)] if at >= 0 else []
            sources += filter(None, found)
        return b"\r\n".join(sources)

    def _vba(self, data: bytes, start: int) -> bytes:
        if data[start : start + 1] != b"\x01":
            return b""
        text, whole = _vba_decompress(data, start, self._macros_left)
        self._macros_left -= len(text)
        if not whole:
            self.incomplete = True
        return text

    def _powerpoint(self, stream: bytes, prefix: str) -> Iterator[Member]:
        """PowerPoint keeps its macros in a compressed OLE file inside one of its streams."""
        at = stream.find(b"\x10\x00\x11\x10")  # ExOleObjStgCompressedAtom
        while at >= 0:
            self._admit()
            (size,) = struct.unpack_from("<I", stream.ljust(at + 8, b"\0"), at + 4)
            if stream[at + 12 : at + 13] == b"\x78":  # otherwise these bytes are there by chance
                inner = _Stream(self, lambda: _Inflate(15), stream, at + 12, at + 8 + size)
                yield from self._emit(prefix + "embedded object", self._take(inner))
            at = stream.find(b"\x10\x00\x11\x10", at + 4)


# ------------------------------------------------------------------- unpacking


class _Inflate:
    """zlib, with the same methods as the bz2 and lzma decompressors."""

    def __init__(self, wbits: int):
        self._z = zlib.decompressobj(wbits)
        self.needs_input = True

    def decompress(self, data: bytes, max_length: int) -> bytes:
        piece = self._z.decompress(self._z.unconsumed_tail + data, max_length)
        self.needs_input = not self._z.unconsumed_tail and len(piece) < max_length
        return piece

    @property
    def eof(self) -> bool:
        return self._z.eof

    @property
    def unused_data(self) -> bytes:
        return self._z.unused_data


class _Stored:
    """Data that is not compressed."""

    needs_input, eof, unused_data = True, False, b""

    def decompress(self, data: bytes, max_length: int) -> bytes:
        return data


def _xz_decoder() -> lzma.LZMADecompressor:
    return lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=XZ_MEMORY)


class _Stream:
    """Unpacks data[start:end] in small steps and stops at the limits of its container."""

    def __init__(
        self,
        box: Container,
        new_decoder: Callable,
        data: bytes,
        start: int = 0,
        end: int | None = None,
        magic: bytes = b"",  # set if several compressed streams may follow each other
        has_end: bool = True,  # False if the format does not mark where it ends
    ):
        self._box = box
        self._new_decoder = new_decoder
        self._decoder = new_decoder()
        self._data = data
        self._start = self._pos = start
        self._end = len(data) if end is None else min(end, len(data))
        self._magic = magic
        self._has_end = has_end and new_decoder is not _Stored
        self._produced = 0
        self._finished = False
        self._spare = memoryview(b"")  # unpacked but not handed out yet

    def read(self, size: int) -> bytes:
        out = io.BytesIO()
        while size > 0 and self._fill():
            out.write(self._spare[:size])
            taken = min(size, len(self._spare))
            self._spare = self._spare[taken:]
            size -= taken
        return out.getvalue()

    def peek(self, size: int) -> bytes:
        """The next bytes, without consuming them. `size` must be small."""
        if self._fill() and len(self._spare) < size:
            start = self.read(size)
            self._spare = memoryview(start + bytes(self._spare))
        return bytes(self._spare[:size])

    def skip(self, size: int) -> None:
        while size > 0 and self._fill():
            taken = min(size, len(self._spare))
            self._spare = self._spare[taken:]
            size -= taken

    def _fill(self) -> bool:
        while not self._spare and not self._finished:
            self._spare = memoryview(self._step())
        return len(self._spare) > 0

    def _step(self) -> bytes:
        consumed = self._pos - self._start
        bomb = self._produced > RATIO_FREE and self._produced > MAX_RATIO * consumed
        if bomb or self._box._left <= 0:
            return self._finish(cut=True)
        if self._decoder.eof:
            self._pos -= len(self._decoder.unused_data)
            if not self._magic or not self._data.startswith(self._magic, self._pos, self._end):
                return self._finish()
            self._decoder = self._new_decoder()
        chunk = b""
        if self._decoder.needs_input:
            chunk = self._data[self._pos : min(self._pos + READ, self._end)]
            if not chunk:
                return self._finish(cut=self._has_end)
            self._pos += len(chunk)
        try:
            piece = self._decoder.decompress(chunk, WRITE)
        except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, MemoryError):
            return self._finish(cut=True)
        self._produced += len(piece)
        self._box._spend(len(chunk) + len(piece))
        return piece

    def _finish(self, cut: bool = False) -> bytes:
        self._finished = True
        self._box.incomplete |= cut
        return b""


# ----------------------------------------------------------------------- names


def _decode(name: bytes) -> str:
    try:
        return name.decode("utf-8")
    except UnicodeDecodeError:
        return name.decode("cp437")


def _clean(name: str) -> str:
    """For display only. The invisible characters that reverse text are kept on purpose: the rule
    Disguised_Reversed_Name looks for them."""
    name = "".join(
        "\ufffd" if unicodedata.category(c) in ("Cc", "Cs", "Zl", "Zp") else c
        for c in name.replace("\\", "/")
    )
    # Only the last folders, so that a name cannot grow without limit.
    parts = [p if len(p) <= MAX_NAME else "..." + p[3 - MAX_NAME :] for p in name.split("/")]
    return "/".join(parts[-20:]) or "unnamed"


def _gzip_name(data: bytes) -> str:
    """The original name, which gzip files may carry after the header."""
    flags, pos = data[3:4] or b"\0", 10
    if not flags[0] & 8:
        return ""
    if flags[0] & 4:
        pos += 2 + int.from_bytes(data[10:12], "little")
    end = data.find(b"\0", pos, pos + 1024)
    return _clean(_decode(data[pos:end])).rpartition("/")[2] if end > pos else ""


# ----------------------------------------------------------------- tar and zip


def _is_tar(header: bytes) -> bool:
    if len(header) != TAR_BLOCK or not header[0]:
        return False
    try:
        stated = int(header[148:156].strip(b" \0"), 8)
    except ValueError:
        return False
    return stated == sum(header) - sum(header[148:156]) + 8 * 32


def _tar_number(field: bytes) -> int:
    if field[0] == 0x80:  # GNU tar: a plain number, for files over 8 GB
        return int.from_bytes(field[1:], "big")
    number = int(field.split(b"\0")[0].strip() or b"0", 8)
    if number < 0:
        raise ValueError("negative size")
    return number


def _zip_directory(data: bytes, end: int) -> tuple[int, int, int] | None:
    """Finds the list of members in data[:end]: where it starts, where it stops, and how many
    bytes come before the zip itself."""
    lowest = max(0, end - 22 - 0xFFFF)  # only a comment of limited length may follow
    record = data.rfind(ZIP_END, lowest, end)
    while record >= 0:
        if record + 22 <= end:
            size, offset = struct.unpack_from("<II", data, record + 12)
            stop = record
            large = record - 20 - 56  # the zip64 version of the same record, if there is one
            if large >= 0 and data[large : large + 4] == b"PK\x06\x06":
                stop = large
                size, offset = struct.unpack_from("<QQ", data, large + 40)
            start = stop - size
            listed = data[offset : offset + 4] == ZIP_CENTRAL and offset < stop
            if listed and (size == 0 or start < 0 or data[start : start + 4] != ZIP_CENTRAL):
                return offset, stop, 0  # File Explorer ignores a wrong size, so it must not help
            if 0 <= offset <= start and (size == 0 or data[start : start + 4] == ZIP_CENTRAL):
                return start, stop, start - offset
        record = data.rfind(ZIP_END, lowest, record + 3)  # this one may be part of a comment
    return None


def _zip64(extra: bytes, *values: int) -> list[int]:
    """Large archives keep their real numbers in an extra field, in this order."""
    result, pos = list(values), 0
    while pos + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, pos)
        if kind == 1:
            field = extra[pos + 4 : pos + 4 + size]
            for i, value in enumerate(values):
                if value == 0xFFFFFFFF and len(field) >= 8:
                    result[i], field = int.from_bytes(field[:8], "little"), field[8:]
            break
        pos += 4 + size
    return result


# ------------------------------------------------- OLE compound files (MS-CFB)


@dataclass(frozen=True)
class _OleEntry:
    name: str
    start: int
    size: int


class _OleFile:
    """A small file system inside a file. Sectors are linked lists, kept in a table (the FAT)."""

    def __init__(self, data: bytes):
        self._data = data
        self.damaged = False
        (shift,) = struct.unpack_from("<H", data, 30)
        if shift not in (9, 12):
            raise ValueError("unknown sector size")
        self._sector = 1 << shift
        (first_entry,) = struct.unpack_from("<I", data, 48)
        (self._cutoff, first_mini) = struct.unpack_from("<II", data, 56)
        sectors = (len(data) - 1) // self._sector  # not counting the header
        self._fat = self._table(self._fat_sectors(sectors))
        self._mini_fat = self._table(self._chain(self._fat, first_mini, sectors))

        most = MAX_OLE_ENTRIES * 128 // self._sector
        chain = self._chain(self._fat, first_entry, most + 1)
        if len(chain) > most:
            self.damaged = True
        directory = b"".join(map(self._read_sector, chain[:most]))
        self.entries: list[_OleEntry] = []
        self._mini_stream = b""
        # The entries also form a tree. It is not needed here, and can be made to loop.
        for pos in range(0, len(directory) - 127, 128):
            n_name, kind = struct.unpack_from("<HB", directory, pos + 64)
            start, size, size_high = struct.unpack_from("<III", directory, pos + 116)
            if shift == 12:
                size |= size_high << 32
            name = directory[pos : pos + max(0, min(n_name, 64) - 2)].decode("utf-16-le", "replace")
            if kind == 5 and pos == 0:
                self._mini_stream = self._follow(self._fat, start, size, self._sector)
            elif kind == 2 and size:
                self.entries.append(_OleEntry(name, start, size))

    def read(self, entry: _OleEntry, limit: int) -> bytes:
        if entry.size > limit:
            self.damaged = True
        size = min(entry.size, limit)
        if entry.size < self._cutoff:
            return self._follow(self._mini_fat, entry.start, size, 64)
        return self._follow(self._fat, entry.start, size, self._sector)

    def _follow(self, table: list[int], start: int, size: int, sector: int) -> bytes:
        chain = self._chain(table, start, -(-size // sector))
        if sector == 64:
            parts = [self._mini_stream[n * 64 : n * 64 + 64] for n in chain]
        else:
            parts = [self._read_sector(n) for n in chain]
        stream = b"".join(parts)[:size]
        if len(stream) < size:
            self.damaged = True
        return stream

    def _read_sector(self, number: int) -> bytes:
        start = (number + 1) * self._sector
        return self._data[start : start + self._sector]

    def _chain(self, table: list[int], number: int, limit: int) -> list[int]:
        chain, seen = [], set()
        while number < len(table) and len(chain) < limit:
            if number in seen:
                self.damaged = True
                break
            seen.add(number)
            chain.append(number)
            number = table[number]
        return chain

    def _fat_sectors(self, sectors: int) -> list[int]:
        """Where the table itself is stored. The stated count is ignored: a table for more sectors
        than the file has is of no use."""
        per_sector = self._sector // 4
        needed = sectors // per_sector + 1
        numbers = list(struct.unpack_from("<109I", self._data, 76))
        (following,) = struct.unpack_from("<I", self._data, 68)
        while len(numbers) < needed and following < sectors:
            block = self._table([following])
            numbers += block[:-1]
            following = block[-1]
        return numbers[:needed]

    def _table(self, sectors: list[int]) -> list[int]:
        table: list[int] = []
        for number in sectors:
            block = self._read_sector(number).ljust(self._sector, b"\xff")
            table += struct.unpack(f"<{self._sector // 4}I", block)
        return table


def _package(stream: bytes) -> tuple[str, bytes]:
    """A file dropped into a document (Ole10Native): its name and contents."""
    try:
        label_end = stream.index(b"\0", 6)
        path_end = stream.index(b"\0", label_end + 1)
        temp_end = stream.index(b"\0", path_end + 9)
        (size,) = struct.unpack_from("<I", stream, temp_end + 1)
    except (ValueError, struct.error):
        return "embedded object", stream[4:]  # other programs store their data directly
    label = _decode(stream[6:label_end]) or _decode(stream[label_end + 1 : path_end])
    if not label or not 0 < size <= len(stream) - temp_end - 5:
        return "embedded object", stream[4:]
    return re.split(r"[\\/]", label)[-1], stream[temp_end + 5 : temp_end + 5 + size]


# ------------------------------------------------------------------ VBA (MS-OVBA)


def _module_offsets(listing: bytes, offsets: dict[str, list[int]]) -> None:
    """Reads the "dir" stream of a VBA project: where in its stream the source of each module
    starts. What comes before it is compiled code."""
    pos, name = 0, ""
    while pos + 6 <= len(listing):
        kind, size = struct.unpack_from("<HI", listing, pos)
        if kind == 0x09:  # the version record states 4 bytes but has 6
            size = 6
        value = listing[pos + 6 : pos + 6 + size]
        pos += 6 + size
        if kind == 0x1A:
            name = value.decode("latin-1")
        elif kind == 0x32:
            name = value.decode("utf-16-le", "replace")
        elif kind == 0x31 and len(value) == 4:
            known = offsets.setdefault(name.lower(), [])
            at = int.from_bytes(value, "little")
            if at not in known and len(known) < 4:  # two projects may use the same module name
                known.append(at)


def _vba_decompress(data: bytes, start: int, limit: int) -> tuple[bytes, bool]:
    """Returns the text, and whether all of it could be read."""
    out, pos = bytearray(), start + 1
    while pos + 3 <= len(data):
        if len(out) >= limit:
            return bytes(out[:limit]), False
        (header,) = struct.unpack_from("<H", data, pos)
        if header >> 12 & 7 != 3:
            break  # what follows is not part of it
        end, base = min(pos + (header & 0xFFF) + 3, len(data)), len(out)
        pos += 2
        if not header & 0x8000:
            out += data[pos:end]
            pos = end
            continue
        while pos < end and len(out) - base < 4096:
            flags = data[pos]
            pos += 1
            if not flags:
                out += data[pos : min(pos + 8, end)]
                pos += 8
                continue
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                done = len(out) - base
                if pos + 2 > end or not done:
                    return bytes(out), False
                # How the 16 bits are divided depends on how far into the chunk we are.
                token = data[pos] | data[pos + 1] << 8
                bits = max(4, (done - 1).bit_length())
                length = (token & 0xFFFF >> bits) + 3
                distance = (token >> 16 - bits) + 1
                if distance > done:
                    return bytes(out), False
                source = len(out) - distance
                piece = out[source : source + length]
                out += (piece * (length // distance + 1))[:length]
                pos += 2
        if len(out) == base:
            break  # never written by Office, and endless empty chunks would only cost time
        pos = end
    return bytes(out), True
