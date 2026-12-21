"""Malware lists published with ClearScan: known hashes and community rules.

release/lists.json on the main branch names the newest lists and the SHA-256 of their files. It is
signed with the same key as updates of ClearScan itself, but for this purpose only (CONTEXT). Lists
can make ClearScan recognise more or less; they are data and are never run.

Other programs of the user can write to the folder with the downloaded lists, so everything in it
is verified again each time.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from http.client import HTTPException
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import paths, updater
from .hashdb import FeedError, parse_feed
from .rules import COMMUNITY_FILE, MAX_COMMUNITY, unpack

CONTEXT = b"ClearScan lists v1\n"
MANIFEST = "lists.json"
MAX_MANIFEST = 64 * 1024
MAX_PACKED = 40 * 1024 * 1024  # each file
MAX_HASHES = 200 * 1024 * 1024  # unpacked
HEADER = b"sha256,name"

# Everything this module ever puts in the folder, and so everything it may remove there.
_OWN_FILE = re.compile(
    r"(lists\.json|hashes-[0-9]{10}\.csv\.gz|rules-[0-9a-f]{16}\.yar\.gz)(\.part)?"
)
_UNREADABLE = "The information about new malware lists could not be read."
_DAMAGED = "The new malware lists were damaged or incomplete, so they were dropped."


class ListsError(Exception):
    """Message is written for the user."""


class ListsUnreachable(ListsError):
    """No internet, for example. Worth trying again soon, and no reason to bother anyone."""


class ListsStopped(ListsError):
    """Not a failure: the user cancelled the download or closed ClearScan."""


@dataclass(frozen=True)
class Part:
    file: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Lists:
    number: int  # YYYYMMDDNN; a higher one is newer
    date: str  # YYYY-MM-DD
    hashes: Part  # gzipped CSV with a "sha256,name" header
    rules: Part  # what tools/update_community_rules.py makes
    raw: bytes = field(default=b"", compare=False, repr=False)  # as received, with signature


def shipped_number() -> int:
    """The oldest lists this copy accepts (data/lists_number.txt): the ones that were current when
    it was built. Older ones would undo corrections that are built in."""
    try:
        text = (paths.resource_dir() / "data" / "lists_number.txt").read_text("ascii")
        return int(text)
    except (OSError, ValueError):
        # Without it, older lists could not be told from newer ones.
        raise ListsError("This copy of ClearScan was built without list updates.") from None


# --------------------------------------------------------------- the manifest


def _part(fields: dict, name: str) -> Part:
    part = Part(fields["file"], fields["size"], fields["sha256"])
    if (
        not re.fullmatch(name, part.file)
        or type(part.size) is not int  # True and 1.0 are not sizes
        or not 0 < part.size <= MAX_PACKED
        or not re.fullmatch(r"[0-9a-f]{64}", part.sha256)
    ):
        raise ValueError(part)
    return part


def read_manifest(raw: bytes, key: Ed25519PublicKey) -> Lists:
    """Nothing in the manifest is looked at before its signature has been checked."""
    try:
        envelope = json.loads(raw)
        payload = base64.b64decode(envelope["payload"], validate=True)
        key.verify(base64.b64decode(envelope["signature"], validate=True), CONTEXT + payload)
        fields = json.loads(payload)
        number, day = fields["number"], fields["date"]
        if type(number) is not int or not re.fullmatch(r"[0-9]{10}", str(number)):
            raise ValueError(number)
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day):
            raise ValueError(day)
        date.fromisoformat(day)
        return Lists(
            number=number,
            date=day,
            hashes=_part(fields["hashes"], rf"hashes-{number}\.csv\.gz"),
            rules=_part(fields["rules"], r"rules-[0-9a-f]{16}\.yar\.gz"),
            raw=raw,
        )
    except InvalidSignature:
        raise ListsError("The malware lists are not signed by ClearScan's publisher.") from None
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ListsError(_UNREADABLE) from exc


# ------------------------------------------------------------------ the files


def _matching(file: Path, part: Part) -> bytes | None:
    """Contents of the file, if they are exactly what the signed manifest asks for."""
    try:
        if file.stat().st_size != part.size:
            return None
        raw = file.read_bytes()
    except OSError:
        return None
    return raw if hashlib.sha256(raw).hexdigest() == part.sha256 else None


def matches(file: Path, part: Part) -> bool:
    return _matching(file, part) is not None


def _write(file: Path, raw: bytes) -> None:
    """In one step, so that a file is never there half."""
    partial = file.with_name(file.name + ".part")
    partial.write_bytes(raw)
    with open(partial, "rb+") as out:
        os.fsync(out.fileno())  # or a power cut could leave an empty file with the right name
    os.replace(partial, file)


def _remove(folder: Path, keep: tuple[str, ...] = ()) -> None:
    """A file that is in use stays; the next download removes it."""
    try:
        # The manifest goes first: without it, the others do not count.
        files = sorted(folder.iterdir(), key=lambda f: f.name != MANIFEST)
    except OSError:
        return
    for file in files:
        if _OWN_FILE.fullmatch(file.name) and file.name not in keep:
            try:
                file.unlink()
            except OSError:
                pass


def _parse_hashes(packed: bytes) -> list[tuple[str, str]]:
    try:
        raw = unpack(packed, MAX_HASHES)
        if not raw.startswith(HEADER):  # parse_feed would also open a zip file, for example
            raise ListsError(_DAMAGED)
        return parse_feed(raw)
    except (OSError, EOFError, zlib.error, ValueError, csv.Error, FeedError) as exc:
        raise ListsError(_DAMAGED) from exc


# -------------------------------------------------------------------- network


def _open(name: str):
    try:
        return updater._open(name)
    except updater.UpdateError as exc:
        raise ListsUnreachable(str(exc)) from None


def _unreachable(exc: Exception) -> ListsError:
    reason = getattr(exc, "reason", None) or exc
    return ListsUnreachable(f"The update server could not be reached: {reason}.")


def _fetch(part: Part, stop: Callable[[], bool]) -> bytes:
    body = bytearray()
    try:
        _check(stop)
        with _open(part.file) as response:
            while len(body) <= part.size and (chunk := response.read1(updater.CHUNK)):
                _check(stop)
                body += chunk
    except (OSError, HTTPException) as exc:
        raise _unreachable(exc) from None
    if len(body) != part.size or hashlib.sha256(body).hexdigest() != part.sha256:
        raise ListsError(_DAMAGED)
    return bytes(body)


def _check(stop: Callable[[], bool]) -> None:
    if stop():
        raise ListsStopped("The download of new malware lists was stopped before it finished.")


# ----------------------------------------------------------- for the rest of ClearScan


def installed(folder: Path) -> Lists | None:
    """The downloaded lists, if complete, genuine and not too old for this copy."""
    key = updater.public_key()
    if key is None:
        return None
    try:
        with open(folder / MANIFEST, "rb") as file:
            lists = read_manifest(file.read(MAX_MANIFEST), key)
        if lists.number < shipped_number():
            return None
    except (OSError, ListsError):
        return None
    complete = all(
        _matching(folder / part.file, part) is not None for part in (lists.hashes, lists.rules)
    )
    return lists if complete else None


def _newest_here(folder: Path) -> int:
    current = installed(folder)
    return current.number if current else shipped_number() - 1


def find(folder: Path) -> Lists | None:
    """Newer lists on the server, or None, also if there are none at all. Raises ListsError."""
    key = updater.public_key()
    if key is None:
        raise ListsError("This copy of ClearScan was built without automatic updates.")
    newest_here = _newest_here(folder)
    try:
        with _open(MANIFEST) as response:
            raw = response.read(MAX_MANIFEST)
    except ListsUnreachable as exc:
        if isinstance(exc.__context__, updater.NotThere):
            return None
        raise
    except (OSError, HTTPException) as exc:
        raise _unreachable(exc) from None
    lists = read_manifest(raw, key)
    return lists if lists.number > newest_here else None


def download(
    lists: Lists,
    folder: Path,
    stop: Callable[[], bool] = lambda: False,
    try_rules: Callable[[bytes], object] = lambda packed: None,
) -> None:
    """Fetch and verify, so that installed(folder) returns them. Raises ListsError. try_rules gets
    the packed rules and raises if this copy cannot use them; the older lists then stay."""
    if lists.number <= _newest_here(folder):
        raise ListsError("These malware lists are not newer than the ones in use.")

    def get(part: Part, *copies: Path) -> bytes:
        for file in (folder / part.file, *copies):
            if (raw := _matching(file, part)) is not None:
                return raw
        return _fetch(part, stop)

    # The rules change less often than the hashes, so the file is often here already.
    built_in = paths.resource_dir() / "data" / "rules" / COMMUNITY_FILE
    contents = {
        lists.hashes: get(lists.hashes),
        lists.rules: get(lists.rules, built_in, *folder.glob("rules-*.yar.gz")),
    }
    _parse_hashes(contents[lists.hashes])
    try:
        unpack(contents[lists.rules], MAX_COMMUNITY)
    except (OSError, EOFError, zlib.error, ValueError) as exc:
        raise ListsError(_DAMAGED) from exc
    try_rules(contents[lists.rules])
    _check(stop)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        for part, raw in contents.items():
            if _matching(folder / part.file, part) is None:
                _write(folder / part.file, raw)
        _write(folder / MANIFEST, lists.raw)  # from here on, the new lists count
    except OSError as exc:
        raise ListsError(
            f"The new malware lists could not be saved: {exc.strerror or exc}."
        ) from None
    _remove(folder, keep=(MANIFEST, lists.hashes.file, lists.rules.file))


def read_hashes(lists: Lists, folder: Path) -> list[tuple[str, str]]:
    """(sha256, name) pairs. Raises ListsError."""
    packed = _matching(folder / lists.hashes.file, lists.hashes)
    if packed is None:
        raise ListsError("The downloaded malware lists were changed or removed.")
    return _parse_hashes(packed)


def read_rules(lists: Lists, folder: Path) -> bytes:
    """Packed, as RuleSet takes them. Raises ListsError."""
    packed = _matching(folder / lists.rules.file, lists.rules)
    if packed is None:
        raise ListsError("The downloaded malware lists were changed or removed.")
    return packed


def discard(folder: Path) -> None:
    """Go back to the lists that are built in."""
    _remove(folder)
