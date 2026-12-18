"""Isolating, restoring and deleting files.

A quarantined file is encrypted with AES-256-GCM, so it can neither run nor be picked up by
another program. The key sits next to the vault: this stops accidents, it does not hide the
contents from someone who has the whole ClearScan_Data folder.

Vault format: MAGIC, 8-byte nonce prefix, then chunks of (4-byte length, ciphertext). Each
chunk is authenticated with its position and whether it is the last, so a cut-off or
rearranged vault file is rejected.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
import uuid
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import paths, system_files
from .whitelist import read_json, write_json

MAGIC = b"CLRSCAN1"
CHUNK = 1024 * 1024


class ActionError(Exception):
    """Message is written for the user."""


@dataclass(frozen=True)
class VaultItem:
    id: str
    original_path: str
    sha256: str
    size: int
    threat: str
    date: str


def _explain(exc: OSError) -> str:
    if isinstance(exc, FileNotFoundError):
        return "The file is no longer there. Your regular antivirus may have removed it already."
    if getattr(exc, "winerror", None) == 32:
        return "The file is being used by another program. Close that program and try again."
    if getattr(exc, "winerror", None) in (225, 226):
        return "Your regular antivirus is already blocking this file."
    if isinstance(exc, PermissionError):
        return (
            "Windows denied access. Your regular antivirus may be blocking the file, "
            "or you may need to run ClearScan as administrator."
        )
    return f"The file could not be processed ({exc.strerror or exc})."


def check_removable(path: str, for_good: bool = False) -> None:
    if not os.path.lexists(paths.io_path(path)):
        raise ActionError(_explain(FileNotFoundError()))
    if system_files.is_part_of_windows(path):
        raise ActionError(
            "This file is, or may be, part of the operating system. ClearScan will not remove it, "
            "because a mistake could stop your computer from starting."
        )
    if for_good and paths.is_protected(path):  # a stranger among the files of Windows
        raise ActionError(
            "This file is in the Windows folder. Quarantine it instead, so that you can undo it if "
            "something stops working. You can delete it from quarantine later."
        )
    if os.path.islink(paths.io_path(path)):
        raise ActionError("This is now a link to another file, so it was left alone.")


def _remove(path: str) -> None:
    target = paths.io_path(path)
    try:
        os.remove(target)
    except PermissionError:
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)  # read-only files cannot be deleted
        os.remove(target)


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(paths.io_path(path), "rb") as file:
        while chunk := file.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


CHANGED = "The file has changed since the scan, so it was left alone. Please scan again."


def check_unchanged(path: str, sha256: str) -> None:
    try:
        if _hash_file(path) != sha256:
            raise ActionError(CHANGED)
    except OSError as exc:
        raise ActionError(_explain(exc)) from exc


def delete_permanently(path: str, sha256: str) -> None:
    """Delete a file, but only if it is still the one that was scanned."""
    check_removable(path, for_good=True)
    try:
        if _hash_file(path) != sha256:
            raise ActionError(CHANGED)
        _remove(path)
    except OSError as exc:
        raise ActionError(_explain(exc)) from exc


class Vault:
    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self.problem = ""
        self._cipher = AESGCM(self._key(folder / "vault.key"))

    def _key(self, file: Path) -> bytes:
        if file.exists():
            key = file.read_bytes()
            if len(key) == 32:
                return key
            os.replace(file, file.with_suffix(".damaged"))
            if any(self.folder.glob("*.vault")):
                self.problem = "The quarantine key was damaged. Older files cannot be restored."
        key = AESGCM.generate_key(256)
        temp = file.with_suffix(".tmp")
        with open(temp, "wb") as new:
            new.write(key)
            new.flush()
            os.fsync(new.fileno())
        os.replace(temp, file)
        return key

    # ------------------------------------------------------------ vault files

    def _encrypt(self, source: BinaryIO, target: BinaryIO) -> str:
        """Returns the SHA-256 of what was read."""
        prefix = os.urandom(8)
        target.write(MAGIC + prefix)
        digest = hashlib.sha256()
        index, chunk = 0, source.read(CHUNK)
        while True:
            following = source.read(CHUNK) if chunk else b""
            digest.update(chunk)
            last = not following
            sealed = self._cipher.encrypt(
                prefix + struct.pack(">I", index), chunk, MAGIC + bytes([last])
            )
            target.write(struct.pack(">I", len(sealed)) + sealed)
            if last:
                return digest.hexdigest()
            index, chunk = index + 1, following

    def _decrypt(self, source: BinaryIO) -> Iterator[bytes]:
        header = source.read(len(MAGIC) + 8)
        if header[: len(MAGIC)] != MAGIC:
            raise ActionError("This quarantined file is damaged.")
        prefix, index, last = header[len(MAGIC) :], 0, False
        size = source.read(4)
        while size:
            if len(size) != 4 or last:
                raise ActionError("This quarantined file is damaged.")
            sealed = source.read(struct.unpack(">I", size)[0])
            size = source.read(4)
            last = not size
            try:
                yield self._cipher.decrypt(
                    prefix + struct.pack(">I", index), sealed, MAGIC + bytes([last])
                )
            except (InvalidTag, ValueError) as exc:
                raise ActionError("This quarantined file is damaged.") from exc
            index += 1

    def _files(self, item_id: str) -> tuple[Path, Path]:
        if not re.fullmatch(r"[0-9a-f]{32}", item_id):
            raise ActionError("Unknown quarantine item.")
        return self.folder / f"{item_id}.vault", self.folder / f"{item_id}.json"

    # ---------------------------------------------------------------- actions

    def add(self, path: str, sha256: str, threat: str) -> VaultItem:
        """Encrypt a file into the vault, then remove the original."""
        check_removable(path)
        item_id = uuid.uuid4().hex
        sealed, info = self._files(item_id)
        try:
            with open(paths.io_path(path), "rb") as source, open(sealed, "wb") as target:
                actual = self._encrypt(source, target)
                size = source.tell()
                target.flush()
                os.fsync(target.fileno())
            if actual != sha256:
                raise ActionError(CHANGED)
            item = VaultItem(
                item_id, path, sha256, size, threat, f"{datetime.now():%Y-%m-%d %H:%M}"
            )
            write_json(info, asdict(item))
            _remove(path)
            return item
        except Exception as exc:
            # The original is still in place, so drop the half-finished copy.
            for leftover in (sealed, info, info.with_suffix(".json.tmp")):
                leftover.unlink(missing_ok=True)
            if isinstance(exc, OSError):
                raise ActionError(_explain(exc)) from exc
            raise

    def _startup_file(self, item: VaultItem) -> Path:
        # Not .json: earlier versions take every .json here for a quarantined file.
        return self._files(item.id)[0].with_suffix(".startup")

    def remember_startup(self, item: VaultItem, record: dict) -> None:
        """Keep a startup entry that is about to be removed, for when the file is restored."""
        write_json(self._startup_file(item), {"entries": [*self.startup_records(item), record]})

    def startup_records(self, item: VaultItem) -> list[dict]:
        entries = read_json(self._startup_file(item)).get("entries")
        return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []

    def forget_startup(self, item: VaultItem) -> None:
        try:
            self._startup_file(item).unlink(missing_ok=True)
        except OSError:
            pass  # it belongs to nothing any more, so it does no harm

    def items(self) -> list[VaultItem]:
        found = []
        for info in self.folder.glob("*.json"):
            try:
                item = VaultItem(**read_json(info))
                if self._files(item.id)[0].exists():
                    found.append(item)
            except (TypeError, ActionError):
                continue
        return sorted(found, key=lambda i: i.date, reverse=True)

    def restore(self, item: VaultItem, then: Callable[[str], None] = lambda where: None) -> str:
        """Put a file back and return where it went. Never overwrites an existing file. If then()
        raises ActionError, the file stays in quarantine."""
        sealed, info = self._files(item.id)
        wanted = Path(item.original_path)
        target, number = wanted, 1
        while os.path.exists(paths.io_path(target)):
            suffix = " (restored)" if number == 1 else f" (restored {number})"
            target = wanted.with_name(f"{wanted.stem}{suffix}{wanted.suffix}")
            number += 1
        temp = paths.io_path(target.with_name(f".clearscan-{item.id}.tmp"))
        try:
            os.makedirs(paths.io_path(target.parent), exist_ok=True)
            digest = hashlib.sha256()
            with open(sealed, "rb") as source, open(temp, "xb") as out:
                for chunk in self._decrypt(source):
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != item.sha256:
                raise ActionError("This quarantined file is damaged.")
            os.rename(temp, paths.io_path(target))
            try:
                then(str(target))
            except ActionError:
                os.remove(paths.io_path(target))
                raise
        except (OSError, ActionError) as exc:
            if os.path.exists(temp):
                os.remove(temp)
            if isinstance(exc, OSError):
                raise ActionError(_explain(exc)) from exc
            raise
        sealed.unlink(missing_ok=True)
        info.unlink(missing_ok=True)
        return str(target)

    def delete(self, item: VaultItem) -> None:
        sealed, info = self._files(item.id)
        try:
            sealed.unlink(missing_ok=True)
            info.unlink(missing_ok=True)
            self._startup_file(item).unlink(missing_ok=True)
        except OSError as exc:
            raise ActionError(_explain(exc)) from exc
