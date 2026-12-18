"""Updates ClearScan itself from the main branch of its Git repository.

release/latest.json names the newest version and the SHA-256 of its .exe, and is signed with a
private key that only the publisher has. An update is installed only if the signature matches
the public key built into this copy, so control over the repository or the connection is not
enough to push a fake one. Older versions are never installed. See tools/release.py.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import __version__, paths

SOURCE = "https://raw.githubusercontent.com/idahas/clearscan/main/release/"
MANIFEST = "latest.json"
CONTEXT = b"ClearScan update v1\n"  # keeps the signature from being valid for anything else
MAX_EXE = 300 * 1024 * 1024
CHUNK = 128 * 1024
TIMEOUT = 20  # seconds without any data


class UpdateError(Exception):
    """Message is written for the user."""


class UpdateStopped(UpdateError):
    """Not a failure: the user cancelled the download or closed ClearScan."""


@dataclass(frozen=True)
class Update:
    version: str
    file: str
    size: int
    sha256: str
    notes: str
    manifest: bytes = field(default=b"", compare=False, repr=False)  # as received, with signature


def version_key(text: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"(\d{1,5})\.(\d{1,5})\.(\d{1,5})", text)
    if not match:
        raise ValueError(text)
    return tuple(int(part) for part in match.groups())


def file_name(version: str) -> str:
    return f"ClearScan-{version}.exe"


def public_key() -> Ed25519PublicKey | None:
    """None in a copy that was built without a key; such a copy never updates itself."""
    try:
        text = (paths.resource_dir() / "data" / "update_key.pub").read_text("ascii").strip()
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(text, validate=True))
    except (OSError, ValueError, binascii.Error):
        return None


def own_exe() -> Path | None:
    frozen = getattr(sys, "frozen", False) and paths.IS_WINDOWS
    return Path(sys.executable) if frozen else None


def read_manifest(raw: bytes, key: Ed25519PublicKey) -> Update:
    """Nothing in the manifest is looked at before its signature has been checked."""
    try:
        envelope = json.loads(raw)
        payload = base64.b64decode(envelope["payload"], validate=True)
        key.verify(base64.b64decode(envelope["signature"], validate=True), CONTEXT + payload)
        fields = json.loads(payload)
        version_key(fields["version"])
        update = Update(
            version=fields["version"],
            file=file_name(fields["version"]),
            size=int(fields["size"]),
            sha256=str(fields["sha256"]),
            notes=str(fields.get("notes", ""))[:500],
            manifest=raw,
        )
    except InvalidSignature:
        raise UpdateError("The update is not signed by ClearScan's publisher.") from None
    except (ValueError, KeyError, TypeError) as exc:
        raise UpdateError("The update information could not be read.") from exc
    if not 0 < update.size <= MAX_EXE or not re.fullmatch(r"[0-9a-f]{64}", update.sha256):
        raise UpdateError("The update information could not be read.")
    return update


def _unreachable(exc: OSError) -> UpdateError:
    return UpdateError(f"The update server could not be reached: {getattr(exc, 'reason', exc)}.")


class NotThere(UpdateError):
    """The server works, but has no such file."""


def _open(name: str):
    request = urllib.request.Request(
        SOURCE + name, headers={"User-Agent": "ClearScan", "Cache-Control": "no-cache"}
    )
    try:
        return urllib.request.urlopen(request, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        kind = NotThere if exc.code == 404 else UpdateError
        raise kind(f"The update server answered with error {exc.code}.") from None
    except OSError as exc:
        raise _unreachable(exc) from None


def find() -> Update | None:
    """The newest version, or None if this copy is up to date."""
    key = public_key()
    if key is None:
        raise UpdateError("This copy of ClearScan was built without automatic updates.")
    try:
        with _open(MANIFEST) as response:
            raw = response.read(64 * 1024)
    except OSError as exc:
        raise _unreachable(exc) from None
    update = read_manifest(raw, key)
    return update if version_key(update.version) > version_key(__version__) else None


def _staged(exe: Path) -> Path:
    return exe.with_name(exe.stem + ".update")


def _note(exe: Path) -> Path:
    """The signed manifest that belongs to the staged file."""
    return exe.with_name(exe.stem + ".update.json")


def _old(exe: Path) -> Path:
    return exe.with_name(exe.stem + ".old")


def _sha256(path: Path) -> str:
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def download(
    update: Update,
    exe: Path,
    stop: Callable[[], bool] = lambda: False,
    progress: Callable[[int], object] = lambda percent: None,
) -> None:
    """Fetch and verify the new version, next to the current one."""
    target = _staged(exe)
    try:
        if target.exists() and _sha256(target) == update.sha256:
            _note(exe).write_bytes(update.manifest)
            return  # already here from an earlier start
        digest, size, percent = hashlib.sha256(), 0, 0
        with _open(update.file) as response, open(target, "wb") as out:
            while chunk := response.read1(CHUNK):
                if stop():
                    raise UpdateStopped("The download was stopped before it finished.")
                size += len(chunk)
                if size > update.size:
                    break
                digest.update(chunk)
                out.write(chunk)
                if (now := size * 100 // update.size) > percent:
                    percent = now
                    progress(percent)
        if size != update.size or digest.hexdigest() != update.sha256:
            target.unlink(missing_ok=True)
            raise UpdateError("The download was damaged or incomplete, so it was dropped.")
        _note(exe).write_bytes(update.manifest)
    except UpdateStopped:
        discard(exe)
        raise
    except PermissionError:
        raise UpdateError(
            "ClearScan may not change files in its own folder. Move ClearScan.exe somewhere "
            "else, such as your Documents, or download the new version yourself."
        ) from None
    except OSError as exc:
        target.unlink(missing_ok=True)
        raise UpdateError(f"The update could not be saved: {exc.strerror or exc}.") from None


def pending(exe: Path) -> Update | None:
    """A newer version that was downloaded but not installed, because Windows was shut down."""
    key = public_key()
    try:
        if key is None or not _note(exe).exists():
            return None
        update = read_manifest(_note(exe).read_bytes()[: 64 * 1024], key)
        newer = version_key(update.version) > version_key(__version__)
        return update if newer and _sha256(_staged(exe)) == update.sha256 else None
    except (OSError, UpdateError):
        return None


def discard(exe: Path) -> None:
    for file in (_note(exe), _staged(exe)):
        try:
            file.unlink(missing_ok=True)
        except OSError:
            pass


def _swap(new: Path, exe: Path, old: Path) -> None:
    """In one step, so that a power cut cannot leave no ClearScan.exe at all. Windows allows
    this while the program is running, as long as the old file is kept under another name."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    if not kernel32.ReplaceFileW(str(exe), str(new), str(old), 0, None, None):
        problem = ctypes.WinError(ctypes.get_last_error())
        if not exe.exists() and old.exists():
            os.rename(old, exe)
        raise problem


def install(update: Update, exe: Path) -> None:
    """Put the downloaded version in place of the current one."""
    new, old = _staged(exe), _old(exe)
    try:
        if _sha256(new) != update.sha256:
            new.unlink()
            raise UpdateError("The downloaded update was changed, so it was dropped.")
        old.unlink(missing_ok=True)
        _swap(new, exe, old)
        _note(exe).unlink(missing_ok=True)
    except OSError as exc:
        raise UpdateError(f"The update could not be installed: {exc.strerror or exc}.") from exc


def clean_up(exe: Path) -> None:
    """Remove the previous version. Fails harmlessly while that is still closing."""
    try:
        _old(exe).unlink(missing_ok=True)
    except OSError:
        pass


def restart(exe: Path, args: list[str] | None = None) -> None:
    # Without this, the new .exe would look for its files in the old one's temporary folder.
    env = {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    subprocess.Popen([str(exe), *(args or [])], env=env, cwd=exe.parent, close_fds=True)
