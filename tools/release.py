"""Prepares a ClearScan update for publishing.

    python tools/release.py keygen                  once: create the signing key
    python tools/release.py make                    after build.bat: sign dist/ClearScan.exe

"make" fills the release folder. Users read data/whats_new.txt before they update.
Installed copies see the update once that folder is on the main branch: git add release, commit,
push.

The private key is in .clearscan in your user folder. Keep a backup and never put it in the
repository: whoever has it can send updates to every copy of ClearScan.
"""

import base64
import hashlib
import json
import shutil
import sys
from pathlib import Path

import pefile
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from clearscan import __version__, updater  # noqa: E402

PRIVATE = Path.home() / ".clearscan" / "update-signing.key"
PUBLIC = ROOT / "data" / "update_key.pub"


def keygen() -> None:
    if PRIVATE.exists():
        sys.exit(f"A key already exists: {PRIVATE}. Copies in use only accept that one.")
    key = Ed25519PrivateKey.generate()
    PRIVATE.parent.mkdir(exist_ok=True)
    with open(PRIVATE, "xb") as file:
        file.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    public = key.public_key().public_bytes_raw()
    PUBLIC.write_text(base64.b64encode(public).decode() + "\n", "ascii")
    print(f"Private key: {PRIVATE}  (back this up)\nPublic key:  {PUBLIC}")


def sign(key: Ed25519PrivateKey, fields: dict) -> bytes:
    payload = json.dumps(fields).encode()
    envelope = {
        "payload": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(key.sign(updater.CONTEXT + payload)).decode(),
    }
    return json.dumps(envelope, indent=2).encode()


def exe_version(exe: Path) -> str:
    with pefile.PE(str(exe), fast_load=True) as pe:
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        info = pe.VS_FIXEDFILEINFO[0]
        return f"{info.FileVersionMS >> 16}.{info.FileVersionMS & 0xFFFF}.{info.FileVersionLS >> 16}"


def make(notes: str, exe: Path, folder: Path, key: Ed25519PrivateKey) -> None:
    if exe_version(exe) != __version__:
        sys.exit(
            f"{exe.name} is version {exe_version(exe)}, but the code says {__version__}. Set both "
            "clearscan/__init__.py and assets/version_info.txt, then run build.bat again."
        )
    folder.mkdir(exist_ok=True)
    target = folder / updater.file_name(__version__)
    for old in folder.glob("ClearScan-*.exe"):
        if old != target:
            old.unlink()
    shutil.copyfile(exe, target)
    data = target.read_bytes()
    fields = {
        "version": __version__,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "notes": notes,
    }
    manifest = sign(key, fields)
    public = updater.public_key()
    if public is None:
        sys.exit("data/update_key.pub is missing. Run keygen first.")
    updater.read_manifest(manifest, public)  # fails here if the two keys do not belong together
    (folder / updater.MANIFEST).write_bytes(manifest)
    print(f"Ready: {target.name}, {len(data) / 1e6:.0f} MB. Commit and push the release folder.")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["keygen"]:
            keygen()
        case ["make"]:
            notes = (ROOT / "data" / "whats_new.txt").read_text("utf-8").strip()
            if __version__ not in notes or len(notes) > 500:
                sys.exit("data/whats_new.txt must name this version and be 500 characters at most.")
            private = serialization.load_pem_private_key(PRIVATE.read_bytes(), None)
            make(notes, ROOT / "dist" / "ClearScan.exe", ROOT / "release", private)
        case _:
            sys.exit(__doc__)
