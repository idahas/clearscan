"""Harmless files that trigger each detection layer, for trying ClearScan out safely."""

from __future__ import annotations

import base64
import io
import zipfile
from pathlib import Path

FOLDER_NAME = "ClearScan Test Files"

# Stored encoded so that this source file and the .exe are not themselves detected as EICAR.
_EICAR = (
    "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJ"
    "TEUhJEgrSCo="
)


def eicar() -> bytes:
    """The industry-standard antivirus test string. It is plain text and does nothing."""
    return base64.b64decode(_EICAR)


KNOWN_HASH_SAMPLE = (
    b"This is a harmless ClearScan test file.\r\n"
    b"Its fingerprint is in the starter hash list, so a scan should report it.\r\n"
)

_NOTE = (
    "HARMLESS SAMPLE for testing ClearScan. None of this is true.\r\n\r\n"
    "Your files have been encrypted. Pay in Bitcoin to decrypt them.\r\n"
    "Do not rename any files or they will be permanently lost.\r\n"
)

_DISGUISED = b"Harmless ClearScan test file. This is text, not a program.\r\n"


def _zip(name: str, data: bytes) -> bytes:
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo(name), data)  # fixed date, so the bytes never vary
    return packed.getvalue()


# name -> (contents, should a scan report it?)
FILES: dict[str, tuple[bytes, bool]] = {
    "1 eicar test.txt": (eicar(), True),
    "2 known hash sample.txt": (KNOWN_HASH_SAMPLE, True),
    "3 invoice.pdf.scr": (_DISGUISED, True),
    "4 sample ransom note.txt": (_NOTE.encode(), True),
    "6 archive with a disguised program.zip": (_zip("photos/beach.jpg.scr", _DISGUISED), True),
    "5 clean file.txt": (b"Nothing suspicious here. A scan should not report this file.\r\n", False),
}


def create(parent: Path) -> tuple[Path, list[str]]:
    """Write the files and return (folder, names that could not be written)."""
    folder = parent / FOLDER_NAME
    folder.mkdir(parents=True, exist_ok=True)
    failed = []
    for name, (contents, _) in FILES.items():
        try:
            (folder / name).write_bytes(contents)
        except OSError:
            failed.append(name)  # usually another antivirus stopping the EICAR file
    return folder, failed
