"""Files, folders and exact contents the user has told ClearScan to ignore."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from . import paths

KINDS = ("file", "folder", "hash")


def write_json(path: Path, value: object) -> None:
    """Replace the file in one step, so a crash cannot leave half of it."""
    temp = path.with_suffix(path.suffix + ".tmp")
    with open(temp, "w", encoding="ascii") as file:
        json.dump(value, file, indent=2)
        file.flush()
        os.fsync(file.fileno())  # or a power cut could leave an empty file
    os.replace(temp, path)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


class Whitelist:
    """Entries are (kind, value, label); kind is "file", "folder" or "hash"."""

    def __init__(self, path: Path):
        self._path = path
        self._lock = threading.Lock()
        stored = read_json(path).get("entries", [])
        self._entries: list[tuple[str, str, str]] = [
            (e[0], e[1], e[2])
            for e in stored
            if isinstance(e, list) and len(e) == 3 and e[0] in KINDS
        ]
        self._index()

    def _index(self) -> None:
        self._files = frozenset(paths.norm(v) for k, v, _ in self._entries if k == "file")
        self._folders = tuple(paths.norm(v) for k, v, _ in self._entries if k == "folder")
        self._hashes = frozenset(v.lower() for k, v, _ in self._entries if k == "hash")

    def _store(self, entries: list[tuple[str, str, str]]) -> None:
        write_json(self._path, {"entries": [list(e) for e in entries]})
        self._entries = entries
        self._index()

    def add(self, kind: str, value: str, label: str = "") -> None:
        if kind not in KINDS:
            raise ValueError(kind)
        with self._lock:
            if not any(k == kind and v == value for k, v, _ in self._entries):
                self._store([*self._entries, (kind, value, label or value)])

    def remove(self, kind: str, value: str) -> None:
        with self._lock:
            self._store([e for e in self._entries if (e[0], e[1]) != (kind, value)])

    def entries(self) -> list[tuple[str, str, str]]:
        return list(self._entries)

    def ignores_path(self, path: str) -> bool:
        if not self._files and not self._folders:
            return False
        target = paths.norm(path)
        return target in self._files or any(paths.is_inside(target, f) for f in self._folders)

    def ignores_hash(self, sha256: str) -> bool:
        return sha256 in self._hashes
