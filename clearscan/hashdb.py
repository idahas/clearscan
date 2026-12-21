"""Database of known-malware SHA-256 hashes, and the ways to add to it."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path

SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
EMPTY_FILE = hashlib.sha256(b"").hexdigest()  # appears in some feeds; would flag every empty file
MAX_FEED_BYTES = 1024 * 1024 * 1024
UNNAMED = "Known malware"

EXPORT_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
API_URL = "https://mb-api.abuse.ch/api/v1/"


class FeedError(Exception):
    """Message is written for the user."""


class HashDatabase:
    """Two tables, because a hash can come from several places and must survive when only one of
    them withdraws it: `hashes` is what was added for good, `listed` is what replace() manages.
    Versions before 2.3 do not know `listed` and leave it alone."""

    def __init__(self, path: Path, starter_csv: Path | None = None):
        self._lock = threading.Lock()
        self.problem = ""
        try:
            self._open(path, starter_csv)
        except sqlite3.OperationalError:
            raise  # busy or not writable, so nothing is wrong with the file
        except sqlite3.DatabaseError:
            self._db.close()
            os.replace(path, path.with_suffix(".damaged"))
            self.problem = "The malware list was damaged and starts again. Update or import it."
            self._open(path, starter_csv)

    def _open(self, path: Path, starter_csv: Path | None) -> None:
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS hashes"
            "(sha256 BLOB PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL) WITHOUT ROWID"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS listed(sha256 BLOB NOT NULL, name TEXT NOT NULL, "
            "source TEXT NOT NULL, PRIMARY KEY (sha256, source)) WITHOUT ROWID"
        )
        self._db.commit()
        if starter_csv is not None:
            self.replace(parse_feed(starter_csv.read_bytes()), "starter")

    def add(self, entries: Iterable[tuple[str, str]], source: str) -> int:
        """Add hashes and return how many were new."""
        added = 0
        with self._lock, self._db:
            for sha256, name in entries:
                if sha256 != EMPTY_FILE:
                    key = bytes.fromhex(sha256)
                    added += self._name(key) is None
                    self._db.execute(
                        "INSERT OR IGNORE INTO hashes VALUES (?, ?, ?)", (key, name, source)
                    )
        return added

    def replace(self, entries: Iterable[tuple[str, str]], source: str) -> int:
        """Make these the only hashes of that source, all at once or not at all. Hashes that also
        come from another source stay. Returns how many were not known before."""
        # In order, which is many times faster to store, and prepared before lookups have to wait.
        rows = sorted({bytes.fromhex(h): name for h, name in entries if h != EMPTY_FILE}.items())
        with self._lock, self._db:
            stored = "SELECT sha256, name FROM listed WHERE source = ? ORDER BY sha256"
            unchanged = self._db.execute(stored, (source,)).fetchall() == rows
            if unchanged and not self._number("SELECT COUNT(*) FROM hashes WHERE source = ?", source):
                return 0  # the usual case at every start, which then works on a full disk too
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute(
                "CREATE TEMP TABLE incoming(sha256 BLOB PRIMARY KEY, name TEXT) WITHOUT ROWID"
            )
            self._db.executemany("INSERT INTO incoming VALUES (?, ?)", rows)
            added = self._number(
                "SELECT COUNT(*) FROM incoming AS i"
                " WHERE NOT EXISTS (SELECT 1 FROM hashes WHERE sha256 = i.sha256)"
                " AND NOT EXISTS (SELECT 1 FROM listed WHERE sha256 = i.sha256)"
            )
            self._db.execute("DELETE FROM hashes WHERE source = ?", (source,))
            self._db.execute("DELETE FROM listed WHERE source = ?", (source,))
            self._db.execute("INSERT INTO listed SELECT sha256, name, ? FROM incoming", (source,))
            self._db.execute("DROP TABLE incoming")
        return added

    def _name(self, key: bytes) -> str | None:
        row = self._db.execute(
            "SELECT name FROM hashes WHERE sha256 = ?1"
            " UNION ALL SELECT name FROM listed WHERE sha256 = ?1 LIMIT 1",
            (key,),
        ).fetchone()
        return row[0] if row else None

    def _number(self, query: str, *values: str) -> int:
        return self._db.execute(query, values).fetchone()[0]

    def lookup(self, sha256: str) -> str | None:
        with self._lock:
            return self._name(bytes.fromhex(sha256))

    def count(self) -> int:
        with self._lock:
            return self._number("SELECT COUNT(*) FROM hashes") + self._number(
                "SELECT COUNT(DISTINCT sha256) FROM listed AS l"
                " WHERE NOT EXISTS (SELECT 1 FROM hashes WHERE sha256 = l.sha256)"
            )

    def count_of(self, source: str) -> int:
        with self._lock:
            return self._number(
                "SELECT COUNT(*) FROM (SELECT sha256 FROM hashes WHERE source = ?1"
                " UNION SELECT sha256 FROM listed WHERE source = ?1)",
                source,
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()


# ---------------------------------------------------------------- reading feeds


def _clean(name: object) -> str:
    text = " ".join(str(name or "").replace('"', "").split())
    return UNNAMED if text.lower() in ("", "n/a", "none", "null") else text[:120]


def _unzip(raw: bytes) -> bytes:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            if not members:
                raise FeedError("That zip file is empty.")
            biggest = max(members, key=lambda m: m.file_size)
            if biggest.file_size > MAX_FEED_BYTES:
                raise FeedError("That zip file is too large to import.")
            return archive.read(biggest)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise FeedError("That zip file is damaged or password protected.") from exc


def _from_json(value: object) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        if SHA256.fullmatch(value.strip()):
            yield value.strip().lower(), UNNAMED
    elif isinstance(value, list):
        for item in value:
            yield from _from_json(item)
    elif isinstance(value, dict):
        sha = value.get("sha256_hash") or value.get("sha256") or value.get("hash")
        if isinstance(sha, str) and SHA256.fullmatch(sha.strip()):
            label = value.get("signature") or value.get("name") or value.get("file_name")
            yield sha.strip().lower(), _clean(label)
            return
        for key, item in value.items():
            if SHA256.fullmatch(str(key)) and not isinstance(item, (list, dict)):
                yield str(key).lower(), _clean(item)
            else:
                yield from _from_json(item)


def _from_lines(text: str) -> Iterator[tuple[str, str]]:
    sha_col = name_col = None
    for line in io.StringIO(text):
        line = line.strip()
        if not line:
            continue
        match = SHA256.search(line)
        if not match:
            # Header row. MalwareBazaar writes its header as a "#" comment.
            lowered = line.lower()
            if "sha256" in lowered and "," in line:
                cols = [c.strip().strip('"') for c in lowered.lstrip("# ").split(",")]
                sha_col = next((i for i, c in enumerate(cols) if c.startswith("sha256")), None)
                name_col = next(
                    (cols.index(c) for c in ("signature", "name", "file_name") if c in cols), None
                )
            continue
        if line.startswith("#"):
            continue
        if sha_col is not None and "," in line:
            row = next(csv.reader([line], skipinitialspace=True))
            cell = row[sha_col].strip() if sha_col < len(row) else ""
            if SHA256.fullmatch(cell):
                named = name_col is not None and name_col < len(row)
                yield cell.lower(), _clean(row[name_col] if named else "")
                continue
        rest = line[match.end() :].strip(' \t,;"')
        yield match.group().lower(), _clean(rest)


def parse_feed(raw: bytes) -> list[tuple[str, str]]:
    """Read a hash list in CSV, JSON or plain-text form, zipped or not."""
    if raw[:4] == b"PK\x03\x04":
        raw = _unzip(raw)
    text = raw.decode("utf-8-sig", errors="replace")
    if text.lstrip()[:1] in ("{", "["):
        try:
            entries = list(_from_json(json.loads(text)))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise FeedError("That JSON file could not be read.") from exc
    else:
        entries = list(_from_lines(text))
    if not entries:
        raise FeedError("No SHA-256 hashes were found in that file.")
    return entries


def read_feed_file(path: Path) -> list[tuple[str, str]]:
    try:
        if path.stat().st_size > MAX_FEED_BYTES:
            raise FeedError("That file is too large to import.")
        return parse_feed(path.read_bytes())
    except OSError as exc:
        raise FeedError(f"That file could not be opened: {exc.strerror}.") from exc


# ------------------------------------------------------------ MalwareBazaar


def _request(request: urllib.request.Request) -> bytes:
    # Errors never include the address, because the export address contains the key.
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            body = response.read(MAX_FEED_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise FeedError("MalwareBazaar did not accept this Auth-Key.") from None
        raise FeedError(f"MalwareBazaar answered with error {exc.code}.") from None
    except OSError:
        raise FeedError("Could not reach MalwareBazaar. Check your connection.") from None
    if len(body) > MAX_FEED_BYTES:
        raise FeedError("The download was larger than expected, so it was dropped.")
    return body


def download_recent(auth_key: str) -> list[tuple[str, str]]:
    """Hashes added to MalwareBazaar lately. Needs a free key from https://auth.abuse.ch/."""
    key = auth_key.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,256}", key):
        raise FeedError("That does not look like an Auth-Key. Copy it again from auth.abuse.ch.")
    agent = {"User-Agent": "ClearScan/2.0"}
    try:
        export = urllib.request.Request(EXPORT_URL.format(key=key), headers=agent)
        return parse_feed(_request(export))  # last 48 hours
    except FeedError:
        pass  # the older query below may still work
    query = urllib.parse.urlencode({"query": "get_recent", "selector": "100"}).encode()
    body = _request(urllib.request.Request(API_URL, data=query, headers={**agent, "Auth-Key": key}))
    try:
        return parse_feed(body)  # latest 100 samples
    except FeedError:
        raise FeedError("MalwareBazaar sent no hashes. Try again later.") from None
