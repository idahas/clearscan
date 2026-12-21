"""The scan itself: one thread lists files while several others check them.

Nothing here touches the user interface. The interface polls ScanJob.progress() on a timer,
so even a very fast scan cannot flood it with updates.
"""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace

import yara

from . import paths, signatures
from .archives import Container, is_container
from .cache import ScanCache, fingerprint
from .hashdb import HashDatabase
from .rules import Hits, RuleHit, RuleSet
from .whitelist import Whitelist

RULE_LIMIT = 64 * 1024 * 1024  # larger files get the hash check only
HASH_LIMIT = 1024 * 1024 * 1024  # larger files are skipped and counted
CHUNK = 1024 * 1024
WORKERS = min(6, max(2, (os.cpu_count() or 4) // 2))

# Files that exist only in the cloud; reading one would download it. (OFFLINE and
# RECALL_ON_DATA_ACCESS. Not 0x40000: Windows also sets that on thousands of ordinary files.)
CLOUD_ONLY = 0x00001000 | 0x00400000


@dataclass(frozen=True)
class Threat:
    path: str
    sha256: str
    size: int
    title: str
    explanation: str
    severity: str
    matched: str  # malware name or YARA rule names
    inside: str = ""  # the part of an archive or document that was flagged
    where: str = ""  # how the program starts, when the scan was about that

    @property
    def name(self) -> str:
        return paths.shown(os.path.basename(self.path))


@dataclass
class Progress:
    found: int = 0  # files listed so far
    listing_done: bool = False
    done: int = 0  # files dealt with, whatever the outcome
    scanned: int = 0
    unchanged: int = 0  # found clean before and not touched since
    threats: int = 0
    locked: int = 0  # archives with parts that need a password or could not be opened
    unreadable: int = 0
    too_large: int = 0
    cloud_only: int = 0
    ignored: int = 0
    current: str = ""
    seconds: float = 0.0
    finished: bool = False
    cancelled: bool = False
    error: str = ""

    @property
    def checked(self) -> int:
        return self.scanned + self.unchanged + self.locked

    @property
    def partial(self) -> bool:
        """Stopped, failed, or nothing could be read: finding no threat then means little."""
        return bool(self.cancelled or self.error or (self.unreadable and not self.checked))

    @property
    def skipped(self) -> int:
        return self.unreadable + self.too_large + self.cloud_only


def _has_signature_block(data: bytes) -> bool:
    """Whether a program carries a signature at all; says nothing about it being genuine."""
    try:
        header = struct.unpack_from("<I", data, 0x3C)[0] + 24
        wide = struct.unpack_from("<H", data, header)[0] == 0x20B
        return struct.unpack_from("<I", data, header + (112 if wide else 96) + 36)[0] > 0
    except struct.error:
        return False


class Stopped(Exception):
    """The user stopped the scan."""


def _never() -> bool:
    return False


MAX_SHOWN = 3  # rules described for one file


@dataclass(frozen=True)
class Finding:
    """What was wrong with one file, or with one part of an archive."""

    known: str | None
    hits: list[RuleHit]
    inside: str = ""
    note: str = ""


class Detector:
    """Decides whether one file is a threat. Used by several threads at once."""

    def __init__(
        self,
        hashes: HashDatabase,
        rules: RuleSet,
        whitelist: Whitelist,
        cache: ScanCache | None = None,
    ):
        self.hashes = hashes
        self.rules = rules
        self.whitelist = whitelist
        self.cache = cache
        self._generation = 0

    def lists_changed(self, stamp: str) -> None:
        """Forget earlier results: new hashes or rules may recognise a file that passed before."""
        self._generation += 1
        if self.cache:
            self.cache.begin(stamp)

    def examine(
        self, path: str, stop: Callable[[], bool] = _never
    ) -> tuple[str, Threat | None]:
        """Returns (name of the Progress counter to raise, threat).

        Raises OSError if the file cannot be read, and Stopped once stop() is true.
        """
        info = os.stat(paths.io_path(path), follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            return "ignored", None
        if getattr(info, "st_file_attributes", 0) & CLOUD_ONLY:
            return "cloud_only", None
        if info.st_size > HASH_LIMIT:
            return "too_large", None
        if self.whitelist.ignores_path(path):
            return "ignored", None
        return self.check(path, info.st_size, stop)

    def check(
        self, path: str, size: int, stop: Callable[[], bool] = _never
    ) -> tuple[str, Threat | None]:
        generation, version = self._generation, self.cache.version if self.cache else None
        data = None
        with open(paths.io_path(path), "rb") as file:
            before = fingerprint(file) if self.cache else None
            if before and self.cache.is_clean(path, before):
                return "unchanged", None
            if size <= RULE_LIMIT:
                data = file.read(RULE_LIMIT + 1)
                if len(data) > RULE_LIMIT:
                    raise OSError("file is still growing")
                sha256 = hashlib.sha256(data).hexdigest()
            else:
                digest = hashlib.sha256()
                while chunk := file.read(CHUNK):
                    if stop():
                        raise Stopped
                    digest.update(chunk)
                sha256 = digest.hexdigest()
            steady = before is not None and fingerprint(file) == before
        if self.whitelist.ignores_hash(sha256):
            return "ignored", None
        finding, complete = self._inspect(path, sha256, data, stop)
        if finding:
            return "scanned", self._threat(path, sha256, size if data is None else len(data), finding)
        if not complete:
            return "locked", None
        if steady and generation == self._generation:
            self.cache.remember_clean(path, before, version)
        return "scanned", None

    def judge(self, path: str, sha256: str, size: int, data: bytes | None) -> Threat | None:
        finding, _ = self._inspect(path, sha256, data)
        return self._threat(path, sha256, size, finding) if finding else None

    # ------------------------------------------------------------- inspection

    def _inspect(
        self, path: str, sha256: str, data: bytes | None, stop: Callable[[], bool] = _never
    ) -> tuple[Finding | None, bool]:
        """Returns (finding, whether every part could be looked at)."""
        known = self.hashes.lookup(sha256)
        if not data:
            return (Finding(known, []) if known else None), True
        matched = self._match(data, path, known)
        hits, note = self._weigh(path, matched)
        if known or hits:
            return Finding(known, hits, note=note), True
        if not matched.complete:
            raise OSError("not all rules could be checked")
        if not is_container(data):
            return None, True
        container, complete = Container(data, os.path.basename(path)), True
        for member in container:
            if stop():
                raise Stopped
            known = self.hashes.lookup(hashlib.sha256(member.data).hexdigest())
            try:
                hits = self._match(member.data, path, known, member.name)
            except OSError:
                complete = False  # carry on with the rest of the archive
                continue
            complete = complete and hits.complete
            note = ""
            if any(h.unless_signed for h in hits) and _has_signature_block(member.data):
                # Windows can only verify signatures of files on disk, and this one may be fake.
                hits = [replace(h, severity="Medium") if h.unless_signed else h for h in hits]
                note = (
                    "The program says it is signed, which cannot be verified inside an archive. "
                    "If you trust it, unpack it and scan it again."
                )
            if known or hits:
                return Finding(known, hits, inside=member.name, note=note), True
        return None, complete and not (container.encrypted or container.incomplete)

    def _match(self, data: bytes, path: str, known: str | None, member: str = "") -> Hits:
        try:
            return self.rules.match(data, path, member)
        except yara.Error:
            # A rule that times out must not hide a file the hash check recognised.
            if known is None:
                raise OSError("rule check failed") from None
            return Hits()

    @staticmethod
    def _weigh(path: str, hits: list[RuleHit]) -> tuple[list[RuleHit], str]:
        """A signature that Windows verifies makes some findings less likely."""
        if not any(h.unless_signed or h.source == "community" for h in hits):
            return hits, ""
        signature = signatures.check(path)
        if signature.status != "valid":
            return hits, ""
        kept = [
            replace(h, severity="Medium") if h.source == "community" else h
            for h in hits
            if not h.unless_signed
        ]
        signer = signature.signer or "a known publisher"
        note = f"It is genuinely signed by {signer}, so this may be a false alarm."
        return kept, note if any(h.source == "community" for h in kept) else ""

    @staticmethod
    def _threat(path: str, sha256: str, size: int, finding: Finding) -> Threat:
        titles, reasons, matched = [], [], []
        if finding.known is not None:
            titles.append(f"Known malware: {finding.known}")
            what = "A file inside it" if finding.inside else "This exact file"
            reasons.append(f"{what} is on the list of known malware.")
            matched.append(f"Hash list: {finding.known}")
        for hit in finding.hits:
            titles.append(hit.title)
            reasons.append(hit.description)
            matched.append(f"Rule: {hit.rule}")
        if len(finding.hits) > MAX_SHOWN:  # a file can match hundreds of rules; say so in a line
            shown = reasons[: len(reasons) - len(finding.hits) + MAX_SHOWN]
            reasons = shown + [f"It also matches {len(finding.hits) - MAX_SHOWN} more patterns."]
            more = len(matched) - (len(matched) - len(finding.hits) + MAX_SHOWN)
            matched = matched[: len(matched) - more] + [f"and {more} more rules"]
        if finding.inside:
            reasons.append(
                f"Found inside this file: {paths.shown(finding.inside)}. Removing it removes the whole file."
            )
        if finding.note:
            reasons.append(finding.note)
        high = finding.known is not None or any(h.severity == "High" for h in finding.hits)
        return Threat(
            path=path,
            sha256=sha256,
            size=size,
            title=titles[0],
            explanation=" ".join(dict.fromkeys(reasons)),
            severity="High" if high else "Medium",
            matched=", ".join(matched),
            inside=paths.shown(finding.inside),
        )


@dataclass
class ScanJob:
    """One running scan. Call start(), then poll progress() and take_threats()."""

    detector: Detector
    targets: list[str]
    skip_folders: Iterable[str] = field(default_factory=paths.own_folders)
    origins: dict[str, str] = field(default_factory=dict)  # norm(path) -> how it starts
    own_file: Callable[[str], bool] = lambda path: False  # ClearScan's own, unchanged data

    def __post_init__(self) -> None:
        self._skip = tuple(self.skip_folders)
        self._state = Progress()
        self._queue: deque[str] = deque()
        self._ready = threading.Condition()
        self._stats = threading.Lock()
        self._new: list[Threat] = []
        self._cancel = threading.Event()
        self._started = 0.0
        self._main = threading.Thread(target=self._run, name="scan", daemon=True)

    # ------------------------------------------------ called by the interface

    def start(self) -> None:
        self._started = time.monotonic()
        self._main.start()

    def cancel(self) -> None:
        self._cancel.set()
        with self._ready:
            self._ready.notify_all()

    def wait(self, timeout: float | None = None) -> bool:
        self._main.join(timeout)
        return not self._main.is_alive()

    def progress(self) -> Progress:
        with self._stats:
            copy = Progress(**self._state.__dict__)
        if not copy.finished:
            copy.seconds = time.monotonic() - self._started
        return copy

    def take_threats(self) -> list[Threat]:
        with self._stats:
            new, self._new = self._new, []
        return new

    # ------------------------------------------------------- background work

    def _run(self) -> None:
        workers = [threading.Thread(target=self._work, daemon=True) for _ in range(WORKERS)]
        for worker in workers:
            worker.start()
        try:
            for path in self._list_files():
                with self._ready:
                    self._queue.append(path)
                    self._ready.notify()
                with self._stats:
                    self._state.found += 1
        except Exception as exc:  # noqa: BLE001 - reported to the user, never swallowed
            self._fail(exc)
        with self._stats:
            self._state.listing_done = True
        with self._ready:
            self._ready.notify_all()
        for worker in workers:
            worker.join()
        if self.detector.cache:
            self.detector.cache.flush()
        with self._stats:
            self._state.seconds = time.monotonic() - self._started
            self._state.cancelled = self._cancel.is_set()
            self._state.current = ""
            self._state.finished = True

    def _fail(self, exc: Exception) -> None:
        with self._stats:
            self._state.error = self._state.error or f"{type(exc).__name__}: {exc}"

    def _skipped(self, folder: str) -> bool:
        target = paths.norm(folder)
        return any(paths.is_inside(target, s) for s in self._skip) or (
            self.detector.whitelist.ignores_path(folder)
        )

    def _list_files(self) -> Iterator[str]:
        roots: list[str] = []
        for target in sorted({paths.norm(t): t for t in self.targets}.items()):
            if not any(paths.is_inside(target[0], paths.norm(r)) for r in roots):
                roots.append(target[1])  # skip folders already covered by another target
        pending = []
        for root in roots:
            if os.path.isdir(paths.io_path(root)):
                pending.append(root)
            elif not self._skipped(root) and not self.own_file(root):
                yield root
        while pending and not self._cancel.is_set():
            folder = pending.pop()
            if self._skipped(folder):
                continue
            try:
                with os.scandir(paths.io_path(folder)) as entries:
                    for entry in entries:
                        if self._cancel.is_set():
                            return
                        try:
                            # Links and junctions are not followed: they can loop, or lead
                            # outside the folder the user picked.
                            if entry.is_symlink() or entry.is_junction():
                                continue
                            path = os.path.join(folder, entry.name)
                            if entry.is_dir(follow_symlinks=False):
                                pending.append(path)
                            elif not self.own_file(path):
                                yield path
                        except OSError:
                            self._count("unreadable")
            except OSError:
                self._count("unreadable")

    def _count(self, outcome: str) -> None:
        with self._stats:
            setattr(self._state, outcome, getattr(self._state, outcome) + 1)

    def _next(self) -> str | None:
        with self._ready:
            while not self._queue:
                if self._cancel.is_set() or self._state.listing_done:
                    return None
                self._ready.wait(0.2)
            return None if self._cancel.is_set() else self._queue.popleft()

    def _work(self) -> None:
        while (path := self._next()) is not None:
            with self._stats:
                self._state.current = path
            threat = None
            try:
                outcome, threat = self.detector.examine(path, self._cancel.is_set)
            except Stopped:
                return
            except OSError:
                outcome = "unreadable"
            except Exception as exc:  # noqa: BLE001 - one odd file must not stop the scan
                self._fail(exc)
                outcome = "unreadable"
            with self._stats:
                setattr(self._state, outcome, getattr(self._state, outcome) + 1)
                self._state.done += 1
                if threat is not None:
                    if origin := self.origins.get(paths.norm(path)):
                        threat = replace(threat, where=origin)
                    self._state.threats += 1
                    self._new.append(threat)
