"""Loads the YARA rules and turns matches into plain-English findings.

Two sets are compiled separately, because they expect different variables:
  - readable .yar files: our own starter rules (first folder) and the user's (other folders)
  - community.yar.gz in the first folder, made by tools/update_community_rules.py, or a newer
    one that was downloaded (see lists.py)
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yara

from . import paths

MATCH_TIMEOUT = 30  # seconds per file, for each of the two sets
COMMUNITY_FILE = "community.yar.gz"
MAX_COMMUNITY = 64 * 1024 * 1024  # unpacked
HIGH_SCORE = 75  # community rules carry a confidence score from 0 to 100
TITLE_LENGTH = 90
DESCRIPTION_LENGTH = 300

# Change this when the meaning of a hit changes, so that remembered scan results are dropped.
FORMAT = b"2"


@dataclass(frozen=True)
class RuleHit:
    rule: str
    title: str
    description: str
    severity: str  # "High" or "Medium"
    source: str = "starter"  # "starter", "community" or "custom"
    unless_signed: bool = False  # does not count if the file has a valid signature


def clean(text: object, limit: int) -> str:
    """Rule files are written by strangers: keep printable text only, on one line, not too long."""
    printable = "".join(c if c.isprintable() else " " for c in str(text))
    line = " ".join(printable.translate({ord("<"): None, ord(">"): None}).split())
    return line if len(line) <= limit else line[: limit - 3].rstrip() + "..."


def unpack(packed: bytes, limit: int) -> bytes:
    """Unpack gzip data, but never more than the limit. Raises OSError, EOFError, zlib.error or
    ValueError if it is damaged or too large."""
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("larger than expected when unpacked")
    return data


def _ignore_warning(*_) -> int:
    """YARA warns when one text occurs a million times in a file; matching goes on regardless."""
    return yara.CALLBACK_CONTINUE


# First words of community rule names, and what they mean to a reader.
_KINDS = {
    "Hacking tool": "hktl hacktool tool tools",
    "Suspicious file": "susp suspicious indicator",
    "Trace of a break-in": "log",
    "Known security hole": "vuln",
    "Attack on a security hole": "expl exploit",
    "Unwanted program": "pua",
}
_KIND_OF = {word: kind for kind, words in _KINDS.items() for word in words.split()}
_FILLER = set("win win32 win64 elf osx apt mal malw malware net guid ext fe m crime".split())


def _kind_and_name(rule: str) -> tuple[str, str]:
    """HKTL_NET_GUID_Minidump -> ("Hacking tool", "Minidump")"""
    words = [w for w in rule.split("_") if w]
    kind = ""
    while len(words) > 1 and (words[0].lower() in _KIND_OF or words[0].lower() in _FILLER):
        # The later word is the more precise one: INDICATOR_TOOL_Nsudo is a tool.
        kind = _KIND_OF.get(words.pop(0).lower(), kind)
    return kind or "Malware pattern", clean(" ".join(words), 60) or "unnamed"


class Hits(list[RuleHit]):
    """complete is False if the community rules could not be checked."""

    def __init__(self, hits: Iterable[RuleHit] = (), complete: bool = True):
        super().__init__(hits)
        self.complete = complete


class RuleSet:
    """Safe to use from several threads: YARA keeps the state of each match separate.

    community: packed rules to use instead of the community file in the first folder, unless they
    are broken. uses_given: whether they are in use."""

    def __init__(self, *folders: Path, community: bytes | None = None):
        self.problems: list[str] = []
        fingerprint = hashlib.sha256(FORMAT + yara.__version__.encode())
        sources: dict[str, str] = {}
        externals = {"filename": "", "extension": "", "in_system_dir": False}
        for number, folder in enumerate(folders):
            for file in sorted(folder.glob("*.yar")) + sorted(folder.glob("*.yara")):
                try:
                    text = file.read_text(encoding="utf-8")
                    yara.compile(source=text, externals=externals)
                except (OSError, UnicodeDecodeError, yara.Error) as exc:
                    # One broken custom file must not switch off every other rule.
                    self.problems.append(f"{file.name}: {exc}")
                    continue
                sources[f"{number}/{file.name}"] = text
                fingerprint.update(f"{number}/{file.name}\0{len(text)}\0{text}".encode())
        if not sources:
            raise RuntimeError("No usable YARA rules were found.")
        self._rules = yara.compile(sources=sources, externals=externals)
        self.count = sum(1 for rule in self._rules if not rule.is_private)

        self._community = None
        self.community_count = 0
        self.uses_given = False
        built_in = folders[0] / COMMUNITY_FILE
        for given in ((community, None) if community is not None else (None,)):
            if given is None and (self._community or not built_in.exists()):
                continue
            try:
                packed = built_in.read_bytes() if given is None else given
                # As the rules expect: the extension has a dot, and there is no in_system_dir.
                compiled = yara.compile(
                    source=unpack(packed, MAX_COMMUNITY).decode("utf-8"),
                    externals={name: "" for name in self._community_externals("")},
                    includes=False,
                )
                count = sum(1 for rule in compiled if not rule.is_private)
                if not count:
                    raise ValueError("there are no rules in it")
            except (OSError, EOFError, zlib.error, ValueError, yara.Error) as exc:
                name = built_in.name if given is None else "downloaded rules"
                self.problems.append(f"{name}: {exc}")
            else:
                self._community, self.uses_given = compiled, given is not None
                self.community_count = count
                self.count += count
                fingerprint.update(packed)
        self.version = fingerprint.hexdigest()[:16]

    def match(self, data: bytes, path: str, member: str = "") -> Hits:
        """member: the name inside the archive at `path`, if that is what `data` is. It comes
        from whoever made the archive, so it must not decide whether this is a Windows file.

        Raises yara.Error if nothing was found and not all rules could be checked."""
        full = os.path.join(path, member.lstrip("/\\")) if member else path
        full = full.encode("utf-8", "replace").decode()  # NTFS allows names that are not Unicode
        full = full.rstrip("/\\ .")  # Windows drops these when it unpacks a file
        name = os.path.basename(full)
        matches = self._rules.match(
            data=data,
            timeout=MATCH_TIMEOUT,
            externals={
                "filename": name,
                "extension": os.path.splitext(name)[1].lstrip(".").lower(),
                "in_system_dir": paths.in_system_dir(path),
            },
            warnings_callback=_ignore_warning,
        )
        hits, complete = [self._own_hit(m) for m in matches], True
        if self._community is not None:
            try:
                matches = self._community.match(
                    data=data,
                    timeout=MATCH_TIMEOUT,
                    externals=self._community_externals(full),
                    warnings_callback=_ignore_warning,
                )
            except yara.Error:
                if not hits:
                    raise  # otherwise a file that was only half checked would look clean
                complete = False
            else:
                hits += [self._community_hit(m) for m in matches]
        return Hits(sorted(hits, key=lambda h: h.severity != "High"), complete)

    @staticmethod
    def _community_externals(path: str) -> dict[str, str]:
        name = os.path.basename(path)
        return {
            "filename": name,
            "filepath": os.path.dirname(path),
            "extension": os.path.splitext(name)[1].lower(),
            "filetype": "",  # these two are not worked out; rules that need them stay quiet
            "owner": "",
        }

    @staticmethod
    def _own_hit(match) -> RuleHit:
        meta = match.meta
        return RuleHit(
            rule=match.rule,
            title=clean(meta.get("title", ""), TITLE_LENGTH) or match.rule.replace("_", " "),
            description=clean(meta.get("description", ""), DESCRIPTION_LENGTH)
            or "Matched a detection rule.",
            severity="High" if str(meta.get("severity", "")).lower() == "high" else "Medium",
            source="starter" if match.namespace.startswith("0/") else "custom",
            unless_signed=meta.get("unless_signed") is True,
        )

    @staticmethod
    def _community_hit(match) -> RuleHit:
        meta = match.meta
        name = match.rule.removeprefix(f"{meta.get('rule_set', '')}_")
        made_automatically = "malpedia_license" in meta
        if made_automatically:
            name = re.sub(r"_(Auto|W\d+)$", "", name)
        kind, name = _kind_and_name(name)
        try:
            score = int(meta.get("score", 0))
        except (TypeError, ValueError):
            score = 0
        about = clean(meta.get("description", ""), 200).rstrip(".")
        if made_automatically:
            about = f"Contains program code seen in the malware family {name}"
        elif len(about) < 12 or about.startswith("No description has been set"):
            about = "Contains code or text seen in known malware or hacking tools"
        # "Jane Doe (@jane, ACME), John" -> "Jane Doe, John"
        author = re.sub(r"\([^)]*\)?|\S*@\S+|https?:\S+| at \S+.*", "", str(meta.get("author", "")))
        author = re.sub(r"\s+,", ",", clean(author, 50)).strip(" ,;-")
        credit = f"Community rule by {author}" if author else "Community rule"
        return RuleHit(
            rule=match.rule,
            title=f"{kind}: {name}",
            description=f"{about}. {credit}, confidence {score} out of 100.",
            severity="High" if score >= HIGH_SCORE else "Medium",
            source="community",
        )
