"""Makes the signed malware lists that installed copies of ClearScan download.

    python tools/publish_lists.py --check           fetch, build and report; writes nothing
    python tools/publish_lists.py                   the same, then sign and fill the release folder
    python tools/publish_lists.py --from FOLDER     use files you downloaded yourself (see below)

Installed copies see the new lists once the release folder is on the main branch: git add release,
commit, push. Pull first, so that the numbers go on from the lists that were published last.

If a list raises a false alarm, add the hash or the rule to WITHDRAWN below and publish again.

With --from, FOLDER holds the files under the names GitHub gives them: malware-ioc-master.zip,
IOCs-main.zip and yara-forge-rules-core.zip. If the answer of RELEASE_API (below) is there too, as
yara-forge-release.json, the rules are checked against the SHA-256 it names.

Nothing that is downloaded is run or unpacked to disk. The archives are read in memory, and only
hashes, names and rules are taken from them. Signing uses the same key as tools/release.py.

Licences: everything made here ends up in a public repository, so a source is used only if its
licence clearly allows passing it on. The licence text in each download has to be the one that was
read when the source was added; if it changes, this tool stops until a person has read it again.
MalwareBazaar is not used: its terms reserve such use (https://abuse.ch/terms-of-use/).
"""

from __future__ import annotations

import argparse
import base64
import csv
import functools
import gzip
import hashlib
import io
import json
import re
import sys
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path

import yara
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

import update_community_rules as rules_tool  # noqa: E402

from clearscan import updater  # noqa: E402
from clearscan.lists import CONTEXT, MANIFEST  # noqa: E402

PRIVATE = Path.home() / ".clearscan" / "update-signing.key"  # made by tools/release.py keygen
RELEASE = ROOT / "release"
SHIPPED_NUMBER = ROOT / "data" / "lists_number.txt"
NOTICE = "LISTS.md"

# False alarms: SHA-256 hash or name of a rule -> what it really is. Copies in use drop the entry
# with their next list update. Rules go into FALSE_ALARMS in update_community_rules.py as well, or
# the next ClearScan.exe brings them back.
WITHDRAWN: dict[str, str] = {}

MAX_SHRINK = 0.2  # losing more than this since the last time needs --allow-shrink
MAX_DOWNLOAD = 40 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024  # everything in one archive together
MAX_NAME = 120

RELEASE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
RULES_FILE = "yara-forge-rules-core.zip"
RULES_URL = "https://github.com/YARAHQ/yara-forge/releases/download/{tag}/" + RULES_FILE
RELEASE_FILE = "yara-forge-release.json"
# The first three are in the addresses above and below; GitHub sends downloads on to the others.
HOSTS = {
    "api.github.com",
    "codeload.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}

SHA256 = re.compile(r"[0-9a-f]{64}")
SHA1 = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")


# ------------------------------------------------------------------ reading the sources


@dataclass
class Found:
    """What a source contains: hash -> name, and what was left out and why."""

    hashes: dict[str, str] = field(default_factory=dict)
    skipped: Counter = field(default_factory=Counter)
    doubtful: set[str] = field(default_factory=set)  # never used, not even from another source


# In ESET's tables, the mark of a file that is not malware itself: drivers and tools of other
# companies that attackers brought along. Their owners would see a product reported as malware.
NOT_MALWARE = re.compile(
    r"vulndriver|riskware|remoteadmin|potentially unwanted|vulnerable\b.*\bdriver"
    r"|driver\b.*\bvulnerable|\|\s*\W?(?:a |an |the )?(?:legitimate|clean|benign)\b",
    re.I,
)
# The same for the short descriptions by Talos. Strict on purpose: losing a hash is cheap.
ORDINARY = re.compile(
    r"legit|benign|\bclean\b|decoy|vulnerable|driver|\btools?\b|utility|scan|open.?source"
    r"|\b(?:7-?zip|advanced ip|anydesk|atera|autohotkey|autoit3?|curl|filezilla|gmer|gost|impacket"
    r"|interpreter|meshagent|mimikatz|netcat|ngrok|nmap|node\.?js|nssm|plink|process ?hacker"
    r"|procdump|procexp|process explorer|psexec|putty|pythonw?|python\.exe|rclone|remcom|rustdesk"
    r"|rutserv|screenconnect|connectwise|simplehelp|splashtop|sysinternals|teamviewer|vnc|winrar"
    r"|winscp|wireguard)\b",
    re.I,
)


def title(folder: str) -> str:
    """Name of the malware from a folder name: "evasive_panda" -> "Evasive Panda"."""
    words = re.split(r"[\s_/]+", folder.removeprefix("quarterly_reports/"))
    name = " ".join(w.title() if w.islower() and w.isalpha() else w for w in words)
    return f"Malware from ESET report {name}" if folder.startswith("quarterly_reports/") else name


def read_eset(files: dict[str, str]) -> Found:
    """One folder per investigation, with samples.sha256, samples.sha1 and a README.adoc.

    The lists have no names or remarks, and the README speaks of SHA-1 only. So a folder is left
    out as a whole when its README marks one of the listed files as something else than malware.
    """
    found = Found()
    for path, text in sorted(files.items()):
        folder, _, file = path.rpartition("/")
        if file != "samples.sha256" or not folder:
            continue
        hashes = [h for h in text.lower().split() if SHA256.fullmatch(h)]
        listed = set(SHA1.findall(files.get(f"{folder}/samples.sha1", "").lower()))
        parents = [folder.rsplit("/", n)[0] for n in range(folder.count("/") + 1)]
        notes = [
            note
            for place, note in files.items()
            if place.endswith((".adoc", ".md")) and place.rpartition("/")[0] in parents
        ]
        marked: set[str] = set()
        for note in notes:
            heading = ""
            # By paragraph, because the cells of a table can be on separate lines.
            for block in re.split(r"\n\s*\n|\n(?=\|.*\|)", note.replace("\r\n", "\n")):
                titles = re.findall(r"^[=#]+ .*", block, re.M)
                heading = titles[-1] if titles else heading
                if NOT_MALWARE.search(" ".join(block.split())) or NOT_MALWARE.search(heading):
                    marked.update(SHA1.findall(block.lower()))
        if not listed or not notes:
            found.skipped["folder without a description"] += len(hashes)
        elif len(listed) != len(set(hashes)):  # so one could be marked, and nobody would know
            found.skipped["folder whose SHA-1 and SHA-256 lists differ"] += len(hashes)
        elif marked & listed:
            found.skipped["folder that also lists ordinary software"] += len(hashes)
            found.doubtful.update(hashes)
        else:
            for sha256 in hashes:
                found.hashes.setdefault(sha256, title(folder))
    return found


def read_talos(files: dict[str, str]) -> Found:
    """One STIX file per article. Only entries that say what the file is are used: the others,
    and the .txt lists next to them, may contain ordinary programs that attackers used."""
    found = Found()
    for path, text in sorted(files.items()):
        if not path.endswith(".json"):
            continue
        try:
            entries = json.loads(text)["objects"]
        except (ValueError, KeyError, TypeError, RecursionError):
            found.skipped["file in another layout"] += 1
            continue
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("type") != "indicator":
                continue
            pattern = str(entry.get("pattern", "")).lower()
            match = re.fullmatch(
                r"\[file:hashes\.'?sha-?256'? = '([0-9a-f]{64})'\]", pattern.strip()
            )
            if not match:
                continue
            description = tidy(str(entry.get("description") or ""))
            if not re.search(r"[^\W\d_]{3}", description):
                found.skipped["no description"] += 1
            elif 'misp:to_ids="True"' not in (entry.get("labels") or []):
                found.skipped["not meant for detection"] += 1
            elif ORDINARY.search(description):
                found.skipped["may be ordinary software"] += 1
                found.doubtful.add(match[1])
            else:
                found.hashes.setdefault(match[1], description)
    return found


@dataclass(frozen=True)
class Source:
    name: str
    page: str
    file: str  # name GitHub gives the download
    url: str
    licence: str
    licence_file: str
    # Of the licence text that was read when the source was added, without line breaks.
    licence_sha256: str
    read: Callable[[dict[str, str]], Found]
    suffixes: tuple[str, ...]  # files worth reading
    remark: str


# When both know a hash, the name from the first one is used.
SOURCES = [
    Source(
        name="ESET Research, malware-ioc",
        page="https://github.com/eset/malware-ioc",
        file="malware-ioc-master.zip",
        url="https://codeload.github.com/eset/malware-ioc/zip/refs/heads/master",
        licence="BSD 2-Clause",
        licence_file="LICENSE",
        licence_sha256="673213792e7f9d087d5c8112db0a4fab6536badbf7b1b4425dc94b9e4ccbf9b5",
        read=read_eset,
        suffixes=("samples.sha256", "samples.sha1", ".adoc", ".md"),
        remark="Names are made from the folder names.",
    ),
    Source(
        name="Cisco Talos, IOCs",
        page="https://github.com/Cisco-Talos/IOCs",
        file="IOCs-main.zip",
        url="https://codeload.github.com/Cisco-Talos/IOCs/zip/refs/heads/main",
        licence="CC0 1.0 Universal",
        licence_file="LICENSE",
        licence_sha256="05d9f1a0af61535887a399e161c9d14d1f898043b61d05fe4854ed8c6460179c",
        read=read_talos,
        suffixes=(".json",),
        remark="Names are the descriptions by Talos. Only entries with one are used.",
    ),
]


def open_archive(raw: bytes, source: Source) -> dict[str, str]:
    """Path in the repository -> text, for the files the source needs."""
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = [
            m
            for m in archive.infolist()
            if m.filename.endswith((*source.suffixes, source.licence_file))
        ]
        if sum(m.file_size for m in members) > MAX_UNPACKED:
            sys.exit(f"{source.file} is larger than expected when unpacked.")
        for member in members:
            # GitHub puts everything in one folder named after the branch.
            path = member.filename.partition("/")[2]
            files[path] = archive.read(member).decode("utf-8-sig", errors="replace")
    return files


def licence_text(files: dict[str, str], source: Source) -> str:
    text = files.get(source.licence_file, "")
    if hashlib.sha256(" ".join(text.split()).encode()).hexdigest() != source.licence_sha256:
        sys.exit(
            f"The licence of {source.name} is not the one that was checked ({source.licence}). "
            f"Read {source.page} before publishing anything from it."
        )
    return text.strip()


# ------------------------------------------------------------------ building the lists


def tidy(name: str) -> str:
    """One printable line without quotes, at most MAX_NAME characters."""
    line = " ".join(name.replace('"', "").split())
    return "".join(c for c in line if c.isprintable())[:MAX_NAME].strip()


@functools.cache
def clean_hashes() -> frozenset[str]:
    """Files that are on many computers and that such lists have contained by mistake."""
    contents = [b"\0" * n for n in range(4097)]
    contents += [b"\0" * 2**n for n in range(13, 25)]
    contents += [b"\n", b"\r\n", b" ", b"0", b"1", b"{}", b"[]", b"null", b"\xef\xbb\xbf"]
    return frozenset(hashlib.sha256(c).hexdigest() for c in contents)


@dataclass
class Lists:
    hashes: dict[str, str]
    rules: str
    notice: str = ""
    report: list[str] = field(default_factory=list)  # what was read, for the person

    def csv(self) -> bytes:
        text = io.StringIO()
        writer = csv.writer(text, lineterminator="\n")
        writer.writerow(("sha256", "name"))
        writer.writerows(sorted(self.hashes.items()))
        return gzip.compress(text.getvalue().encode("utf-8"), 9, mtime=0)

    def rule_count(self) -> int:
        return sum(1 for _ in rules_tool.RULE.finditer(self.rules))


def check_withdrawn() -> None:
    for file in (ROOT / "data" / "starter_hashes.csv", ROOT / "data" / "rules" / "starter.yar"):
        text = file.read_text("utf-8")
        if known := [name for name in WITHDRAWN if name in text]:
            sys.exit(f"Also take this out of data/{file.name} and publish a new ClearScan.exe, "
                     f"because lists cannot withdraw what is built in: {', '.join(known)}")


def build(downloads: dict[str, bytes]) -> Lists:
    """File name -> contents, as made by fetch() or from_folder()."""
    check_withdrawn()
    hashes: dict[str, str] = {}
    sections, report, results = [], [], []
    for source in SOURCES:
        files = open_archive(downloads[source.file], source)
        results.append((source, licence_text(files, source), source.read(files)))
    unwanted = clean_hashes().union(WITHDRAWN, *(found.doubtful for _, _, found in results))
    for source, licence, found in results:
        if not found.hashes:
            sys.exit(f"No hashes were found in {source.name}. Its layout may have changed.")
        fresh = {
            h: tidy(name) or "Known malware"
            for h, name in found.hashes.items()
            if h not in hashes and h not in unwanted
        }
        hashes |= fresh
        report.append(f"{source.name}: {len(fresh)} hashes ({source.licence})")
        report += [f"  left out, {why}: {count}" for why, count in sorted(found.skipped.items())]
        sections.append((source, licence, len(fresh)))

    tag, digest = release_details(downloads.get(RELEASE_FILE))
    try:
        rules = rules_tool.build(downloads[RULES_FILE], tag, digest, WITHDRAWN)
    except (ValueError, yara.Error) as exc:
        sys.exit(f"{RULES_FILE}: {exc}")
    checked = "checksum matches" if digest else "CHECKSUM NOT CHECKED, no published one was given"
    report.append(f"YARA Forge core {tag}: {rules.kept} of {rules.found} rules, {checked}")
    report += [f"  left out, {why}: {len(names)}" for why, names in rules.dropped.items()]
    if rules.gone:
        report.append("  no longer needed in FALSE_ALARMS: " + ", ".join(rules.gone))
    seen = set(rules.dropped.get("false alarm", ())).union(*(f.hashes for _, _, f in results))
    if idle := WITHDRAWN.keys() - seen:
        report.append("In WITHDRAWN but in no source: " + ", ".join(sorted(idle)))
    return Lists(hashes, rules.source, notice(sections, rules.notice), report)


def release_details(raw: bytes | None) -> tuple[str, str | None]:
    """Tag and published SHA-256 of the newest YARA Forge release, from GitHub's answer."""
    if raw is None:
        return "unknown", None
    try:
        answer = json.loads(raw)
        tag = answer["tag_name"]
        (digest,) = [a.get("digest") for a in answer["assets"] if a["name"] == RULES_FILE]
        if not re.fullmatch(r"[0-9]{8}", tag):
            raise ValueError(tag)
        if digest and not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(digest)
    except (ValueError, KeyError, TypeError) as exc:
        sys.exit(f"GitHub's answer about the newest YARA Forge release is not as expected: {exc!r}")
    return tag, digest


def notice(sections: list[tuple[Source, str, int]], rules: str) -> str:
    """Sources, licences and the notices that have to travel with the lists."""
    lines = [
        "# Malware lists",
        "",
        "Made by `tools/publish_lists.py`. Do not edit the files by hand. ClearScan downloads them"
        " when it updates its malware lists. They are offered without any warranty, and the"
        " sources below neither made nor approved ClearScan.",
        "",
        "## Known hashes",
        "",
        "`hashes-<number>.csv.gz` contains SHA-256 hashes of malware and a name for each.",
        "",
        "| Source | Licence | Hashes |",
        "| --- | --- | ---: |",
        *(f"| [{s.name}]({s.page}) | {s.licence} | {count} |" for s, _, count in sections),
        "",
        "Changes made here: only the SHA-256 hashes and names were taken, entries that may be"
        " ordinary software were left out, and the rest was put into one list. A hash that several"
        " sources have is counted for the first one.",
    ]
    lines += ["", *(f"- {s.name}: {s.remark}" for s, _, _ in sections)]
    if WITHDRAWN:
        lines += ["", "Withdrawn because they raised false alarms:", ""]
        lines += [f"- `{entry}`: {reason}" for entry, reason in sorted(WITHDRAWN.items())]
    for source, licence, _ in sections:
        lines += ["", f"### Licence of {source.name}", "", f"<{source.page}>", ""]
        if source.licence.startswith("CC0"):
            lines.append(
                "Dedicated to the public domain under"
                " [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/legalcode)."
            )
        else:
            lines += ["```text", *(line.rstrip() for line in licence.splitlines()), "```"]
    rules = rules.replace("\n## ", "\n### ").replace("# Community rules", "## Community rules", 1)
    rules = rules.replace("`community.yar.gz`", "`rules-<checksum>.yar.gz`")
    return "\n".join(lines) + "\n\n" + rules


# ------------------------------------------------------------------ the lists published before


@dataclass
class Published:
    number: int
    lists: Lists


def read_published(folder: Path, key: Ed25519PublicKey) -> Published | None:
    """The lists that are in the release folder now, checked the way ClearScan does it."""
    try:
        envelope = json.loads((folder / MANIFEST).read_bytes())
    except FileNotFoundError:
        return None
    except ValueError:
        sys.exit(f"{folder / MANIFEST} cannot be read. Restore it with git.")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        key.verify(base64.b64decode(envelope["signature"], validate=True), CONTEXT + payload)
        fields = json.loads(payload)
        contents = []
        for part in (fields["hashes"], fields["rules"]):
            raw = (folder / Path(part["file"]).name).read_bytes()
            if hashlib.sha256(raw).hexdigest() != part["sha256"]:
                raise ValueError(part["file"])
            contents.append(gzip.decompress(raw).decode("utf-8"))
        hashes = dict(list(csv.reader(io.StringIO(contents[0])))[1:])
        return Published(int(fields["number"]), Lists(hashes, contents[1]))
    except InvalidSignature:
        sys.exit(f"{folder / MANIFEST} is not signed with your key. Restore the folder with git.")
    except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"The lists in {folder} are damaged or incomplete ({exc}). Restore them with git.")


def next_number(day: datetime, *used: int) -> int:
    """YYYYMMDDNN, higher than every number used before."""
    today = int(day.strftime("%Y%m%d"))
    number = max(today * 100 + 1, *(n + 1 for n in used))
    if number // 100 != today:
        sys.exit(
            f"The last lists have the number {max(used)}, and today is {today}. Check the clock of "
            "this computer. If it is right, 99 lists were published today: go on tomorrow."
        )
    return number


def compare(new: Lists, old: Lists | None, allow_shrink: bool) -> list[str]:
    """What changed, in words. Stops if far too much is missing."""
    if old is None:
        return ["No lists were published from here before."]
    for what, now, before in (
        ("hashes", len(new.hashes), len(old.hashes)),
        ("rules", new.rule_count(), old.rule_count()),
    ):
        if now < before * (1 - MAX_SHRINK) and not allow_shrink:
            sys.exit(
                f"Stopped: {now} {what} now, {before} in the last lists. A source may have changed "
                "its layout. If this is right, run again with --allow-shrink."
            )
    added, gone = new.hashes.keys() - old.hashes.keys(), old.hashes.keys() - new.hashes.keys()
    renamed = sum(old.hashes[h] != new.hashes[h] for h in new.hashes.keys() & old.hashes.keys())
    false_alarms = len(gone & WITHDRAWN.keys())
    return [
        f"Hashes: {len(added)} new, {renamed} renamed, {len(gone)} withdrawn"
        f" ({false_alarms} of them false alarms)",
        f"Rules: {old.rule_count()} before, {new.rule_count()} now"
        + ("" if new.rules != old.rules else " (the same)"),
    ]


# ------------------------------------------------------------------ writing


def sign(key: Ed25519PrivateKey, fields: dict) -> bytes:
    payload = json.dumps(fields).encode()
    envelope = {
        "payload": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(key.sign(CONTEXT + payload)).decode(),
    }
    return json.dumps(envelope, indent=2).encode()


def write(new: Lists, number: int, day: datetime, folder: Path, key: Ed25519PrivateKey) -> None:
    hashes, rules = new.csv(), rules_tool.pack(new.rules)
    names = {
        f"hashes-{number}.csv.gz": hashes,
        f"rules-{hashlib.sha256(rules).hexdigest()[:16]}.yar.gz": rules,
    }
    parts = [
        {"file": name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        for name, raw in names.items()
    ]
    fields = {"number": number, "date": f"{day:%Y-%m-%d}", "hashes": parts[0], "rules": parts[1]}
    folder.mkdir(exist_ok=True)
    for name, raw in names.items():
        (folder / name).write_bytes(raw)
    (folder / NOTICE).write_text(new.notice, encoding="utf-8", newline="\n")
    (folder / MANIFEST).write_bytes(sign(key, fields))
    for old in (*folder.glob("hashes-*.csv.gz"), *folder.glob("rules-*.yar.gz")):
        if old.name not in names:
            old.unlink()


def publish(
    downloads: dict[str, bytes],
    folder: Path,
    public: Ed25519PublicKey,
    load_key: Callable[[], Ed25519PrivateKey] | None,  # None: only report
    day: datetime,
    allow_shrink: bool = False,
    shipped: int = 0,
) -> None:
    new = build(downloads)
    old = read_published(folder, public)
    changes = compare(new, old.lists if old else None, allow_shrink)
    print(*new.report, *changes, sep="\n")
    same = old and new.hashes == old.lists.hashes and new.rules == old.lists.rules
    if same and old.number >= shipped:
        print(f"Nothing changed since list {old.number}, so nothing was written.")
        return
    number = next_number(day, shipped, old.number if old else 0)
    summary = f"List {number}: {len(new.hashes)} hashes, {new.rule_count()} rules"
    if load_key is None:
        print(f"{summary}. This was a check, so nothing was written.")
        return
    key = load_key()
    if key.public_key() != public:
        sys.exit("The signing key and data/update_key.pub do not belong together.")
    write(new, number, day, folder, key)
    read_published(folder, public)  # stops here if the result could not be used
    print(f"{summary}. Ready in {folder.name}. Commit and push the release folder.")


# ------------------------------------------------------------------ getting the sources


def check_address(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS or parts.port not in (None, 443):
        sys.exit(f"Refused to fetch from {parts.scheme}://{parts.netloc}")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_address(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str):
    request = urllib.request.Request(url, headers={"User-Agent": "ClearScan"})
    return urllib.request.build_opener(_Redirects).open(request, timeout=60)


def get(url: str) -> bytes:
    check_address(url)
    try:
        with _open(url) as response:
            raw = response.read(MAX_DOWNLOAD + 1)
    except (OSError, HTTPException) as exc:
        sys.exit(f"{url} could not be downloaded: {exc}")
    if len(raw) > MAX_DOWNLOAD:
        sys.exit(f"{url} is larger than expected.")
    print(f"Fetched {url} ({len(raw) / 1e6:.1f} MB)")
    return raw


def fetch() -> dict[str, bytes]:
    answer = get(RELEASE_API)
    tag, _ = release_details(answer)
    downloads = {RELEASE_FILE: answer, RULES_FILE: get(RULES_URL.format(tag=tag))}
    return downloads | {source.file: get(source.url) for source in SOURCES}


def from_folder(folder: Path) -> dict[str, bytes]:
    def files() -> Iterator[tuple[str, bytes]]:
        for name in (RULES_FILE, *(source.file for source in SOURCES)):
            if not (folder / name).is_file():
                sys.exit(f"{name} is not in {folder}.")
            yield name, (folder / name).read_bytes()
        if (folder / RELEASE_FILE).is_file():
            yield RELEASE_FILE, (folder / RELEASE_FILE).read_bytes()

    return dict(files())


def load_private() -> Ed25519PrivateKey:
    try:
        return serialization.load_pem_private_key(PRIVATE.read_bytes(), None)
    except FileNotFoundError:
        sys.exit(f"The signing key is missing: {PRIVATE}. Restore it from your backup.")


def main(arguments: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="build and report, write nothing")
    parser.add_argument("--from", dest="source", type=Path, metavar="FOLDER",
                        help="use files from this folder instead of downloading them")
    parser.add_argument("--allow-shrink", action="store_true",
                        help=f"publish even if over {MAX_SHRINK * 100:.0f}%% of entries are gone")
    args = parser.parse_args(arguments)
    public = updater.public_key()
    if public is None:
        sys.exit("data/update_key.pub is missing. Run tools/release.py keygen first.")
    publish(
        from_folder(args.source) if args.source else fetch(),
        RELEASE,
        public,
        None if args.check else load_private,
        datetime.now(UTC),
        args.allow_shrink,
        int(SHIPPED_NUMBER.read_text("ascii")),
    )


if __name__ == "__main__":
    main()
