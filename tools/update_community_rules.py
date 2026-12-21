"""Turns a YARA Forge package into data/rules/community.yar.gz, the community rules we ship.

How to update:

1. Open https://github.com/YARAHQ/yara-forge/releases/latest and download
   yara-forge-rules-core.zip. The same page shows its SHA-256.
2. From the project folder, with the release tag from that page:

       python tools/update_community_rules.py yara-forge-rules-core.zip --tag 20261213 --sha256 <...>

3. Run the tests, scan some ordinary programs, and add any rule that raises a false alarm to
   FALSE_ALARMS below. Then run this again and rebuild the .exe.

The zip is read in memory and the result is written compressed on purpose: rule files are full of
malware fragments, and as plain text they can set off the antivirus already on the computer.
Nothing in the zip is executed. It is only parsed as text and handed to the YARA compiler.

Licences: a rule is shipped only if the package names a licence for it that allows passing it on,
either for its whole repository or in the rule itself. "NO LICENSE SET" means all rights reserved.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
import sys
import zipfile
from collections import Counter, defaultdict
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

import yara

OUTPUT = Path(__file__).resolve().parent.parent / "data" / "rules"
MIN_SCORE = 60
MAX_PACKAGE = 64 * 1024 * 1024  # unpacked

# Rules that flag ordinary software. Name -> what it flags.
#
# Most did not come from a scan: 3000 files from System32 and Program Files gave no hits at all
# (release 20261213). They are left out because their own text says they look for legitimate
# products, which a home user would see reported as malware. The last one was reported by a user.
REMOTE = "remote support software, often installed on purpose"
FALSE_ALARMS: dict[str, str] = {
    "DITEKSHEN_INDICATOR_OSX_RMM_Dwagent": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Aeroadmin": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Aeroadmin_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Atera": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Atera_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Dwagent_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Dwagent_Screencapture": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Dwagent_Soundcapture": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Dwagentlib": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Dwagentsvc": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Fleetdeck_Agent": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Fleetdeck_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Fleetdeck_Commander": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Fleetdeck_Commander_Launcher": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Fleetdeck_Commander_SVC": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Manageengine_Zohomeeting": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Meshagent": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Meshagent_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Pdqconnect_Agent": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Pdqconnect_Agent_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Pulseway_CERT": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Pulseway_Pcmontasksrv": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Pulseway_Remotedesktop": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Splashtopstreamer": REMOTE,
    "DITEKSHEN_INDICATOR_RMM_Splashtopstreamer_CERT": REMOTE,
    "SEKOIA_Tool_Tacticalrmm_Installer_Strings": REMOTE,
    "CAPE_Themida": "copy protection used by games and paid programs",
    "TELEKOM_SECURITY_Get_Windows_Proxy_Configuration": "any program that reads the proxy settings",
    "SEKOIA_Tool_Cheat_Engine": "Cheat Engine, a game tool",
    "SEKOIA_Tool_Nping_Strings": "part of Nmap",
    "SEKOIA_Tool_Nssm_Strings": "NSSM, bundled with many installers to run services",
    "SEKOIA_Tool_Paexec_Strings": "PAExec, an administration tool",
    "SEKOIA_Tool_Win_Snap2Html": "Snap2HTML; the rule itself calls it a legitimate tool",
    "DITEKSHEN_INDICATOR_TOOL_ENC_Diskcryptor": "DiskCryptor, disk encryption",
    "DITEKSHEN_INDICATOR_TOOL_Dontsleep": "Don't Sleep, keeps the computer awake",
    "DITEKSHEN_INDICATOR_TOOL_HFS_Webserver": "HFS, a file sharing web server",
    "DITEKSHEN_INDICATOR_TOOL_Ngrok": "ngrok, a developer tool",
    "DITEKSHEN_INDICATOR_TOOL_Ngrokgo": "ngrok, a developer tool",
    "MALPEDIA_Win_Yokai_Auto": "Microsoft's debug runtime ucrtbased.dll (Windows SDK 10.0.26100, "
    "32-bit), and programs built with it",
}

# How to recognise a licence that allows redistribution. Anything else is left out, so a new or
# reworded licence has to be read by a person and added here.
REPOSITORY_LICENCES = {
    "Detection Rule License (DRL) 1.1": "Detection Rule License 1.1",
    "GNU GENERAL PUBLIC LICENSE Version 3": "GPL 3.0",
    "Apache License Version 2.0": "Apache 2.0",
    "Redistribution and use in source and binary forms, with or without modification, are permitted": "BSD 2-Clause",
    "MIT License": "MIT",
}
# Licences stated inside a rule (meta "license" or "malpedia_license"); these beat the repository's.
RULE_LICENCES = {
    "Detection Rule License 1.1": "Detection Rule License 1.1",
    "DRL-1.1": "Detection Rule License 1.1",
    "BSD 2-Clause": "BSD 2-Clause",
    "Apache License 2.0": "Apache 2.0",
    "This Yara rule is provided under the Apache License 2.0": "Apache 2.0",
    "CC BY 4.0": "CC BY 4.0",
    "CC BY-SA 4.0": "CC BY-SA 4.0",
    "MIT": "MIT",
    "See license at https://github.com/volexity/threat-intel/": "BSD 2-Clause",
}

RULE = re.compile(r"^(?P<kind>(?:private |global )*)rule (?P<name>\w+).*?^\}\n?", re.M | re.S)
WORD = re.compile(r"\w+")


@dataclass
class Rule:
    name: str
    text: str
    private: bool
    repository: str
    licence: str | None
    score: int
    needs: frozenset[str] = frozenset()


@dataclass
class Repository:
    name: str
    url: str
    header: str  # comment block with the full licence text, which must travel with the rules
    rules: list[Rule]


def meta(text: str, key: str) -> str:
    found = re.search(rf'^\t\t{key} = "?(.*?)"?$', text, re.M)
    return found.group(1) if found else ""


def recognise(text: str, known: dict[str, str], at_start: bool) -> str | None:
    for marker, licence in known.items():
        if text.startswith(marker) if at_start else marker in text:
            return licence
    return None


def licence_text(header: str) -> str:
    body = header[header.index("* LICENSE") + len("* LICENSE") :]
    return " ".join(re.sub(r"^ \*", " ", body, flags=re.M).split())


def parse(package: str) -> tuple[str, list[Repository]]:
    """Splits the package into its import lines and its repositories."""
    start, *blocks = re.split(r"(?=^/\*\n \* YARA Rule Set\n)", package, flags=re.M)
    imports = "".join(line + "\n" for line in start.splitlines() if line.startswith("import "))
    repositories = []
    for block in blocks:
        header, rest = block[: block.index("*/") + 2], block[block.index("*/") + 2 :]
        name = re.search(r"^ \* Repository Name: (.*)$", header, re.M).group(1).strip()
        url = re.search(r"^ \* Repository: (.*)$", header, re.M).group(1).strip()
        overall = recognise(licence_text(header), REPOSITORY_LICENCES, at_start=False)
        # YARA Forge puts the repository's name in front of every rule name.
        prefix = re.sub(r"\W", "_", name).upper()
        rules = []
        for found in RULE.finditer(rest):
            text = found.group(0)
            own = meta(text, "license") or meta(text, "malpedia_license")
            rules.append(
                Rule(
                    name=found["name"],
                    # Lets the app show "Prolock Malware" instead of "R3C0NST_Prolock_Malware".
                    text=text.replace("\tmeta:\n", f'\tmeta:\n\t\trule_set = "{prefix}"\n', 1),
                    private="private" in found["kind"],
                    repository=name,
                    licence=recognise(own, RULE_LICENCES, at_start=True) if own else overall,
                    score=int(meta(text, "score") or 0),
                )
            )
        repositories.append(Repository(name, url, header, rules))
    everything = {rule.name for repo in repositories for rule in repo.rules}
    for repo in repositories:
        for rule in repo.rules:
            condition = re.sub(r'"(?:\\.|[^"\\])*"', "", rule.text[rule.text.rindex("condition:") :])
            rule.needs = frozenset(WORD.findall(condition)) & everything - {rule.name}
    return imports, repositories


def render(imports: str, repositories: list[Repository], keep: set[str]) -> str:
    parts = [imports]
    for repo in repositories:
        rules = [rule.text for rule in repo.rules if rule.name in keep]
        if rules:
            parts += [repo.header + "\n", *(r if r.endswith("\n") else r + "\n" for r in rules)]
    return "\n".join(parts)


def compiles(source: str) -> bool:
    try:
        yara.compile(source=source, includes=False)
        return True
    except yara.Error:
        return False


def select(
    imports: str, repositories: list[Repository], unwanted: Collection[str] | None = None
) -> tuple[set[str], dict[str, list[str]]]:
    """Names of the rules to ship, and the names left out by reason."""
    unwanted = FALSE_ALARMS if unwanted is None else unwanted
    rules = {rule.name: rule for repo in repositories for rule in repo.rules}
    dropped: dict[str, list[str]] = defaultdict(list)
    keep = set()
    for rule in rules.values():
        if rule.licence is None:
            dropped["licence"].append(rule.name)
        elif rule.score < MIN_SCORE:
            dropped["score"].append(rule.name)
        elif rule.name in unwanted:
            dropped["false alarm"].append(rule.name)
        else:
            keep.add(rule.name)

    def drop_dependants() -> None:
        while lost := {n for n in keep if not rules[n].needs <= keep}:
            dropped["needs a rule that was left out"].extend(sorted(lost))
            keep.difference_update(lost)

    def with_needs(name: str) -> set[str]:
        return {name}.union(*(with_needs(n) for n in rules[name].needs))

    drop_dependants()
    if not compiles(render(imports, repositories, keep)):
        bad = {n for n in keep if not compiles(render(imports, repositories, with_needs(n)))}
        dropped["does not compile"].extend(sorted(bad))
        keep -= bad
        drop_dependants()
    # Helper rules nobody uses any more.
    used = set().union(*(rules[n].needs for n in keep)) if keep else set()
    idle = {n for n in keep if rules[n].private and n not in used}
    dropped["unused helper"].extend(sorted(idle))
    return keep - idle, {reason: names for reason, names in dropped.items() if names}


def notice(tag: str, date: str, checksum: str, repositories, keep, dropped) -> str:
    shipped = [r for repo in repositories for r in repo.rules if r.name in keep]
    total = sum(len(repo.rules) for repo in repositories)
    lines = [
        "# Community rules",
        "",
        "`community.yar.gz` is made by `tools/update_community_rules.py`. Do not edit it by hand.",
        "",
        "- Source: [YARA Forge](https://github.com/YARAHQ/yara-forge), package `core`",
        f"- Release: {tag}, packaged {date}",
        f"- SHA-256 of `yara-forge-rules-core.zip`: `{checksum}`",
        f"- Rules: {sum(not r.private for r in shipped)} shipped"
        f" (plus {sum(r.private for r in shipped)} helper rules), out of {total} in the package",
        "",
        "Changes made here: some rules were left out, and a `rule_set` line was added to each"
        " rule. Author, reference and licence lines are unchanged, and the full licence texts are"
        " in the comments inside the file (open it with any gzip tool).",
        "",
        "## Where the rules come from",
        "",
        "| Repository | Licence | Rules |",
        "| --- | --- | ---: |",
    ]
    for repo in repositories:
        counts = Counter(r.licence for r in repo.rules if r.name in keep)
        for licence, count in counts.most_common():
            lines.append(f"| [{repo.name}]({repo.url}) | {licence} | {count} |")
    lines += ["", "## Left out", ""]
    for reason, names in dropped.items():
        lines.append(f"- {reason}: {len(names)}")
    lines += ["", "No licence that allows passing the rules on:", ""]
    for repo in repositories:
        if count := sum(r.licence is None for r in repo.rules):
            lines.append(f"- [{repo.name}]({repo.url}): {count}")
    if flagged := dropped.get("false alarm"):
        lines += ["", "Aimed at ordinary software (reasons are in the tool):", ""]
        lines += [f"- `{name}`" for name in sorted(flagged)]
    return "\n".join(lines) + "\n"


@dataclass
class Built:
    source: str  # the rules to ship
    notice: str  # text of COMMUNITY.md
    found: int
    kept: int
    dropped: dict[str, list[str]]
    gone: list[str]  # false alarms that are no longer in the package


def build(
    raw: bytes, tag: str, sha256: str | None = None, withdrawn: Collection[str] = ()
) -> Built:
    """Turns yara-forge-rules-core.zip into the rules to ship. ValueError if something is wrong."""
    checksum = hashlib.sha256(raw).hexdigest()
    if sha256 and sha256.lower().removeprefix("sha256:") != checksum:
        raise ValueError(f"The checksum does not match. This file has {checksum}")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        (member,) = [m for m in archive.infolist() if m.filename.endswith(".yar")]
        if member.file_size > MAX_PACKAGE:
            raise ValueError("The rules in this package are larger than expected.")
        package = archive.read(member).decode("utf-8")

    imports, repositories = parse(package)
    found = sum(len(repo.rules) for repo in repositories)
    announced = int(re.search(r"^ \* Number of Rules: (\d+)", package, re.M).group(1))
    if found != announced:
        raise ValueError(
            f"Found {found} rules but the package says {announced}. Its layout may have changed."
        )
    keep, dropped = select(imports, repositories, {*FALSE_ALARMS, *withdrawn})
    source = render(imports, repositories, keep)
    yara.compile(source=source, includes=False)  # must not fail at this point
    date = re.search(r"^ \* Creation Date: (.*)$", package, re.M).group(1).strip()
    return Built(
        source=source,
        notice=notice(tag, date, checksum, repositories, keep, dropped),
        found=found,
        kept=len(keep),
        dropped=dropped,
        gone=sorted(FALSE_ALARMS.keys() - {r.name for repo in repositories for r in repo.rules}),
    )


def pack(source: str) -> bytes:
    # mtime=0 keeps the file, and so the scan cache, the same when nothing changed.
    return gzip.compress(source.encode("utf-8"), 9, mtime=0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("package", type=Path, help="yara-forge-rules-core.zip")
    parser.add_argument("--tag", required=True, help="release tag, for example 20261213")
    parser.add_argument("--sha256", help="checksum shown on the release page")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="default: data/rules")
    args = parser.parse_args()

    try:
        built = build(args.package.read_bytes(), args.tag, args.sha256)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    if built.gone:
        print("No longer in the package, remove from FALSE_ALARMS:", ", ".join(built.gone))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "community.yar.gz").write_bytes(pack(built.source))
    (args.output / "COMMUNITY.md").write_text(built.notice, encoding="utf-8")
    print(f"{built.found} rules in the package, {built.kept} kept")
    for reason, names in built.dropped.items():
        print(f"  left out, {reason}: {len(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
