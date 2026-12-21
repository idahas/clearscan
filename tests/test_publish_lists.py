"""Tests for the tool that makes the signed lists. Made-up sources, keys and folders only:
nothing is downloaded, and the real signing key and release folder are never touched."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import sys
import zipfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

import publish_lists as tool  # noqa: E402

from clearscan import hashdb, lists  # noqa: E402

KEY, OTHER = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
DAY = datetime(2026, 12, 18, 9, tzinfo=UTC)
FIRST = 2026121801
ESET, TALOS = tool.SOURCES

BSD = """Copyright (c) 2014-2018 ESET spol. s r.o.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.
"""
CC0 = "Creative Commons Legal Code\n\nCC0 1.0 Universal\n\n    CREATIVE COMMONS CORPORATION\n"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()


def eset_folder(name: str, *samples: str, readme: str = "= Indicators of Compromise\n") -> dict:
    return {
        f"{name}/samples.sha256": "".join(sha(s) + "\n" for s in samples),
        f"{name}/samples.sha1": "".join(sha1(s).upper() + "\n" for s in samples),
        f"{name}/README.adoc": readme,
    }


def indicator(digest: str, description: str | None, to_ids: str = "True") -> dict:
    return {
        "type": "indicator",
        "description": description,
        "pattern": f"[file:hashes.SHA256 = '{digest}']",
        "labels": ['misp:type="sha256"', f'misp:to_ids="{to_ids}"'],
    }


def stix(*entries: dict) -> str:
    return json.dumps({"type": "bundle", "spec_version": "2.0", "objects": list(entries)})


def zipped(top: str, files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, text in files.items():
            # A fixed date, because LISTS.md names the checksum of the package.
            archive.writestr(zipfile.ZipInfo(f"{top}/{path}", (2026, 12, 13, 0, 0, 0)), text)
    return buffer.getvalue()


def forge(*names: str) -> bytes:
    """A package laid out like YARA Forge's."""
    rules = "".join(
        f'rule {name}\n{{\n\tmeta:\n\t\tauthor = "Somebody"\n\t\tscore = 75\n\n'
        f"\tcondition:\n\t\tfilesize == {number}\n}}\n\n"
        for number, name in enumerate(names)
    )
    text = (
        "/*\n * YARA-Forge YARA Rule Package\n * Creation Date: 2026-12-13\n"
        f" * Number of Rules: {len(names)}\n */\n\n"
        "/*\n * YARA Rule Set\n * Repository Name: Test Set\n"
        " * Repository: https://example.org/rules\n * LICENSE\n * MIT License\n */\n" + rules
    )
    return zipped("packages/core", {"yara-rules-core.yar": text})


def release_answer(package: bytes) -> bytes:
    digest = "sha256:" + hashlib.sha256(package).hexdigest()
    asset = {"name": tool.RULES_FILE, "digest": digest}
    return json.dumps({"tag_name": "20261213", "assets": [asset]}).encode()


def sources(
    eset: dict | None = None,
    talos: dict | None = None,
    package: bytes | None = None,
    eset_licence: str = BSD,
) -> dict[str, bytes]:
    if eset is None:
        eset = eset_folder("evasive_panda", "one", "two")
    if talos is None:
        talos = {"2026/11/kraken.json": stix(indicator(sha("three"), "Kraken ransomware"))}
    package = package or forge("TEST_SET_One", "TEST_SET_Two")
    return {
        ESET.file: zipped("malware-ioc-master", {"LICENSE": eset_licence} | eset),
        TALOS.file: zipped("IOCs-main", {"LICENSE": CC0} | talos),
        tool.RULES_FILE: package,
        tool.RELEASE_FILE: release_answer(package),
    }


@pytest.fixture(autouse=True)
def licences(monkeypatch):
    """The made-up sources have shorter licences than the real ones."""
    def known(source, text):
        digest = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()
        return replace(source, licence_sha256=digest)

    monkeypatch.setattr(tool, "SOURCES", [known(ESET, BSD), known(TALOS, CC0)])


@pytest.fixture
def publish(tmp_path):
    folder = tmp_path / "release"

    def run(downloads=None, day=DAY, key=KEY, public=KEY, check=False, **options):
        load = None if check else (lambda: key)
        downloads = sources() if downloads is None else downloads
        tool.publish(downloads, folder, public.public_key(), load, day, **options)
        return folder

    run.folder = folder
    return run


def manifest(folder: Path) -> dict:
    envelope = json.loads((folder / lists.MANIFEST).read_bytes())
    return json.loads(base64.b64decode(envelope["payload"]))


def published(folder: Path) -> dict[str, str]:
    packed = (folder / manifest(folder)["hashes"]["file"]).read_bytes()
    return dict(hashdb.parse_feed(gzip.decompress(packed)))


def contents(folder: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in folder.iterdir()} if folder.exists() else {}


# ------------------------------------------------------------------ the result


def test_files_and_manifest_are_as_agreed(publish):
    folder = publish()
    fields = manifest(folder)
    assert (fields["number"], fields["date"]) == (FIRST, "2026-12-18")
    assert fields["hashes"]["file"] == f"hashes-{FIRST}.csv.gz"
    assert fields["rules"]["file"] == f"rules-{fields['rules']['sha256'][:16]}.yar.gz"
    for part in (fields["hashes"], fields["rules"]):
        raw = (folder / part["file"]).read_bytes()
        assert (part["size"], part["sha256"]) == (len(raw), hashlib.sha256(raw).hexdigest())
        assert raw[4:8] == bytes(4)  # no time in the gzip header
    expected = {sha("one"): "Evasive Panda", sha("two"): "Evasive Panda",
                sha("three"): "Kraken ransomware"}
    text = gzip.decompress((folder / fields["hashes"]["file"]).read_bytes()).decode()
    assert text == "sha256,name\n" + "".join(f"{h},{n}\n" for h, n in sorted(expected.items()))
    rules = gzip.decompress((folder / fields["rules"]["file"]).read_bytes()).decode()
    assert "rule TEST_SET_One" in rules and "MIT License" in rules


def test_clearscan_accepts_the_result(publish):
    folder = publish()
    result = lists.read_manifest((folder / lists.MANIFEST).read_bytes(), KEY.public_key())
    assert result.number == FIRST
    assert len(lists.read_hashes(result, folder)) == 3


def test_same_sources_give_the_same_bytes(publish):
    first = contents(publish())
    for file in publish.folder.iterdir():
        file.unlink()
    assert contents(publish()) == first


def test_only_files_of_older_lists_are_removed(publish):
    folder = publish()
    for name in ("ClearScan-2.2.0.exe", "latest.json"):
        (folder / name).write_bytes(b"keep")
    old = manifest(folder)
    publish(sources(eset_folder("evasive_panda", "one", "two", "new"), package=forge("A", "B")))
    new = manifest(folder)
    assert old["hashes"]["file"] != new["hashes"]["file"]
    assert {p.name for p in folder.iterdir()} == {
        "ClearScan-2.2.0.exe", "latest.json", "lists.json", "LISTS.md",
        new["hashes"]["file"], new["rules"]["file"],
    }


def test_nothing_is_written_when_nothing_changed(publish, capsys):
    before = contents(publish())
    publish(day=DAY.replace(day=20))
    assert "Nothing changed since list 2026121801" in capsys.readouterr().out
    assert contents(publish.folder) == before


def test_check_reports_without_key_and_writes_nothing(publish, capsys):
    publish(check=True)
    assert not publish.folder.exists()
    out = capsys.readouterr().out
    assert "3 hashes, 2 rules" in out and "nothing was written" in out and "BSD 2-Clause" in out


def test_summary_says_what_changed(publish, capsys):
    publish(sources(eset_folder("turla", *"abcdefghij")))
    publish(sources(eset_folder("turla", *"bcdefghijkl")))
    assert "Hashes: 2 new, 0 renamed, 1 withdrawn (0 of them false alarms)" in (
        capsys.readouterr().out
    )


# ------------------------------------------------------------------ numbers


@pytest.mark.parametrize(
    "used, expected",
    [((0,), FIRST), ((2026121301,), FIRST), ((FIRST,), FIRST + 1), ((FIRST + 4, 5), FIRST + 5)],
)
def test_numbers_go_up(used, expected):
    assert tool.next_number(DAY, *used) == expected


@pytest.mark.parametrize("used", [2026121899, 2026121901, 2027010101])
def test_a_number_that_does_not_fit_today_stops(used):
    with pytest.raises(SystemExit, match="Check the clock"):
        tool.next_number(DAY, used)


def test_publishing_twice_a_day_and_after_a_release(publish):
    publish()
    more = sources(eset_folder("evasive_panda", "one", "two", "new"))
    assert manifest(publish(more))["number"] == FIRST + 1
    again = sources(eset_folder("evasive_panda", "one", "two", "new", "newer"))
    assert manifest(publish(again, shipped=FIRST + 6))["number"] == FIRST + 7


# ------------------------------------------------------------------ safety


def test_withdrawn_hashes_and_rules_are_left_out(publish, monkeypatch, capsys):
    many = eset_folder("turla", *"abcdefghij")
    publish(sources(many, package=forge(*(f"TEST_SET_{n}" for n in "ABCDEFGHIJ"))))
    monkeypatch.setitem(tool.WITHDRAWN, sha("a"), "a made-up installer")
    monkeypatch.setitem(tool.WITHDRAWN, "TEST_SET_B", "a made-up runtime")
    package = forge(*(f"TEST_SET_{n}" for n in "ABCDEFGHIJ"))
    folder = publish(sources(many, package=package))
    assert sha("a") not in published(folder) and sha("b") in published(folder)
    rules = gzip.decompress((folder / manifest(folder)["rules"]["file"]).read_bytes())
    assert b"TEST_SET_A" in rules and b"TEST_SET_B" not in rules
    assert "1 withdrawn (1 of them false alarms)" in capsys.readouterr().out
    assert "a made-up installer" in (folder / "LISTS.md").read_text("utf-8")


def test_withdrawn_entries_that_match_nothing_are_pointed_out(publish, monkeypatch, capsys):
    monkeypatch.setitem(tool.WITHDRAWN, "TEST_SET_Typo", "a made-up runtime")
    publish(check=True)
    assert "in no source: TEST_SET_Typo" in capsys.readouterr().out


def test_doubtful_files_do_not_come_in_from_elsewhere(publish):
    readme = f"|`{sha1('driver')}` | a.sys | Win64/VulnDriver.A | Driver\n"
    eset = eset_folder("killers", "driver", readme=readme) | eset_folder(
        "turla", "one", "driver", "admin tool")
    talos = {"a.json": stix(indicator(sha("driver"), "Trojan"), indicator(sha("rat"), "Some RAT"),
                            indicator(sha("admin tool"), "PsExec"))}
    assert published(publish(sources(eset, talos))).keys() == {sha("one"), sha("rat")}


def test_a_list_that_shrinks_too_much_is_not_published(publish):
    before = contents(publish(sources(eset_folder("turla", *"abcdefghij"))))
    small = sources(eset_folder("turla", *"abcde"))
    for check in (True, False):
        with pytest.raises(SystemExit, match="--allow-shrink"):
            publish(small, check=check)
    assert contents(publish.folder) == before
    assert len(published(publish(small, allow_shrink=True))) == 6


def test_rules_that_shrink_too_much_are_not_published(publish):
    publish(sources(package=forge("A", "B", "C", "D")))
    with pytest.raises(SystemExit, match="2 rules now, 4 in the last lists"):
        publish(sources(package=forge("A", "B")))


def test_known_clean_files_never_get_in(publish):
    clean = ["", "\0", "\0" * 512, "\0" * 65536, "\n"]
    talos = {"a.json": stix(*(indicator(sha(c), "Trojan") for c in [*clean, "bad"]))}
    folder = publish(sources(eset_folder("turla", "one", *clean), talos))
    assert published(folder).keys() == {sha("one"), sha("bad")}
    assert hashdb.EMPTY_FILE in tool.clean_hashes()


def test_names_are_one_printable_line(publish):
    ugly = 'Evil\r\n"quoted", \u202egnp.exe\x1b[0m ' + "x" * 300
    folder = publish(sources(talos={"a.json": stix(indicator(sha("u"), ugly))}))
    name = published(folder)[sha("u")]
    assert name.startswith("Evil quoted, gnp.exe") and len(name) == tool.MAX_NAME
    assert name.isprintable()


def test_wrong_key_writes_nothing(publish):
    with pytest.raises(SystemExit, match="do not belong together"):
        publish(key=OTHER)
    assert not publish.folder.exists()


def test_lists_signed_by_somebody_else_or_damaged_stop(publish):
    folder = publish(key=OTHER, public=OTHER)
    with pytest.raises(SystemExit, match="not signed with your key"):
        publish()
    (folder / manifest(folder)["hashes"]["file"]).write_bytes(b"short")
    with pytest.raises(SystemExit, match="damaged or incomplete"):
        publish(key=OTHER, public=OTHER)


# ------------------------------------------------------------------ licences


def test_notices_travel_with_the_lists(publish):
    text = (publish() / "LISTS.md").read_text("utf-8")
    assert BSD.strip() in text  # the copyright notice and conditions, unchanged
    assert "CC0 1.0" in text
    for source in tool.SOURCES:
        assert f"[{source.name}]({source.page}) | {source.licence} |" in text
    assert "YARA Forge" in text and "| [Test Set](https://example.org/rules) | MIT | 2 |" in text
    assert "community.yar.gz" not in text


@pytest.mark.parametrize("licence", ["", "All rights reserved.", BSD.replace("permitted", "not"),
                                     BSD + "\nAdditional restriction: no redistribution."])
def test_a_changed_licence_stops(publish, licence):
    with pytest.raises(SystemExit, match="licence of ESET"):
        publish(sources(eset_licence=licence))
    assert not publish.folder.exists()


# ------------------------------------------------------------------ the sources


@pytest.mark.parametrize(
    "line",
    [
        "|`+{}+` |`Sysprox.sys` |Win64/ITMSystem.A |Legitimate vulnerable driver used by Killer",
        "|`{}` |`rwdrv.sys` |Win64/VulnDriver.GPUZ.B |ThrottleStop vulnerable driver.",
        "|`{}` |TDSSKiller.exe |Win32/RiskWare.TDSSKiller.A |TDSSKiller",
        "=== Vulnerable drivers\n\n----\n{}\n----",
    ],
)
def test_eset_folder_with_ordinary_software_is_left_out(line):
    readme = "= IoCs\n\n" + line.format(sha1("driver").upper()) + "\n"
    found = tool.read_eset(eset_folder("killers", "evil", "driver", readme=readme)
                           | eset_folder("turla", "one"))
    assert found.hashes == {sha("one"): "Turla"}
    assert found.skipped == {"folder that also lists ordinary software": 2}


@pytest.mark.parametrize(
    "readme",
    [
        "|===\n|`{}`\n|rwdrv.sys\n|Win64/VulnDriver.GPUZ.B\n|A driver\n\n|===",
        "## Vulnerable drivers\n\n```\n{}\n```",
    ],
)
def test_eset_marks_are_found_in_other_layouts(readme):
    found = tool.read_eset(eset_folder("x", "evil", "driver", readme=readme.format(sha1("driver"))))
    assert not found.hashes and found.doubtful == {sha("evil"), sha("driver")}


def test_eset_folder_with_a_hash_missing_from_one_list_is_left_out():
    files = eset_folder("x", "evil")
    files["x/samples.sha256"] += sha("driver") + "\n"
    assert not tool.read_eset(files).hashes


def test_withdrawing_something_built_in_stops(publish, monkeypatch):
    line = (tool.ROOT / "data" / "starter_hashes.csv").read_text("utf-8").splitlines()[-1]
    monkeypatch.setitem(tool.WITHDRAWN, line.split(",")[0].strip('"'), "test")
    with pytest.raises(SystemExit, match="built in"):
        publish()


def test_unchanged_lists_are_published_again_if_clearscan_asks_for_newer_ones(publish):
    folder = publish()
    number = manifest(folder)["number"]
    assert manifest(publish(shipped=number))["number"] == number
    assert manifest(publish(shipped=number + 5))["number"] == number + 6


def test_eset_folder_stays_if_only_the_text_mentions_ordinary_software():
    readme = (
        f"|`{sha1('evil')}` | colorui.dll | Win64/NukeSped.KV | Side-loaded by the legitimate "
        f"colorcpl.exe.\n|`{sha1('not listed')}` | a.sys | Win64/VulnDriver.A | Driver\n"
    )
    assert tool.read_eset(eset_folder("nukesped", "evil", readme=readme)).hashes


def test_eset_folders_need_a_description_and_use_the_one_above():
    files = eset_folder("stantinko/cryptominer", "a")
    readme = files.pop("stantinko/cryptominer/README.adoc")
    assert not tool.read_eset(files | {"README.adoc": "the one of the whole repository"}).hashes
    found = tool.read_eset(files | {"stantinko/README.adoc": readme})
    assert found.hashes == {sha("a"): "Stantinko Cryptominer"}


def test_eset_lines_that_are_no_sha256_are_ignored():
    files = eset_folder("mozi", "a")
    files["mozi/samples.sha256"] += f"{sha1('b')}\nunknown\n{sha('c')[:63]}\n"
    assert list(tool.read_eset(files).hashes) == [sha("a")]


@pytest.mark.parametrize(
    "folder, name",
    [
        ("evasive_panda", "Evasive Panda"),
        ("GhostRedirector", "GhostRedirector"),
        ("UAC-0099/MATCHBOIL", "UAC-0099 MATCHBOIL"),
        ("quarterly_reports/2020_Q2", "Malware from ESET report 2020 Q2"),
    ],
)
def test_names_from_folders(folder, name):
    assert tool.title(folder) == name


def test_talos_entries_need_a_description_of_malware():
    entries = [
        indicator(sha("good"), "Overlord RAT"),
        indicator(sha("unnamed"), None),
        indicator(sha("number"), "#12"),
        indicator(sha("rmm"), "ScreenConnect installer"),
        indicator(sha("scanner"), "FScan"),
        indicator(sha("context"), "Dropper", to_ids="False"),
        indicator(sha("good") + "' OR file:name = 'x", "Two things"),
        {"type": "report", "name": "Report"},
        "nonsense",
    ]
    found = tool.read_talos({"a.json": stix(*entries), "a.txt": sha("txt"), "b.json": "[1]"})
    assert found.hashes == {sha("good"): "Overlord RAT"}
    assert found.skipped == {
        "no description": 2, "may be ordinary software": 2, "not meant for detection": 1,
        "file in another layout": 1,
    }


def test_a_source_without_hashes_stops(publish):
    with pytest.raises(SystemExit, match="No hashes were found in Cisco Talos"):
        publish(sources(talos={"a.json": stix()}))


def test_an_archive_that_unpacks_too_large_stops(publish, monkeypatch):
    monkeypatch.setattr(tool, "MAX_UNPACKED", 1000)
    with pytest.raises(SystemExit, match="larger than expected"):
        publish(sources(eset_folder("turla", *"abcdefghijklmnop")))


# ------------------------------------------------------------------ downloads


def test_rules_must_match_the_published_checksum(publish):
    downloads = sources()
    downloads[tool.RELEASE_FILE] = release_answer(b"another file")
    with pytest.raises(SystemExit, match="checksum does not match"):
        publish(downloads)


def test_missing_checksum_is_pointed_out(publish, capsys):
    downloads = sources()
    del downloads[tool.RELEASE_FILE]
    publish(downloads, check=True)
    assert "CHECKSUM NOT CHECKED" in capsys.readouterr().out


@pytest.mark.parametrize("raw", [b"<html>", b"{}", b'{"tag_name": "../x", "assets": []}'])
def test_unexpected_release_answer_stops(raw):
    with pytest.raises(SystemExit, match="not as expected"):
        tool.release_details(raw)


def test_fetch_uses_fixed_addresses_only(monkeypatch):
    files = sources()
    served = {
        tool.RELEASE_API: files[tool.RELEASE_FILE],
        tool.RULES_URL.format(tag="20261213"): files[tool.RULES_FILE],
        ESET.url: files[ESET.file],
        TALOS.url: files[TALOS.file],
    }
    monkeypatch.setattr(tool, "_open", lambda url: io.BytesIO(served[url]))
    assert tool.fetch() == files


def test_a_large_download_stops(monkeypatch):
    monkeypatch.setattr(tool, "MAX_DOWNLOAD", 10)
    monkeypatch.setattr(tool, "_open", lambda url: io.BytesIO(bytes(11)))
    with pytest.raises(SystemExit, match="larger than expected"):
        tool.get(ESET.url)


@pytest.mark.parametrize(
    "url",
    ["http://github.com/x", "https://example.org/x", "https://github.com.example.org/x",
     "https://github.com:8443/x", "file:///C:/x"],
)
def test_other_addresses_are_refused_also_as_redirects(url):
    with pytest.raises(SystemExit, match="Refused"):
        tool.get(url)
    request = tool.urllib.request.Request(ESET.url)
    with pytest.raises(SystemExit, match="Refused"):
        tool._Redirects().redirect_request(request, None, 302, "Found", {}, url)


def test_requests_carry_no_personal_data(monkeypatch):
    seen = []

    class Opener:
        def open(self, request, timeout):
            seen.append(request)
            return io.BytesIO(b"x")

    monkeypatch.setattr(tool.urllib.request, "build_opener", lambda *_: Opener())
    tool.get(ESET.url)
    assert seen[0].header_items() == [("User-agent", "ClearScan")]


# ------------------------------------------------------------------ the command line


@pytest.fixture
def command(tmp_path, monkeypatch):
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    for name, raw in sources().items():
        (downloads / name).write_bytes(raw)
    number = tmp_path / "lists_number.txt"
    number.write_text(f"{FIRST}\n", "ascii")
    monkeypatch.setattr(tool, "RELEASE", tmp_path / "release")
    monkeypatch.setattr(tool, "SHIPPED_NUMBER", number)
    monkeypatch.setattr(tool, "PRIVATE", tmp_path / "no.key")
    monkeypatch.setattr(tool.updater, "public_key", KEY.public_key)
    monkeypatch.setattr(tool, "_open", lambda url: pytest.fail(f"network used: {url}"))

    class Clock:
        now = staticmethod(lambda zone: DAY.astimezone(zone))

    monkeypatch.setattr(tool, "datetime", Clock)
    return downloads


def test_command_line_from_a_folder(command, monkeypatch, capsys):
    tool.main(["--check", "--from", str(command)])
    assert not tool.RELEASE.exists()
    with pytest.raises(SystemExit, match="signing key is missing"):
        tool.main(["--from", str(command)])
    monkeypatch.setattr(tool, "load_private", lambda: KEY)
    tool.main(["--from", str(command)])
    assert manifest(tool.RELEASE)["number"] == FIRST + 1  # above the number built into ClearScan
    assert "Commit and push" in capsys.readouterr().out


def test_help_can_be_shown(capsys):
    with pytest.raises(SystemExit) as stopped:
        tool.main(["--help"])
    assert stopped.value.code == 0 and "over 20% of" in " ".join(capsys.readouterr().out.split())


def test_a_missing_download_is_named(command):
    (command / TALOS.file).unlink()
    with pytest.raises(SystemExit, match="IOCs-main.zip is not in"):
        tool.main(["--check", "--from", str(command)])
