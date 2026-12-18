"""Tests for the community rules and rule loading. Harmless data only, nothing real is scanned.

Texts that a rule looks for are put together at run time, so that this file does not match.
"""

from __future__ import annotations

import gzip
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest
import yara

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from clearscan import rules as rules_module  # noqa: E402
from clearscan.rules import COMMUNITY_FILE, RuleHit, RuleSet, clean  # noqa: E402
from tools import update_community_rules as tool  # noqa: E402

SHIPPED = ROOT / "data" / "rules"
# Five function names from a proxy script; together they match VOLEXITY_Hacktool_Py_Pysoxy.
PROXY_WORDS = ["proxy_" + "loop", "connect_" + "to_dst", "request_" + "client",
               "subnegotiation_" + "client", "bind_" + "port"]
PROXY_TEXT = "\n".join(PROXY_WORDS).encode()


@pytest.fixture(scope="module")
def shipped():
    return RuleSet(SHIPPED)


@pytest.fixture
def small(tmp_path):
    """A folder with the starter rules and a tiny community file."""

    def make(community: bytes | str | None, name="rules") -> Path:
        folder = tmp_path / name
        folder.mkdir()
        shutil.copy(SHIPPED / "starter.yar", folder)
        if isinstance(community, str):
            community = gzip.compress(community.encode(), mtime=0)
        if community is not None:
            (folder / COMMUNITY_FILE).write_bytes(community)
        return folder

    return make


def rule(name="TEST_Rule", meta='score = 75', condition="true"):
    return f'rule {name} {{ meta: rule_set = "TEST" {meta} condition: {condition} }}\n'


def minimal_exe(signature_block: int = 0) -> bytes:
    """Headers of a 32-bit program without any code. It cannot run."""
    dos = b"MZ" + bytes(58) + (64).to_bytes(4, "little")
    coff = b"PE\0\0" + bytes.fromhex("4c01 0000 00000000 00000000 00000000 e000 0201")
    optional = bytearray(224)
    optional[0:2] = b"\x0b\x01"
    optional[92:96] = (16).to_bytes(4, "little")  # number of data directories
    optional[96 + 4 * 8 : 96 + 4 * 8 + 8] = (512).to_bytes(4, "little") + signature_block.to_bytes(
        4, "little"
    )
    return (dos + coff + bytes(optional)).ljust(2048, b"\0")


# ------------------------------------------------------------- the shipped file


def test_shipped_rules_load(shipped):
    assert shipped.problems == []
    assert shipped.community_count > 4000
    assert shipped.count > shipped.community_count


def test_community_rule_detects(shipped):
    (hit,) = shipped.match(PROXY_TEXT, "C:\\x\\notes.txt")
    assert hit.rule == "VOLEXITY_Hacktool_Py_Pysoxy"
    assert (hit.source, hit.severity, hit.unless_signed) == ("community", "High", False)
    assert hit.title.startswith("Hacking tool: ") and "SOCKS5 proxy" in hit.description


def test_every_community_hit_reads_well(shipped):
    for r in shipped._community:
        hit = RuleSet._community_hit(SimpleNamespace(rule=r.identifier, meta=r.meta))
        for text, limit in ((hit.title, 100), (hit.description, 330)):
            assert text.isprintable() and text == text.strip() and 8 < len(text) <= limit
            assert "<" not in text and "  " not in text
        assert hit.severity in ("High", "Medium")


def test_no_readable_community_rules_in_the_project():
    # As plain text they could set off the antivirus on the user's computer.
    assert [p.name for p in SHIPPED.glob("*.yar")] == ["starter.yar"]


def test_shipped_rules_respect_the_filters():
    text = gzip.decompress((SHIPPED / COMMUNITY_FILE).read_bytes()).decode()
    names = set(re.findall(r"^rule (\w+)", text, re.M))
    assert not names & tool.FALSE_ALARMS.keys()
    # Every shipped rule has a licence: its repository's, or one stated in the rule itself.
    for block in text.split(" * YARA Rule Set\n")[1:]:
        header, body = block.split("*/", 1)
        if "NO LICENSE SET" in header:
            own = re.findall(r'^\t\t(?:malpedia_)?license = ".+"$', body, re.M)
            assert len(own) == len(re.findall(r"^(?:private )?rule ", body, re.M))
    assert min(int(s) for s in re.findall(r"^\t\tscore = (\d+)$", text, re.M)) >= tool.MIN_SCORE
    record = (SHIPPED / "COMMUNITY.md").read_text(encoding="utf-8")
    assert f"Rules: {len(names)} shipped" in record


def test_matching_from_several_threads(shipped):
    def check(number):
        bad = number % 2 == 0
        hits = shipped.match(PROXY_TEXT if bad else b"shopping list", f"C:\\x\\{number}.txt")
        return bool(hits) == bad

    with ThreadPoolExecutor(8) as pool:
        assert all(pool.map(check, range(200)))


# --------------------------------------------------------------------- loading


def test_community_file_is_optional(small):
    loaded = RuleSet(small(None))
    assert loaded.community_count == 0 and loaded.problems == []


@pytest.mark.parametrize(
    "broken",
    [b"not gzip", gzip.compress(rule().encode())[:-9], gzip.compress(b"\xff\xfe"), "rule {"],
    ids=["not gzip", "cut off", "not text", "bad rule"],
)
def test_broken_community_file_is_reported(small, broken):
    loaded = RuleSet(small(broken))
    assert len(loaded.problems) == 1 and COMMUNITY_FILE in loaded.problems[0]
    assert loaded.match(b"x", "C:\\x\\a.pdf.exe")[0].source == "starter"


def test_community_file_cannot_include_others(small):
    assert len(RuleSet(small('include "starter.yar"\n' + rule())).problems) == 1


def test_community_file_in_the_custom_folder_is_not_used(small):
    loaded = RuleSet(small(None, "first"), small(rule(), "second"))
    assert loaded.community_count == 0


def test_downloaded_community_file_is_used_instead(small):
    folder, newer = small(rule("TEST_Old")), gzip.compress(rule("TEST_New").encode())
    built_in, loaded = RuleSet(folder), RuleSet(folder, community=newer)
    assert [h.rule for h in loaded.match(b"x", "a")] == ["TEST_New"]
    assert loaded.uses_given and loaded.problems == []
    assert not built_in.uses_given
    assert loaded.version != built_in.version
    assert RuleSet(small(None, "bare")).community_count == 0


@pytest.mark.parametrize(
    "broken",
    [b"", b"not gzip", gzip.compress(rule().encode())[:-9], gzip.compress(b"rule {"),
     gzip.compress(rule().encode() + b"\n" * 100_000)],
    ids=["empty", "not gzip", "cut off", "bad rule", "bomb"],
)
def test_broken_download_falls_back_to_the_built_in_rules(small, monkeypatch, broken):
    monkeypatch.setattr(rules_module, "MAX_COMMUNITY", 50_000)
    folder = small(rule("TEST_Old"))
    loaded = RuleSet(folder, community=broken)
    assert [h.rule for h in loaded.match(b"x", "a")] == ["TEST_Old"]
    assert not loaded.uses_given
    assert len(loaded.problems) == 1 and "downloaded rules" in loaded.problems[0]
    assert loaded.version == RuleSet(folder).version


def test_version_follows_the_rules(small, tmp_path):
    custom = tmp_path / "custom"
    custom.mkdir()
    folder = small(rule())
    first = RuleSet(folder, custom).version
    assert RuleSet(folder, custom).version == first and 8 <= len(first) <= 64
    (custom / "mine.yar").write_text("rule A { condition: false }", "utf-8")
    second = RuleSet(folder, custom).version
    (custom / "mine.yar").write_text("rule B { condition: false }", "utf-8")
    third = RuleSet(folder, custom).version
    (folder / COMMUNITY_FILE).write_bytes(gzip.compress(rule("TEST_Other").encode(), mtime=0))
    assert len({first, second, third, RuleSet(folder, custom).version}) == 4


# ------------------------------------------------------------------------ hits


def test_extension_has_a_dot_only_for_community_rules(small, tmp_path):
    custom = tmp_path / "custom"
    custom.mkdir()
    (custom / "c.yar").write_text('rule Mine { condition: extension == "abc" }', "utf-8")
    condition = 'extension == ".abc" and filename == "a.ABC" and filepath contains "x"'
    loaded = RuleSet(small(rule(condition=condition)), custom)
    hits = loaded.match(b"x", str(Path("x", "a.ABC")))
    assert {(h.rule, h.source) for h in hits} == {("TEST_Rule", "community"), ("Mine", "custom")}


@pytest.mark.parametrize(("score", "severity"), [(100, "High"), (75, "High"), (74, "Medium")])
def test_severity_follows_the_score(small, score, severity):
    (hit,) = RuleSet(small(rule(meta=f"score = {score}"))).match(b"x", "a")
    assert hit.severity == severity and hit.description and "Rule" in hit.title


def test_text_from_rules_is_cleaned(small):
    meta = r'description = "<b>Bad\x00\x1b[31m thing</b>\n\xe2\x80\xae ok" author = "A B (@ab, a@b.example)" score = "x"'
    (hit,) = RuleSet(small(rule(meta=meta))).match(b"x", "a")
    assert hit.description.isprintable() and "<" not in hit.description
    assert "\u202e" not in hit.description and "@" not in hit.description
    assert hit.severity == "Medium"
    assert len(clean("long " * 500, 100)) <= 100


def test_failed_community_check_is_not_mistaken_for_a_clean_file(small):
    loaded = RuleSet(small(rule()))

    def fail(**_):
        raise yara.TimeoutError("too slow")

    loaded._community = SimpleNamespace(match=fail)
    with pytest.raises(yara.Error):
        loaded.match(b"x", "a.txt")
    assert [h.source for h in loaded.match(b"x", "a.pdf.exe")] == ["starter"]


def test_rule_hit_defaults():
    hit = RuleHit("r", "t", "d", "High")
    assert hit.source == "starter" and hit.unless_signed is False
    with pytest.raises(FrozenInstanceError):
        hit.rule = "x"


# ------------------------------------------------------ signed and unsigned files


@pytest.mark.parametrize("signature_block", [0, 1024])
def test_signature_block_does_not_hide_a_program(shipped, signature_block):
    data = minimal_exe(signature_block)
    hits = {h.rule: h for h in shipped.match(data, "C:\\x\\svchost.exe")}
    assert hits["Fake_Windows_Program"].unless_signed
    inside = str(Path(rules_module.paths.windows_dir() or "/usr", "system32", "svchost.exe"))
    assert "Fake_Windows_Program" not in {h.rule for h in shipped.match(data, inside)}


def test_rules_that_depend_on_the_signature():
    text = (SHIPPED / "starter.yar").read_text(encoding="utf-8")
    marked = {
        re.match(r"rule (\w+)", part).group(1)
        for part in re.split(r"(?=^rule )", text, flags=re.M)[1:]
        if "unless_signed = true" in part
    }
    using = {
        re.match(r"rule (\w+)", part).group(1)
        for part in re.split(r"(?=^rule )", text, flags=re.M)[1:]
        if "IsProgram" in part
    }
    assert marked == using and len(marked) == 6


# ------------------------------------------------------------- the update script


def package(*repositories: tuple[str, str, str]) -> str:
    text = 'import "pe"\n\n'
    for name, licence, body in repositories:
        text += (f"/*\n * YARA Rule Set\n * Repository Name: {name}\n * Repository: https://x.test\n"
                 f" * LICENSE\n * \n * {licence}\n */\n{body}")
    return text


def forge_rule(name, *meta, condition="true", kind=""):
    lines = "".join(f"\t\t{m}\n" for m in ("score = 75", *meta))
    return f"{kind}rule {name} : FILE\n{{\n\tmeta:\n{lines}\n\tcondition:\n\t\t{condition}\n}}\n"


def test_tool_filters_rules(monkeypatch):
    monkeypatch.setattr(tool, "FALSE_ALARMS", {"GOOD_Noisy": "test"})
    text = package(
        ("Good", "MIT License", forge_rule("GOOD_Keep")
         + forge_rule("GOOD_Noisy")
         + forge_rule("GOOD_Needs", condition="GOOD_Noisy")
         + forge_rule("GOOD_Strict", 'license = "Non-commercial use only"')
         + forge_rule("GOOD_Broken", condition="no_such_thing")
         + forge_rule("GOOD_Low").replace("score = 75", "score = 50")
         + forge_rule("GOOD_Helper", kind="private ")),
        ("Bare", "NO LICENSE SET", forge_rule("BARE_No")
         + forge_rule("BARE_Yes", 'malpedia_license = "CC BY-SA 4.0"')),
    )
    imports, repositories = tool.parse(text)
    keep, dropped = tool.select(imports, repositories)
    assert keep == {"GOOD_Keep", "BARE_Yes"}
    assert dropped == {
        "licence": ["GOOD_Strict", "BARE_No"],
        "score": ["GOOD_Low"],
        "false alarm": ["GOOD_Noisy"],
        "needs a rule that was left out": ["GOOD_Needs"],
        "does not compile": ["GOOD_Broken"],
        "unused helper": ["GOOD_Helper"],
    }
    result = tool.render(imports, repositories, keep)
    assert "MIT License" in result and 'rule_set = "GOOD"' in result
    yara.compile(source=result)


AUTORUN = b'Sub Document_Open()\r\n  x = Shell("cmd.exe /c echo harmless", 0)\r\nEnd Sub\r\n'
SCRAMBLED = b'Sub AutoOpen()\r\n  Shell StrReverse("exe.daeton")\r\nEnd Sub\r\n'


@pytest.mark.parametrize("source, rule_name", [
    (AUTORUN, "Office_Macro_Source_Autorun"),
    (SCRAMBLED, "Office_Macro_Source_Scrambled"),
    (b'Sub Workbook_Open()\r\n  MsgBox "Welcome"\r\nEnd Sub\r\n', None),
    (b'Sub Report()\r\n  x = Shell("cmd.exe /c dir", 0)\r\nEnd Sub\r\n', None),
])
def test_macro_source(shipped, source, rule_name):
    found = [h.rule for h in shipped.match(source, "C:\\x\\report.doc (macros)")]
    assert found == ([rule_name] if rule_name else [])
    assert not shipped.match(source, "C:\\x\\macro.txt")  # only macros that ClearScan unpacked
