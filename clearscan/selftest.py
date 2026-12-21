"""ClearScan.exe --selftest report.txt: checks that a build works, without opening a window.

Runs detection, quarantine, restore and delete on harmless files in a temporary folder.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import traceback
from pathlib import Path


def secure_connections() -> bool:
    """Without going online. Fails if the build contains the wrong OpenSSL."""
    import ssl

    return ssl.create_default_context().cert_store_stats()["x509_ca"] > 0


def run(report: Path) -> int:
    lines: list[str] = []

    def check(label: str, passed: bool) -> None:
        lines.append(f"{'PASS' if passed else 'FAIL'}  {label}")

    try:
        with tempfile.TemporaryDirectory(prefix="clearscan-selftest-") as temp:
            os.environ["CLEARSCAN_DATA"] = str(Path(temp) / "state")
            from . import cleanup, drives, inventory, lists, paths, signatures, testfiles, updater
            from .app import Engine

            engine = Engine()
            try:
                lines.append(f"Python {sys.version.split()[0]}, frozen={hasattr(sys, '_MEIPASS')}")
                lines.append(f"{engine.hashes.count()} hashes, {engine.rules.count} rules")
                check("community rules are loaded",
                      engine.rules.community_count > 1000 and not engine.rules.problems)
                check("updates are signed with a known key", updater.public_key() is not None)
                check("secure connections are possible", secure_connections())
                check("pictures are included",
                      (paths.resource_dir() / "data" / "tick.png").is_file())
                eicar = testfiles.eicar()
                digest = hashlib.sha256(eicar).hexdigest()
                found = engine.detector.judge("eicar.txt", digest, len(eicar), eicar)
                check("EICAR caught by hash and by rule", bool(found) and "Rule" in found.matched
                      and "Hash" in found.matched)

                folder = Path(temp) / "files"
                folder.mkdir()
                samples = {n: v for n, v in testfiles.FILES.items() if v[0] != eicar}
                for name, (data, _) in samples.items():
                    (folder / name).write_bytes(data)
                job = engine.new_scan("Self-test", [str(folder)])
                job.start()
                check("scan finishes", job.wait(60) and not job.progress().error)
                threats = job.take_threats()
                check("exactly the bad samples are reported",
                      {t.name for t in threats} == {n for n, (_, bad) in samples.items() if bad})

                first, rest = threats[:1], threats[1:]
                check("threat inside a zip is found", any(t.inside for t in threats))
                program = signatures.check(sys.executable).status
                check("signature check works", program in ("valid", "unsigned", "invalid")
                      or not paths.IS_WINDOWS)
                check("startup and running programs are listed",
                      bool(inventory.running_programs()) or not paths.IS_WINDOWS)
                # A list of nothing would mean that looking does not work in this build.
                own = cleanup.find([sys.executable]).get(sys.executable)
                check("running programs are matched to their files",
                      bool(own and own.programs) or not paths.IS_WINDOWS)
                check("the built-in lists have a number", lists.shipped_number() > 2026000000)
                check("external drives can be recognised",
                      not paths.IS_WINDOWS or drives.can_look())
                check("quarantine", not engine.quarantine(first).failed
                      and not os.path.exists(first[0].path))
                check("restore", not engine.restore(engine.vault.items(), True).failed
                      and os.path.exists(first[0].path))
                check("delete", not engine.delete(rest).failed
                      and not any(os.path.exists(t.path) for t in rest))
                again = engine.new_scan("Self-test", [str(folder)])
                again.start()
                again.wait(60)
                check("excluded file is ignored", again.progress().threats == 0
                      and again.progress().ignored == 1)
                check("history log written", len(engine.history.tail()) >= 6)
            finally:
                engine.close()
    except Exception:  # noqa: BLE001 - the report is the only output there is
        lines.append("FAIL  " + traceback.format_exc())
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return int(any(line.startswith("FAIL") for line in lines))
