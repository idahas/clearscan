"""Puts the parts together. The interface talks to this class only."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from . import __version__, inventory, paths, testfiles
from .cache import ScanCache
from .hashdb import HashDatabase, download_recent, read_feed_file
from .history import History
from .quarantine import Vault, VaultItem, delete_permanently
from .rules import RuleSet
from .scanner import Detector, Progress, ScanJob, Threat
from .whitelist import Whitelist, read_json, write_json

UPDATE_EVERY = timedelta(hours=24)


@dataclass(frozen=True)
class Outcome:
    """Result of acting on several files: which worked, and why the others did not."""

    done: list
    failed: list[tuple[str, str]]  # (file name, reason)


class Engine:
    def __init__(self) -> None:
        self.data = paths.data_dir()
        shipped = paths.resource_dir() / "data"
        custom_rules = self.data / "rules"
        custom_rules.mkdir(exist_ok=True)
        self.hashes = HashDatabase(self.data / "hashes.db", shipped / "starter_hashes.csv")
        self.rules = RuleSet(shipped / "rules", custom_rules)
        self.whitelist = Whitelist(self.data / "whitelist.json")
        self.vault = Vault(self.data / "quarantine")
        self.history = History(self.data / "scan_history.log")
        self.cache = ScanCache(self.data / "checked_files.db")
        self.detector = Detector(self.hashes, self.rules, self.whitelist, self.cache)
        self._settings_lock = threading.Lock()
        self._settings_file = self.data / "settings.json"
        self.settings = read_json(self._settings_file)
        self._lists_changed()
        for problem in self.rules.problems:
            self.history.write("RULE SKIPPED", problem)
        # Shown to the user once, at start.
        self.problems = [p for p in (self.hashes.problem, self.vault.problem) if p]
        for problem in self.problems:
            self.history.write("DAMAGED FILE", problem)

    def close(self) -> None:
        self.cache.close()
        self.hashes.close()

    def _lists_changed(self) -> None:
        # The list only grows, so its length and last update tell two versions of it apart.
        parts = (__version__, self.rules.version, self.hashes.count(), self.settings.get("last_update"))
        self.detector.lists_changed("/".join(map(str, parts)))

    def save_setting(self, name: str, value: object) -> None:
        with self._settings_lock:
            self.settings[name] = value
            try:
                write_json(self._settings_file, self.settings)
            except OSError as exc:  # it still counts until ClearScan closes
                self.history.write("NOT SAVED", f"{name}: {exc.strerror or exc}")

    # ------------------------------------------------------------------ scans

    def new_scan(self, label: str, targets: list[str], afresh: bool = False) -> ScanJob:
        """afresh: check every file, also those that were found clean before."""
        self.history.write("SCAN STARTED", f"{label}: {', '.join(targets)}")
        detector = Detector(self.hashes, self.rules, self.whitelist) if afresh else self.detector
        return ScanJob(detector, targets)

    def new_startup_scan(self, label: str) -> ScanJob:
        """Check the programs that start with Windows and the ones running now."""
        origins: dict[str, str] = {}
        files: dict[str, str] = {}
        for item in (*inventory.startup_items(), *inventory.running_programs()):
            key = paths.norm(item.path)
            files.setdefault(key, item.path)
            if item.where not in origins.setdefault(key, item.where):
                origins[key] += f", {item.where}"
        self.history.write("SCAN STARTED", f"{label}: {len(files)} programs")
        return ScanJob(self.detector, list(files.values()), origins=origins)

    def check_new_file(self, path: str) -> Threat | None:
        """Check one file that just arrived. Called from the folder watcher's thread."""
        try:
            _, threat = self.detector.examine(path)
        except OSError:
            return None  # gone again, or held by another program; the next scan will see it
        if threat:
            self._log_threat(threat)
        return threat

    def _log_threat(self, t: Threat) -> None:
        place = f"{t.path} > {t.inside}" if t.inside else t.path
        self.history.write("THREAT FOUND", f"{place} | {t.title} | {t.matched} | {t.sha256}")

    def record_scan(self, label: str, result: Progress, threats: list[Threat]) -> None:
        for t in threats:
            self._log_threat(t)
        detail = (
            f"{label}: {result.checked} checked ({result.unchanged} unchanged since last time), "
            f"{len(threats)} threats, {result.skipped} skipped, {result.ignored} excluded, "
            f"{result.seconds:.0f} s"
        )
        if result.error:
            detail += f" | problem: {result.error}"
        self.history.write("SCAN STOPPED" if result.cancelled else "SCAN FINISHED", detail)
        self.save_setting(
            "last_scan",
            {
                "when": datetime.now().isoformat(timespec="seconds"),
                "label": label,
                "scanned": result.checked,
                "threats": len(threats),
                "complete": not result.cancelled and not result.error,
            },
        )

    # ---------------------------------------------------------------- actions

    def _each(self, event: str, things: list, name, action) -> Outcome:
        done, failed = [], []
        for thing in things:
            try:
                detail = action(thing)
            except Exception as exc:  # noqa: BLE001 - one odd file must not stop the others
                failed.append((name(thing), str(exc)))
                self.history.write("ACTION FAILED", f"{event}: {name(thing)} | {exc}")
            else:
                done.append(thing)
                self.history.write(event, detail)
        return Outcome(done, failed)

    def quarantine(self, threats: list[Threat]) -> Outcome:
        def act(t: Threat) -> str:
            self.vault.add(t.path, t.sha256, t.title)
            return f"{t.path} | {t.title}"

        return self._each("QUARANTINED", threats, lambda t: t.name, act)

    def delete(self, threats: list[Threat]) -> Outcome:
        def act(t: Threat) -> str:
            delete_permanently(t.path, t.sha256)
            return f"{t.path} | {t.title}"

        return self._each("DELETED", threats, lambda t: t.name, act)

    def restore(self, items: list[VaultItem], ignore_from_now_on: bool) -> Outcome:
        def act(i: VaultItem) -> str:
            where = self.vault.restore(i)
            if ignore_from_now_on:
                self.ignore(i.sha256, Path(i.original_path).name)
            return f"{i.original_path} -> {where}"

        return self._each("RESTORED", items, lambda i: Path(i.original_path).name, act)

    def delete_from_vault(self, items: list[VaultItem]) -> Outcome:
        def act(i: VaultItem) -> str:
            self.vault.delete(i)
            return f"{i.original_path} (from quarantine) | {i.threat}"

        return self._each("DELETED", items, lambda i: Path(i.original_path).name, act)

    def ignore(self, sha256: str, label: str) -> None:
        """Ignore these exact contents. If the file changes later, it is checked again."""
        self.whitelist.add("hash", sha256, label)
        self.history.write("EXCLUDED", f"{label} | {sha256}")

    # ---------------------------------------------------------------- updates

    def update_is_due(self) -> bool:
        if not self.settings.get("auth_key") or not self.settings.get("auto_update", True):
            return False
        try:
            last = datetime.fromisoformat(self.settings["last_download"])
        except (KeyError, TypeError, ValueError):
            return True
        return not timedelta(0) <= datetime.now() - last < UPDATE_EVERY

    def update_online(self, auth_key: str) -> int:
        entries = download_recent(auth_key)
        added = self.hashes.add(entries, "MalwareBazaar")
        self.save_setting("auth_key", auth_key.strip())
        self.save_setting("last_download", datetime.now().isoformat(timespec="seconds"))
        self._updated(f"MalwareBazaar: {len(entries)} received, {added} new")
        return added

    def import_hashes(self, file: Path) -> int:
        entries = read_feed_file(file)
        added = self.hashes.add(entries, file.name)
        self._updated(f"{file}: {len(entries)} read, {added} new")
        return added

    def _updated(self, detail: str) -> None:
        self.save_setting("last_update", datetime.now().isoformat(timespec="seconds"))
        self._lists_changed()
        self.history.write("HASHES UPDATED", detail)

    def create_test_files(self) -> tuple[Path, list[str]]:
        folder, failed = testfiles.create(paths.known_folder("Downloads"))
        self.history.write("TEST FILES", str(folder))
        return folder, failed
