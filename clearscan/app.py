"""Puts the parts together. The interface talks to this class only."""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from . import __version__, cleanup, inventory, lists, paths, testfiles
from .cache import ScanCache
from .cleanup import Program, Startup, Traces
from .hashdb import HashDatabase, download_recent, read_feed_file
from .history import History
from .quarantine import (
    ActionError,
    Vault,
    VaultItem,
    check_removable,
    check_unchanged,
    delete_permanently,
)
from .rules import RuleSet
from .scanner import Detector, Progress, ScanJob, Threat
from .whitelist import Whitelist, read_json, write_json

UPDATE_EVERY = timedelta(hours=24)
RULES_TOO_NEW = "The newest lists need a newer version of ClearScan. The ones you have stay in use."
OWN_LIST = "ClearScan"  # source of the hashes that are published with ClearScan


@dataclass(frozen=True)
class Outcome:
    """Result of acting on several files: which worked, and why the others did not."""

    done: list
    failed: list[tuple[str, str]]  # (file name, reason)
    # The file itself was dealt with, but something that belongs to it was not.
    leftovers: list[tuple[str, str]] = field(default_factory=list)


def was_removed(path: str) -> bool:
    """Whether the file is gone, and not just the drive it was on."""
    file = paths.io_path(path)
    return os.path.exists(os.path.dirname(file)) and not os.path.lexists(file)


@dataclass(frozen=True)
class Plan:
    """What else to clean up, as the user decided."""

    stop: tuple[Program, ...] = ()
    remove: tuple[Startup, ...] = ()


class Engine:
    def __init__(self) -> None:
        self.data = paths.data_dir()
        shipped = paths.resource_dir() / "data"
        custom_rules = self.data / "rules"
        custom_rules.mkdir(exist_ok=True)
        self.hashes = HashDatabase(self.data / "hashes.db", shipped / "starter_hashes.csv")
        self._rule_folders = (shipped / "rules", custom_rules)
        self._lists_folder = self.data / "lists"
        self._lists_lock = threading.Lock()
        self.lists = lists.installed(self._lists_folder)
        self.rules = self._load_rules(self.lists)
        self.whitelist = Whitelist(self.data / "whitelist.json")
        self.vault = Vault(self.data / "quarantine")
        self.history = History(self.data / "scan_history.log")
        self.cache = ScanCache(self.data / "checked_files.db")
        self.detector = Detector(self.hashes, self.rules, self.whitelist, self.cache)
        self._settings_lock = threading.Lock()
        self._settings_file = self.data / "settings.json"
        self.settings = read_json(self._settings_file)
        self._load_missing_hashes()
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
        # Together, these tell any two versions of the lists apart.
        parts = (
            __version__,
            self.rules.version,
            self.hashes.count(),
            self.settings.get("last_update"),
            self.lists.number if self.lists else 0,
        )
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
        return ScanJob(detector, targets, own_file=self.own_file)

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
        return ScanJob(self.detector, list(files.values()), origins=origins, own_file=self.own_file)

    # Written by ClearScan, never started, and some name malware: they would be false alarms.
    _OWN_NAMES = (
        "hashes.db", "checked_files.db", "scan_history.log", "settings.json", "whitelist.json",
    )

    def own_file(self, path: str) -> bool:
        """Whether this is one of ClearScan's own data files, exactly as ClearScan made it. Anything
        else in ClearScan_Data, such as a file someone put there, is checked like any file."""
        here, data = Path(paths.norm(path)), Path(paths.norm(self.data))
        if here.parent == data:
            name = here.name
            for own in self._OWN_NAMES:
                if name == own or name in (f"{own}-wal", f"{own}-shm", f"{own}-journal"):
                    return True
            return False
        if here.parent == data / "quarantine":  # about a quarantined file, next to it
            return here.suffix in (".json", ".startup") and here.with_suffix(".vault").exists()
        if here.parent == data / "rules":  # the user's own rules
            return here.suffix in (".yar", ".yara")
        if here.parent == data / "lists" and (current := self.lists):
            for part in (current.hashes, current.rules):
                if here.name == part.file.lower():
                    return lists.matches(Path(path), part)  # changed lists are checked
        return False

    def check_new_file(self, path: str) -> Threat | None:
        """Check one file that just arrived. Called from the folder watcher's thread."""
        if self.own_file(path) or self.whitelist.ignores_path(path):
            return None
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

    def traces(self, threats: list[Threat]) -> dict[str, Traces]:
        """Running programs and startup entries that belong to these files. Only looks."""
        return cleanup.find([t.path for t in threats])

    def _stop(
        self, threats: list[Threat], traces: dict[str, Traces], plan: Plan, for_good: bool
    ) -> tuple[set[str], dict[str, str]]:
        """All of them before any file is touched, because malware likes to start itself again.
        Returns the files whose programs were stopped, and why others could not be."""
        stopped: set[str] = set()
        problems: dict[str, str] = {}
        for t in threats:
            programs = [p for p in traces.get(t.path, Traces()).programs if p in plan.stop]
            try:
                if programs:  # if the file has to stay, stopping it would be for nothing
                    check_removable(t.path, for_good)
                    check_unchanged(t.path, t.sha256)
                for program in programs:
                    cleanup.stop(program)
                    stopped.add(t.path)
                    self.history.write("STOPPED", f"{program.path} (process {program.pid})")
            except ActionError as exc:
                problems[t.path] = str(exc)
        return stopped, problems

    def _remove_startup(
        self,
        gone: set[str],
        traces: dict[str, Traces],
        plan: Plan,
        save: Callable[[list[str], dict], None],
    ) -> list[tuple[str, str]]:
        """Remove the entries of the files that are gone. save() gets those files and the record
        that puts the entry back."""
        failed = []
        for entry in dict.fromkeys(plan.remove):
            files = [path for path, found in traces.items() if entry in found.startups]
            done = [path for path in files if path in gone]
            if not done or entry.why_not:
                continue
            try:
                if len(done) < len(files):
                    raise ActionError("It stays, because it also starts a file that is still there.")
                cleanup.remove(entry, lambda record, done=done: save(done, record))
            except (ActionError, OSError) as exc:
                failed.append((os.path.basename(done[0]), f"{entry.where}: {exc}"))
                self.history.write("ACTION FAILED", f"STARTUP REMOVED: {entry.where} | {exc}")
            else:
                self.history.write("STARTUP REMOVED", f"{entry.where} | {entry.command}")
        return failed

    def _clean_up(
        self,
        event: str,
        threats: list[Threat],
        traces: dict[str, Traces],
        plan: Plan,
        act: Callable[[Threat], None],
        save: Callable[[list[str], dict], None],
        for_good: bool,
    ) -> Outcome:
        """Stop the programs, then deal with the files, then remove the startup entries of those
        files that are gone. In this order nothing is lost if a file has to stay."""
        stopped, problems = self._stop(threats, traces, plan, for_good)
        gone: set[str] = set()

        def work(t: Threat) -> str:
            try:
                if t.path in problems:
                    raise ActionError(problems[t.path])
                act(t)
                gone.add(t.path)
            except ActionError as exc:
                if for_good and was_removed(t.path):  # there is nothing left to wait for
                    gone.add(t.path)
                notes = [str(exc)]
                if t.path in stopped:
                    notes.append("The program was stopped.")
                if t.path not in gone and any(
                    entry in plan.remove for entry in traces.get(t.path, Traces()).startups
                ):
                    notes.append("It may still start with Windows.")
                raise ActionError(" ".join(notes)) from exc
            return f"{t.path} | {t.title}"

        outcome = self._each(event, threats, lambda t: t.name, work)
        outcome.leftovers.extend(self._remove_startup(gone, traces, plan, save))
        return outcome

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

    def quarantine(
        self, threats: list[Threat], traces: dict[str, Traces] | None = None, plan: Plan | None = None
    ) -> Outcome:
        """traces and plan: what else to clean up."""
        items: dict[str, VaultItem] = {}

        def act(t: Threat) -> None:
            items[t.path] = self.vault.add(t.path, t.sha256, t.title)

        def save(files: list[str], record: dict) -> None:
            for path in files:
                self.vault.remember_startup(items[path], record)

        return self._clean_up(
            "QUARANTINED", threats, traces or {}, plan or Plan(), act, save, for_good=False
        )

    def delete(
        self, threats: list[Threat], traces: dict[str, Traces] | None = None, plan: Plan | None = None
    ) -> Outcome:
        def act(t: Threat) -> None:
            delete_permanently(t.path, t.sha256)

        def save(files: list[str], record: dict) -> None:
            pass  # without the file there is nothing to put the entry back for

        return self._clean_up(
            "DELETED", threats, traces or {}, plan or Plan(), act, save, for_good=True
        )

    def restore(self, items: list[VaultItem], ignore_from_now_on: bool) -> Outcome:
        leftovers = []

        def act(i: VaultItem) -> str:
            name = Path(i.original_path).name

            def put_back(where: str) -> None:
                for record in self.vault.startup_records(i):
                    try:
                        if paths.norm(where) != paths.norm(i.original_path):
                            raise cleanup.GivenUp(
                                "It no longer starts by itself, because it now has another name."
                            )
                        self.history.write("STARTUP RESTORED", cleanup.put_back(record, where))
                    except ActionError as exc:
                        self.history.write("ACTION FAILED", f"STARTUP RESTORED: {name} | {exc}")
                        if isinstance(exc, cleanup.TryAgain) or (
                            not isinstance(exc, cleanup.GivenUp) and not cleanup.is_admin()
                        ):
                            raise  # the file stays in quarantine, so that it can be tried again
                        leftovers.append((name, str(exc)))

            where = self.vault.restore(i, put_back)
            if ignore_from_now_on:
                self.ignore(i.sha256, name)
            self.vault.forget_startup(i)
            return f"{i.original_path} -> {where}"

        outcome = self._each("RESTORED", items, lambda i: Path(i.original_path).name, act)
        outcome.leftovers.extend(leftovers)
        return outcome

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

    def _load_rules(self, wanted: lists.Lists | None) -> RuleSet:
        try:
            community = lists.read_rules(wanted, self._lists_folder) if wanted else None
        except lists.ListsError:
            community = None  # changed this very moment
        return RuleSet(*self._rule_folders, community=community)

    def _load_missing_hashes(self) -> None:
        """If ClearScan was cut off during an update, or the hash database had to start again."""
        try:
            loaded = self.hashes.count_of(OWN_LIST)
            if not self.lists:
                if loaded:  # The files are damaged or too old. Keep the hashes until new ones come.
                    self.save_setting("last_lists_check", "")
            elif not loaded or self.settings.get("lists_loaded") != self.lists.number:
                self.hashes.replace(lists.read_hashes(self.lists, self._lists_folder), OWN_LIST)
                self.save_setting("lists_loaded", self.lists.number)
        except (lists.ListsError, sqlite3.Error) as exc:  # a full disk must not keep us closed
            self.history.write("UPDATE FAILED", str(exc))

    def lists_are_due(self) -> bool:
        return bool(self.settings.get("auto_update", True)) and self._is_due("last_lists_check")

    def update_lists(self, stop: Callable[[], bool] = lambda: False) -> int | None:
        """Get the newest lists published with ClearScan. Returns how many hashes are new, or
        None if there was nothing newer. Takes a while, so call it in the background."""
        with self._lists_lock:
            try:
                newest = lists.find(self._lists_folder)
                if newest:
                    if self.settings.get("lists_refused") == f"{__version__}/{newest.number}":
                        raise lists.ListsError(RULES_TOO_NEW)
                    lists.download(
                        newest, self._lists_folder, stop, lambda raw: self._try_rules(newest, raw)
                    )
            except (lists.ListsUnreachable, lists.ListsStopped):
                raise  # try again soon
            except lists.ListsError:
                self._lists_checked()  # the same would happen again, after the same download
                raise
            # Perhaps they are here already, but could not be used until now.
            newest = newest or lists.installed(self._lists_folder)
            used = self.lists.number if self.lists else 0
            added = self._use_lists(newest) if newest and newest.number > used else None
            self._lists_checked()
            return added

    def _lists_checked(self) -> None:
        self.save_setting("last_lists_check", datetime.now().isoformat(timespec="seconds"))

    def _try_rules(self, newest: lists.Lists, packed: bytes) -> None:
        """Rules may need a newer YARA than this version of ClearScan has."""
        if not RuleSet(self._rule_folders[0], community=packed).uses_given:
            self.save_setting("lists_refused", f"{__version__}/{newest.number}")
            raise lists.ListsError(RULES_TOO_NEW)

    def _use_lists(self, newest: lists.Lists) -> int:
        rules = self._load_rules(newest)
        added = self.hashes.replace(lists.read_hashes(newest, self._lists_folder), OWN_LIST)
        self.lists = newest
        self.rules = self.detector.rules = rules
        self.save_setting("lists_loaded", newest.number)
        self.save_setting("last_update", datetime.now().isoformat(timespec="seconds"))
        self._lists_changed()
        self.history.write(
            "LISTS UPDATED",
            f"ClearScan's lists of {newest.date}: {self.hashes.count_of(OWN_LIST)} hashes, "
            f"{added} new; {rules.community_count} community rules",
        )
        return added

    def _is_due(self, setting: str) -> bool:
        try:
            last = datetime.fromisoformat(self.settings[setting])
        except (KeyError, TypeError, ValueError):
            return True
        return not timedelta(0) <= datetime.now() - last < UPDATE_EVERY

    def update_is_due(self) -> bool:
        """Whether to ask MalwareBazaar again, for users who have a key for it."""
        if not self.settings.get("auth_key") or not self.settings.get("auto_update", True):
            return False
        return self._is_due("last_download")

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
