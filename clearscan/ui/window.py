"""The main window and its screens."""

from __future__ import annotations

import ctypes
import gc
import os
import subprocess
import sys
import threading
import traceback
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import Qt, QThreadPool, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QDesktopServices, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import APP_NAME, __version__, paths, updater
from ..app import Engine, Outcome
from ..cleanup import Traces
from ..drives import Drive
from ..hashdb import FeedError
from ..history import History
from ..lists import ListsError, ListsStopped, ListsUnreachable
from ..scanner import Progress, ScanJob, Threat
from ..updater import UpdateError
from ..watcher import FolderWatcher
from . import theme
from .cleanup import ask as ask_clean_up
from .drives import DrivesPage, FoundOnDrive, root_of
from .floating import ScanPanel
from .settings import SettingsPage
from .single import SingleInstance, older_copy
from .update import AppUpdates
from .widgets import (
    Card,
    CheckTable,
    Page,
    PathLabel,
    button,
    confirm,
    in_background,
    label,
    online_pool,
    name_list,
    plural,
    row,
    tell,
)

KEY_PAGE = "https://auth.abuse.ch/"
EXPORT_PAGE = "https://bazaar.abuse.ch/export/"


def friendly_time(iso: str) -> str:
    try:
        when = datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return "unknown"
    minutes = int((datetime.now() - when).total_seconds() // 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{plural(minutes, 'minute')} ago"
    if when.date() == datetime.now().date():
        return f"today at {when:%H:%M}"
    return f"{when.day} {when:%B %Y}"


def duration(seconds: float) -> str:
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02}:{secs:02}" if hours else f"{minutes}:{secs:02}"


def show_in_folder(path: str) -> None:
    if sys.platform == "win32" and os.path.exists(path):
        # With its full path, or an "explorer.exe" lying next to ClearScan.exe would be started.
        explorer = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "explorer.exe")
        subprocess.Popen(f'"{explorer}" /select,"{os.path.normpath(path)}"', executable=explorer)
    else:
        QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.dirname(path)))


# --------------------------------------------------------------- dashboard


class HomePage(Page):
    def __init__(self, window: MainWindow):
        super().__init__("What would you like to scan?")
        self.window_ = window
        content = self.scrolling()
        self.new_version = Card()
        self.new_version_text = label(wrap=True)
        self._update_action: Callable[[], object] = lambda: None
        self.new_version_go = button("", lambda: self._update_action(), "primary")
        offer = row(self.new_version_text, self.new_version_go)
        offer.setStretch(0, 1)
        self.new_version.body.addLayout(offer)
        self.new_version.hide()
        content.addWidget(self.new_version)
        cards = QHBoxLayout()
        cards.setSpacing(14)
        for title, text, action, primary in (
            (
                "Quick Scan",
                "Downloads, Desktop and temporary files, where most threats first appear.",
                window.quick_scan,
                True,
            ),
            (
                "Full Scan",
                "Every file on this computer's drives. This can take hours; you can keep working.",
                window.full_scan,
                False,
            ),
            (
                "Custom Folder Scan",
                "One folder you choose, such as a download you are unsure about.",
                window.custom_scan,
                False,
            ),
        ):
            card = Card()
            heading = label(title)
            heading.setStyleSheet("font-size: 19px; font-weight: 600;")
            card.body.addWidget(heading)
            card.body.addWidget(label(text, "muted", wrap=True))
            card.body.addStretch(1)
            go = button("Choose folder…" if title.startswith("Custom") else f"Start {title}", action)
            go.setObjectName("primary" if primary else "")
            go.setMinimumHeight(48)
            card.body.addWidget(go)
            card.setMinimumHeight(190)
            cards.addWidget(card, 1)
        content.addSpacing(6)
        content.addLayout(cards)

        startup = Card()
        text = QVBoxLayout()
        text.setSpacing(4)
        heading = label("Startup Scan")
        heading.setStyleSheet("font-size: 17px; font-weight: 600;")
        text.addWidget(heading)
        text.addWidget(
            label(
                "Programs that start with Windows and programs running now. Takes a few minutes.",
                "muted",
                wrap=True,
            )
        )
        line = QHBoxLayout()
        line.setSpacing(16)
        line.addLayout(text, 1)
        self.startup = button("Check programs", window.startup_scan)
        self.startup.setMinimumHeight(44)
        line.addWidget(self.startup)
        startup.body.addLayout(line)
        content.addWidget(startup)

        facts = Card()
        self.last = label(wrap=True)
        self.known = label(name="muted", wrap=True)
        facts.body.addWidget(self.last)
        facts.body.addWidget(self.known)
        content.addWidget(facts)

        self.try_it = button("Create safe test files", window.make_test_files, "quiet")
        content.addLayout(row(label("New here?", "muted"), self.try_it, None))
        content.addStretch(1)
        self.advice = label(name="muted", wrap=True)
        content.addWidget(self.advice)

    def refresh(self) -> None:
        engine = self.window_.engine
        last = engine.settings.get("last_scan")
        if isinstance(last, dict):
            found = last.get("threats", 0)
            outcome = plural(found, "threat") + " found" if found else "nothing found"
            if not last.get("complete"):
                outcome += ", stopped early"
            self.last.setText(
                f"Last scan: {last.get('label')}, {friendly_time(last.get('when'))}. "
                f"{plural(last.get('scanned', 0), 'file')} checked, {outcome}."
            )
        else:
            self.last.setText("No scan has been run yet.")
        self.subtitle.setText("Nothing is removed unless you say so.")
        self.known.setText(
            f"Checks against {engine.hashes.count():,} known malware fingerprints "
            f"and {engine.rules.count:,} detection rules."
        )
        watched = []
        if self.window_.watcher:
            watched.append("new files in Downloads")
        if self.window_.drives.automatic:
            watched.append("drives you plug in")
        self.advice.setText(
            f"ClearScan also checks {' and '.join(watched)} by itself. Keep your regular "
            "antivirus switched on as well."
            if watched
            else "ClearScan checks files when you ask it to. Keep your regular antivirus switched "
            "on for protection in between. Settings has more options."
        )

    def show_update(self, text: str, action: str, on_click: Callable[[], object]) -> None:
        self.update_text(text)
        self.new_version_go.setText(action)
        self._update_action = on_click
        self.new_version.show()

    def update_text(self, text: str) -> None:
        self.new_version_text.setText(text)


# ---------------------------------------------------------------- scanning


class ScanPage(Page):
    def __init__(self, window: MainWindow):
        super().__init__("Scanning")
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(12)
        self.bar.setAccessibleName("Scan progress")
        self.body.addSpacing(10)
        self.body.addWidget(self.bar)
        self.file = PathLabel()
        self.file.setAccessibleName("Current file")
        self.body.addWidget(self.file)

        numbers = QHBoxLayout()
        numbers.setSpacing(14)
        self.scanned, self.threats, self.time = (label("0", "number") for _ in range(3))
        for value, caption in (
            (self.threats, "threats found"),
            (self.scanned, "files checked"),
            (self.time, "elapsed"),
        ):
            card = Card()
            card.body.addWidget(value)
            card.body.addWidget(label(caption, "muted"))
            numbers.addWidget(card, 1)
        self.body.addSpacing(8)
        self.body.addLayout(numbers)
        self.body.addSpacing(8)
        self.stop = button("Stop scan", window.stop_scan)
        self.body.addLayout(row(self.stop, None))
        self.body.addStretch(1)

    def begin(self, name: str) -> None:
        self.title.setText(f"{name} in progress")
        self.stop.setEnabled(True)
        self.stop.setText("Stop scan")
        self.update_from(Progress())

    def update_from(self, p: Progress) -> None:
        if p.listing_done:
            self.bar.setRange(0, max(p.found, 1))
            self.bar.setValue(p.done)
            percent = 100 * p.done // max(p.found, 1)
            self.subtitle.setText(f"{percent}% done: {p.done:,} of {plural(p.found, 'file')}.")
        else:
            self.bar.setRange(0, 0)  # moving bar: the total is not known yet
            self.subtitle.setText(f"Counting files… {p.found:,} so far. Checking has started.")
        self.file.show_path(p.current)
        self.scanned.setText(f"{p.checked:,}")
        self.time.setText(duration(p.seconds))
        if self.threats.text() != f"{p.threats:,}":
            self.threats.setText(f"{p.threats:,}")
            self.threats.setProperty("alert", p.threats > 0)
            self.threats.style().unpolish(self.threats)
            self.threats.style().polish(self.threats)


# ----------------------------------------------------------------- results


class RiskCell(QTableWidgetItem):
    """Looks up its colour when it is drawn, so that it is right after switching to dark."""

    def data(self, role: int) -> object:
        if role == Qt.ItemDataRole.ForegroundRole:
            colours = theme.colours()
            return QBrush(QColor(colours.danger if self.text() == "High" else colours.warn))
        return super().data(role)


DETAIL_HEIGHT = 170  # most of a threat's description; more scrolls


class ResultsPage(Page):
    def __init__(self, window: MainWindow):
        super().__init__("Results")
        self.window_ = window
        self.name, self.progress = "", Progress()
        self.lost: dict[str, int] = {}  # drive taken out: threats that were still on it
        self.notice = label(name="notice", wrap=True)
        self.notice.hide()
        self.body.addWidget(self.notice)
        self.drive = FoundOnDrive(window)
        self.body.addWidget(self.drive)

        self.threat_area = QWidget()
        area = QVBoxLayout(self.threat_area)
        area.setContentsMargins(0, 0, 0, 0)
        area.setSpacing(12)
        self.select_all = QCheckBox("Select all")
        self.select_all.toggled.connect(self._toggle_all)
        area.addWidget(self.select_all)
        self.table = CheckTable(
            ["File", "Risk", "Why it was flagged", "Location"], [210, 80, 270, None]
        )
        self.table.setAccessibleName("Detected threats")
        self.table.changed.connect(self._selection_changed)
        self.table.currentCellChanged.connect(lambda *_: self._show_detail())
        area.addWidget(self.table, 1)

        self.detail = Card()
        self.detail_title = label(wrap=True)
        self.detail_title.setStyleSheet("font-weight: 600; font-size: 15px;")
        self.detail_text = label(wrap=True)
        self.detail_path = label(name="muted", wrap=True)
        self.detail_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.open_folder = button("Show in folder", self._open_folder, "quiet")
        self.ignore = button("Not a threat, ignore this file", self._ignore, "quiet")
        self.detail.body.addWidget(self.detail_title)
        words = QWidget()
        words.setObjectName("detailWords")
        inner = QVBoxLayout(words)
        inner.setContentsMargins(0, 0, 0, 0)
        inner.addWidget(self.detail_text)
        inner.addWidget(self.detail_path)
        self.detail_scroll = QScrollArea()  # long descriptions scroll instead of pushing out the rest
        self.detail_scroll.setWidget(words)
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.detail_scroll.setStyleSheet("QScrollArea, #detailWords { background: transparent; }")
        self.detail_words = words
        self.detail.body.addWidget(self.detail_scroll)
        self.detail.body.addLayout(row(self.open_folder, self.ignore, None))
        area.addWidget(self.detail)

        self.quarantine = button("Quarantine Selected", window.quarantine_selected, "primary")
        self.delete = button("Delete Permanently", window.delete_selected, "danger")
        for b in (self.quarantine, self.delete):
            b.setMinimumHeight(46)
        self.hint = label("Quarantined files are locked away and can be restored later.", "muted")
        area.addLayout(row(self.quarantine, self.delete, self.hint, None))
        self.body.addWidget(self.threat_area, 1)

        self.summary = label(name="muted", wrap=True)
        self.body.addWidget(self.summary)
        self.body.addLayout(row(button("Back to dashboard", window.go_home), None))
        self.filler = QWidget()
        self.body.addWidget(self.filler, 1)

    def show_result(self, name: str, p: Progress, threats: list[Threat]) -> None:
        self.name, self.progress = name, p
        self.say("")
        self._summarise(p)
        threats.sort(key=lambda t: (t.severity != "High", t.path.lower()))
        self.show_threats(threats)

    def show_threats(self, threats: list[Threat]) -> None:
        rows = []
        for t in threats:
            risk = RiskCell(t.severity)
            rows.append((t, (t.name, risk, t.title, paths.shown(os.path.dirname(t.path)))))
        self.table.fill(rows)
        self.threat_area.setVisible(bool(threats))
        self.filler.setVisible(not threats)
        if threats:
            self.table.setCurrentCell(0, 1)
        self._show_detail()
        self._headline(len(threats))

    def _headline(self, remaining: int) -> None:
        p = self.progress
        if remaining:
            self.title.setText(f"{plural(remaining, 'threat')} found")
            self.subtitle.setText(
                "Nothing has been changed. Tick the files you want to deal with. "
                "If you are not sure, quarantine is the safe choice."
            )
        elif self.lost:
            self.title.setText("Drive taken out")
            self.subtitle.setText("Plug it in again to scan it once more.")
        elif p.threats:
            self.title.setText("All threats dealt with")
            self.subtitle.setText("Every file from this scan's list has been handled.")
        else:
            early = p.partial
            self.title.setText("No threats found so far" if early else "No threats found")
            self.subtitle.setText(
                "The scan did not cover everything."
                if early
                else "Nothing matched the known malware list or the detection rules."
            )

    def drive_taken_out(self, title: str, left: list[Threat], count: int) -> None:
        self.lost[title] = self.lost.get(title, 0) + count
        self.show_threats(left)
        self.say("")

    def _summarise(self, p: Progress) -> None:
        parts = [f"{self.name}: {plural(p.checked, 'file')} checked in {duration(p.seconds)}."]
        if p.unchanged:
            parts.append(f"{p.unchanged:,} had not changed since they were last found clean.")
        if p.locked:
            parts.append(
                f"{p.locked:,} {'is an archive' if p.locked == 1 else 'are archives'} with parts "
                "that need a password, are damaged or are too large to open."
            )
        if p.cancelled:
            parts.append("You stopped it before the end.")
        if p.unreadable:
            parts.append(
                f"{p.unreadable:,} could not be read (in use, blocked by your regular antivirus, "
                "or open to administrators only)."
            )
        if p.cloud_only:
            parts.append(f"{p.cloud_only:,} exist only in the cloud and were not downloaded.")
        if p.too_large:
            parts.append(f"{p.too_large:,} were over 1 GB and were skipped.")
        if p.ignored:
            parts.append(f"{p.ignored:,} are on your exclusion list.")
        if p.error:
            parts.append(f"A problem occurred: {p.error}.")
        self.summary.setText(" ".join(parts))

    def _selection_changed(self) -> None:
        count = len(self.table.checked())
        total = self.table.rowCount()
        self.quarantine.setText(f"Quarantine Selected ({count})" if count else "Quarantine Selected")
        self.delete.setText(f"Delete Permanently ({count})" if count else "Delete Permanently")
        self.quarantine.setEnabled(count > 0)
        self.delete.setEnabled(count > 0)
        self.select_all.blockSignals(True)
        self.select_all.setChecked(total > 0 and count == total)
        self.select_all.blockSignals(False)

    def _toggle_all(self, on: bool) -> None:
        self.table.check_all(on)

    def _current(self) -> Threat | None:
        index = self.table.currentRow()
        return self.table.things[index] if 0 <= index < len(self.table.things) else None

    def _show_detail(self) -> None:
        threat = self._current()
        self.detail.setVisible(threat is not None)
        if threat:
            self.detail_title.setText(f"{threat.name}: {threat.title}")
            self.detail_text.setText(threat.explanation)
            lines = [paths.shown(threat.path), f"Matched by {threat.matched}"]
            if threat.where:
                lines.insert(1, threat.where)
            self.detail_path.setText("\n".join(lines))
            # As tall as the text, up to a limit, and fixed, so that a new look moves nothing.
            width = max(self.detail_scroll.viewport().width(), 300)
            needed = self.detail_words.layout().heightForWidth(width)
            self.detail_scroll.setFixedHeight(min(max(needed, 40), DETAIL_HEIGHT))

    def _open_folder(self) -> None:
        if threat := self._current():
            if self.window_.drives.is_blocked(threat.path):
                self.say("That drive is blocked. Unblock it first to see its files.")
            else:
                show_in_folder(threat.path)

    def _ignore(self) -> None:
        if threat := self._current():
            self.window_.ignore_threat(threat)

    def set_busy(self, busy: bool) -> None:
        self.threat_area.setEnabled(not busy)

    def say(self, text: str) -> None:
        """What was left on a drive that was taken out stays on screen until the next scan."""
        lines = [text] if text else []
        for title, count in self.lost.items():
            lines.append(
                f"{title} was taken out with {plural(count, 'threat')} still on it. Do not open "
                "its files on this or another computer before you have dealt with that."
            )
        self.notice.setText("\n".join(lines))
        self.notice.setVisible(bool(lines))


# ---------------------------------------------------------- other screens


class QuarantinePage(Page):
    def __init__(self, window: MainWindow):
        super().__init__(
            "Quarantine",
            "Files here are encrypted and cannot run. Restore one if it was a false alarm.",
        )
        self.window_ = window
        self.table = CheckTable(["File", "Threat", "Came from", "Date"], [200, 250, None, 140])
        self.table.setAccessibleName("Quarantined files")
        self.table.changed.connect(self._selection_changed)
        self.body.addWidget(self.table, 1)
        self.empty = label("Quarantine is empty.", "muted")
        self.body.addWidget(self.empty)
        self.restore = button("Restore Selected", self._restore, "primary")
        self.delete = button("Delete Permanently", self._delete, "danger")
        self.body.addLayout(row(self.restore, self.delete, None))

    def refresh(self) -> None:
        items = self.window_.engine.vault.items()
        self.table.fill(
            [
                (
                    i,
                    (
                        paths.shown(Path(i.original_path).name),
                        i.threat,
                        paths.shown(str(Path(i.original_path).parent)),
                        i.date,
                    ),
                )
                for i in items
            ]
        )
        self.empty.setVisible(not items)

    def _selection_changed(self) -> None:
        some = bool(self.table.checked())
        self.restore.setEnabled(some)
        self.delete.setEnabled(some)

    def _names(self) -> list[str]:
        return [paths.shown(Path(i.original_path).name) for i in self.table.checked()]

    def _restore(self) -> None:
        items, names = self.table.checked(), self._names()
        if items and confirm(
            self,
            "Restore files",
            f"Put {plural(len(items), 'file')} back where it came from?"
            if len(items) == 1
            else f"Put {plural(len(items), 'file')} back where they came from?",
            f"{name_list(names)}\n\nOnly do this if you trust them. ClearScan will ignore them in "
            "future scans. If they started with Windows before, they will do so again.",
            "Restore",
        ):
            self._run(lambda: self.window_.engine.restore(items, True), "restored")

    def _delete(self) -> None:
        items, names = self.table.checked(), self._names()
        if items and confirm_delete(self, names):
            self._run(lambda: self.window_.engine.delete_from_vault(items), "deleted")

    def _run(self, work, verb: str) -> None:
        self.setEnabled(False)

        def done(outcome: Outcome | None, error: Exception | None) -> None:
            self.setEnabled(True)
            self.refresh()
            report_problems(
                self, outcome, error, verb, "The files are back, but not everything around them."
            )

        in_background(self, work, done)


class ExclusionsPage(Page):
    KIND = {"file": "File", "folder": "Folder", "hash": "Exact contents"}

    def __init__(self, window: MainWindow):
        super().__init__(
            "Exclusions", "Scans skip everything on this list. Use it for files you know are safe."
        )
        self.window_ = window
        self.table = CheckTable(["Type", "What is skipped"], [140, None])
        self.table.setAccessibleName("Exclusions")
        self.table.changed.connect(
            lambda: self.remove.setEnabled(bool(self.table.checked()))
        )
        self.remove = button("Remove Selected", self._remove)
        self.body.addWidget(self.table, 1)
        self.empty = label("Nothing is excluded.", "muted")
        self.body.addWidget(self.empty)
        self.body.addLayout(
            row(
                button("Exclude a file…", self._add_file, "primary"),
                button("Exclude a folder…", self._add_folder),
                self.remove,
                None,
            )
        )

    def refresh(self) -> None:
        entries = self.window_.engine.whitelist.entries()
        self.table.fill([(e, (self.KIND[e[0]], e[2])) for e in entries])
        self.empty.setVisible(not entries)

    def _add(self, kind: str, value: str) -> None:
        if value:
            value = os.path.normpath(value)
            self.window_.engine.whitelist.add(kind, value)
            self.window_.engine.history.write("EXCLUDED", f"{kind}: {value}")
            self.refresh()

    def _add_file(self) -> None:
        self._add("file", QFileDialog.getOpenFileName(self, "Choose a file to exclude")[0])

    def _add_folder(self) -> None:
        self._add("folder", QFileDialog.getExistingDirectory(self, "Choose a folder to exclude"))

    def _remove(self) -> None:
        for kind, value, name in self.table.checked():
            self.window_.engine.whitelist.remove(kind, value)
            self.window_.engine.history.write("EXCLUSION ENDED", f"{kind}: {name}")
        self.refresh()


class UpdatesPage(Page):
    def __init__(self, window: MainWindow):
        super().__init__(
            "Malware list",
            "ClearScan recognises known malware by its fingerprint, and new malware by its tricks.",
        )
        self.window_ = window

        own = Card()
        head = label("ClearScan's own lists")
        head.setStyleSheet("font-size: 17px; font-weight: 600;")
        own.body.addWidget(head)
        self.status = label(wrap=True)
        own.body.addWidget(self.status)
        self.how = label(name="muted", wrap=True)
        own.body.addWidget(self.how)
        self.check_lists = button("Check for new lists", self._own_lists, "primary")
        own.body.addLayout(row(self.check_lists, None))
        self.body.addWidget(own)

        online = Card()
        head = label("More from MalwareBazaar")
        head.setStyleSheet("font-size: 17px; font-weight: 600;")
        online.body.addWidget(head)
        online.body.addWidget(
            label(
                "Adds malware reported in the last two days. It needs a free key: sign up at "
                "auth.abuse.ch, copy your Auth-Key and paste it here. The key is saved in "
                "ClearScan's settings file.",
                "muted",
                wrap=True,
            )
        )
        self.key = QLineEdit()
        self.key.setPlaceholderText("Paste your Auth-Key")
        self.key.setAccessibleName("MalwareBazaar Auth-Key")
        self.key.setEchoMode(QLineEdit.EchoMode.PasswordEchoOnEdit)
        self.key.setText(str(window.engine.settings.get("auth_key", "")))
        self.key.returnPressed.connect(self._online)
        self.update_now = button("Update now", self._online)
        get_key = button("Get a free key", lambda: open_page(KEY_PAGE), "quiet")
        line = QHBoxLayout()
        line.setSpacing(10)
        line.addWidget(self.key, 1)
        line.addWidget(self.update_now)
        line.addWidget(get_key)
        online.body.addLayout(line)
        self.body.addWidget(online)

        local = Card()
        head = label("Import a list from a file")
        head.setStyleSheet("font-size: 17px; font-weight: 600;")
        local.body.addWidget(head)
        local.body.addWidget(
            label(
                "Works with CSV, JSON or text files containing SHA-256 hashes, zipped or not, "
                "including the full list from MalwareBazaar's export page.",
                "muted",
                wrap=True,
            )
        )
        self.import_file = button("Choose file…", self._import)
        local.body.addLayout(
            row(
                self.import_file,
                button("Open export page", lambda: open_page(EXPORT_PAGE), "quiet"),
                None,
            )
        )
        self.body.addWidget(local)
        self.notice = label(name="notice", wrap=True)
        self.notice.hide()
        self.body.addWidget(self.notice)
        self.body.addStretch(1)
        self.body.addWidget(
            label(
                f"Your own YARA rules can go in {window.engine.data / 'rules'}. "
                "They load the next time ClearScan starts.",
                "muted",
                wrap=True,
            )
        )

    def refresh(self) -> None:
        engine = self.window_.engine
        last = engine.settings.get("last_update")
        when = f"Last updated {friendly_time(last)}." if last else "Not updated yet."
        self.status.setText(
            f"{engine.hashes.count():,} malware fingerprints and {engine.rules.count:,} detection "
            f"rules. {when}"
        )
        self.how.setText(
            "New lists are downloaded once a day while ClearScan is open."
            if engine.settings.get("auto_update", True)
            else "Automatic updates are switched off under Settings."
        )

    def _own_lists(self) -> None:
        def done(added: int | None, error: Exception | None) -> None:
            self.check_lists.setEnabled(True)
            if isinstance(error, ListsError):
                self._say(f"Not updated. {error}")
            elif error:
                self._say(f"Not updated. Something went wrong: {error}")
            elif added is None:
                self._say("You already have the newest lists.")
            else:
                self._say(f"Done. {plural(added, 'new fingerprint')} added.")

        self.check_lists.setEnabled(False)
        if self.window_.update_lists(done):
            self._say("Looking for new lists…")
        else:
            self.check_lists.setEnabled(True)
            self._say("New lists are being downloaded right now.")

    def _online(self) -> None:
        key = self.key.text()
        self._run(lambda: self.window_.engine.update_online(key), "Contacting MalwareBazaar…", True)

    def _import(self) -> None:
        file, _ = QFileDialog.getOpenFileName(
            self, "Choose a hash list", "", "Hash lists (*.csv *.json *.txt *.zip);;All files (*)"
        )
        if file:
            self._run(lambda: self.window_.engine.import_hashes(Path(file)), "Reading the file…")

    def _run(self, work, message: str, online: bool = False) -> None:
        self._say(message)
        for b in (self.update_now, self.import_file):
            b.setEnabled(False)

        def done(added: int | None, error: Exception | None) -> None:
            for b in (self.update_now, self.import_file):
                b.setEnabled(True)
            self.refresh()
            if isinstance(error, FeedError):
                self._say(f"Not updated. {error}")
            elif error:
                self._say(f"Not updated. Something went wrong: {error}")
            elif added:
                self._say(f"Done. {plural(added, 'new fingerprint')} added.")
            else:
                self._say("Done. You already had everything on that list.")

        in_background(self, work, done, online)

    def _say(self, text: str) -> None:
        self.notice.setText(text)
        self.notice.show()


class HistoryPage(Page):
    def __init__(self, window: MainWindow):
        super().__init__("History", "Everything ClearScan has done, oldest first.")
        self.window_ = window
        self.text = QPlainTextEdit()
        self.text.setObjectName("log")
        self.text.setReadOnly(True)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.text.setPlaceholderText("No scans yet.")
        self.text.setAccessibleName("Scan history")
        self.body.addWidget(self.text, 1)
        self.body.addLayout(
            row(
                button(
                    "Show scan_history.log in folder",
                    lambda: show_in_folder(str(window.engine.history.path)),
                ),
                None,
            )
        )

    def refresh(self) -> None:
        self.text.setPlainText("\n".join(self.window_.engine.history.tail()))
        bar = self.text.verticalScrollBar()
        bar.setValue(bar.maximum())


# ---------------------------------------------------------------- helpers


def open_page(address: str) -> None:
    QDesktopServices.openUrl(QUrl(address))


def confirm_delete(parent: QWidget, names: list[str]) -> bool:
    return confirm(
        parent,
        "Are you sure?",
        f"Are you sure you want to permanently delete {plural(len(names), 'file')}?",
        f"{name_list(names)}\n\nThis cannot be undone.",
        "Delete permanently",
        danger=True,
    )


def problem_list(problems: list[tuple[str, str]]) -> str:
    lines = [f"{paths.shown(name)}\n{why}" for name, why in problems[:6]]
    if len(problems) > 6:
        lines.append(f"…and {len(problems) - 6} more, see History.")
    return "\n\n".join(lines)


def report_problems(
    parent: QWidget,
    outcome: Outcome | None,
    error: Exception | None,
    verb: str,
    left: str = "Something that belongs to the removed files is still there.",
) -> None:
    if error:
        tell(parent, "Something went wrong", str(error))
    elif outcome and outcome.failed:
        tell(
            parent,
            "Some files were not changed",
            f"{plural(len(outcome.failed), 'file')} could not be {verb}.",
            problem_list(outcome.failed),
        )
    if outcome and outcome.leftovers:
        tell(
            parent,
            "Not everything was done",
            left,
            problem_list(outcome.leftovers),
        )


# ------------------------------------------------------------ main window


class MainWindow(QMainWindow):
    closing = pyqtSignal()
    closed = pyqtSignal()
    _arrived = pyqtSignal(object)  # a Threat, sent from the folder watcher's thread

    def __init__(self, engine: Engine):
        super().__init__()
        self.engine = engine
        theme.use(engine.settings.get("appearance"))
        self.watcher: FolderWatcher | None = None
        self._arrivals: list[Threat] = []
        self.restart_exe: Path | None = None  # set to start again after closing
        self.restart_args: list[str] = []
        self._updating_lists = False
        self._stopping = threading.Event()  # tells downloads that ClearScan is closing
        self._queued: list[str] = []  # files and folders handed over by later starts
        self._new: list[Threat] = []  # found by the running scan; self.found can hold older ones
        self._quiet = False  # the weekly scan runs without a window
        self._leaving = False
        self.told_of_problem = False
        self.finished = False  # closed for good, so late results have nowhere to go
        self.job: ScanJob | None = None
        self.scan_name = ""
        self.scanning_drive: Drive | None = None  # set while an external drive is scanned
        self._taken_out: list[Drive] = []  # during the running scan
        self._set_aside: list[Threat] = []  # known threats that the running scan checks again
        self.resident = False  # opened by the user or with Windows, not just for a weekly scan
        self.found: list[Threat] = []
        self.setWindowTitle(APP_NAME)
        room = QApplication.primaryScreen().availableGeometry().height() - 40  # the title bar
        self.resize(1080, max(620, min(820, room)))
        self.setMinimumSize(900, 620)

        self.home = HomePage(self)
        self.scan = ScanPage(self)
        self.results = ResultsPage(self)
        self.scan_stack = QStackedWidget()
        for page in (self.home, self.scan, self.results):
            self.scan_stack.addWidget(page)
        self.drives = DrivesPage(self)
        self.quarantine_page = QuarantinePage(self)
        self.exclusions = ExclusionsPage(self)
        self.updates = UpdatesPage(self)
        self.history = HistoryPage(self)
        self.app_updates = AppUpdates(self)
        self.settings_page = SettingsPage(self)

        self.pages = QStackedWidget()
        rail = QWidget()
        rail.setObjectName("rail")
        rail.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        rail.setFixedWidth(196)
        rail_layout = QVBoxLayout(rail)
        rail_layout.setContentsMargins(12, 20, 12, 12)
        rail_layout.setSpacing(4)
        rail_layout.addWidget(label(APP_NAME, "brand"))
        self.nav = QButtonGroup(self)
        for index, (name, page) in enumerate(
            (
                ("Dashboard", self.scan_stack),
                ("Drives", self.drives),
                ("Quarantine", self.quarantine_page),
                ("Exclusions", self.exclusions),
                ("Malware list", self.updates),
                ("History", self.history),
                ("Settings", self.settings_page),
            )
        ):
            self.pages.addWidget(page)
            item = button(name, lambda i=index: self._show(i))
            item.setCheckable(True)
            self.nav.addButton(item, index)
            rail_layout.addWidget(item)
        # Screen readers toggle these buttons instead of clicking them.
        self.nav.idToggled.connect(lambda i, on: on and self._show(i))
        rail_layout.addStretch(1)
        rail_layout.addWidget(label(f"Version {__version__}", "railnote"))

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(rail)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(central)

        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self._poll)
        self._arrived.connect(self._threat_arrived)

        self.tray = QSystemTrayIcon(QApplication.windowIcon(), self)
        self.tray.setToolTip(APP_NAME)
        menu = QMenu(self)
        menu.addAction("Open ClearScan", self.bring_forward)
        menu.addAction("Quick Scan", lambda: (self.bring_forward(), self.quick_scan()))
        menu.addSeparator()
        menu.addAction("Quit", self.leave)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda why: why != QSystemTrayIcon.ActivationReason.Context and self.bring_forward()
        )
        self.tray.messageClicked.connect(self.bring_forward)

        self.panel = ScanPanel(
            self.bring_forward,
            self.stop_scan,
            lambda place: engine.save_setting("panel_position", place),
            engine.settings.get("panel_position"),
        )

        self.hourly = QTimer(self)
        self.hourly.setInterval(60 * 60 * 1000)
        self.hourly.timeout.connect(self.update_if_due)
        self.hourly.timeout.connect(lambda: self.app_updates.check())
        self.hourly.start()
        self.collect = QTimer(self)
        self.collect.setSingleShot(True)
        self.collect.setInterval(400)
        self.collect.timeout.connect(self._scan_queued)
        self.guard = QTimer(self)
        self.guard.setInterval(30 * 1000)
        self.guard.timeout.connect(self._check_watcher)
        self.guard.start()
        if engine.settings.get("watch_downloads") and (problem := self._start_watching()):
            engine.history.write("NOT WATCHING", problem)
        self._update_tray()
        self.drives.start()
        self.open_page(0)

    # --------------------------------------------- watching, tray, updates

    @property
    def background(self) -> bool:
        """Whether there is something to do while the window is closed."""
        return self.watcher is not None or self.drives.automatic

    def _update_tray(self) -> None:
        self.tray.setVisible(self.background)  # if the taskbar is not ready yet, Qt adds it later

    def set_scan_drives(self, on: bool) -> None:
        self.engine.save_setting("scan_drives", on)
        self.engine.history.write("SETTING", f"Scan drives when plugged in: {'on' if on else 'off'}")
        if not on:
            self.drives.waiting.clear()
        self._update_tray()

    def _start_watching(self) -> str:
        """Returns what went wrong, or "" if nothing did."""
        folder = str(paths.known_folder("Downloads"))

        def check(path: str) -> None:
            if threat := self.engine.check_new_file(path):
                self._arrived.emit(threat)

        watcher = FolderWatcher([folder], check)
        watcher.start()
        if not watcher.running:
            return watcher.problem or "The Downloads folder could not be watched."
        self.watcher = watcher
        self._update_tray()
        return ""

    def _check_watcher(self) -> None:
        """The folder may have been moved or deleted. Start again, or say that it ended."""
        if not self.watcher or self.watcher.running:
            return
        problem = self.watcher.problem or "The Downloads folder could not be watched."
        self.watcher.stop()
        self.watcher = None
        if self._start_watching():
            self.engine.history.write("NOT WATCHING", problem)
            self.tray.showMessage(
                "Downloads is no longer watched", problem, QSystemTrayIcon.MessageIcon.Warning
            )
            if not self.background:
                self.bring_forward()  # nothing else would bring it back
            self._update_tray()
            self.home.refresh()

    def set_watching(self, on: bool) -> str:
        if on and not self.watcher:
            if problem := self._start_watching():
                return problem
        elif not on and self.watcher:
            self.watcher.stop()
            self.watcher = None
            self._update_tray()
        self.engine.save_setting("watch_downloads", on)
        self.engine.history.write("SETTING", f"Check new files in Downloads: {'on' if on else 'off'}")
        return ""

    def _threat_arrived(self, threat: Threat) -> None:
        self._arrivals = [t for t in self._arrivals if t.path != threat.path] + [threat]
        self.tray.showMessage(
            "Threat found in Downloads",
            f"{threat.name}: {threat.title}. Click to decide what to do.",
            QSystemTrayIcon.MessageIcon.Warning,
        )
        self._show_arrivals()

    def _show_arrivals(self) -> None:
        """List newly arrived threats next to any the user has not dealt with yet."""
        if not self.is_free() or not self._arrivals:
            return
        fresh = {t.path for t in self._arrivals}
        self.found = [t for t in self.found if t.path not in fresh] + self._arrivals
        self._arrivals = []
        count = len(self.found)
        result = Progress(scanned=count, done=count, found=count, threats=count, finished=True)
        self.results.show_result("New files in Downloads", result, self.found)
        self.scan_stack.setCurrentWidget(self.results)

    def update_lists(
        self, then: Callable[[int | None, Exception | None], None] = lambda added, error: None
    ) -> bool:
        """Get ClearScan's own lists. False if that is already going on."""
        if self._updating_lists:
            return False
        self._updating_lists = True

        def done(added: int | None, error: Exception | None) -> None:
            self._updating_lists = False
            # Without internet this would come back every hour, and nobody needs to know.
            if error and not isinstance(error, (ListsStopped, ListsUnreachable)):
                self.engine.history.write("UPDATE FAILED", str(error))
            self.home.refresh()
            self.updates.refresh()
            then(added, error)

        in_background(
            self, lambda: self.engine.update_lists(self._stopping.is_set), done, online=True
        )
        return True

    def update_if_due(self) -> None:
        if self.engine.lists_are_due():
            self.update_lists()
        if not self.engine.update_is_due():
            return

        def done(_: object, error: Exception | None) -> None:
            if error:
                self.engine.history.write("UPDATE FAILED", str(error))
            self.home.refresh()

        key = str(self.engine.settings["auth_key"])
        in_background(self, lambda: self.engine.update_online(key), done, online=True)

    def interrupts(self) -> str:
        """What a restart would get in the way of right now, or ""."""
        if self.job is not None or self._queued:
            return "a scan is running"
        if not self.is_free():
            return "files are being moved"
        if any(state.busy or state.block for state in self.drives.states.values()):
            return "a drive is blocked, and that would end"
        if self.found or self._arrivals:
            return "there are threats you have not dealt with"
        if QApplication.activeModalWidget():
            return "a question is open"
        return ""

    def bring_forward(self) -> None:
        self._quiet = False
        self.resident = True
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()
        self.app_updates.window_opened()

    def handle(self, args: list[str]) -> None:
        """Act on command-line arguments, from this start or a later one."""
        quiet, quick = "--tray" in args, "--quick" in args
        given = [a for a in args if not a.startswith("--")]
        targets = [paths.absolute(a) for a in given if os.path.exists(paths.io_path(a))]
        if not quiet or not (quick or self.background):
            self.bring_forward()
        self.resident |= not quick
        if targets:
            self._queued += targets
            self.collect.start()  # more may follow in a moment
        elif quick and self.job is None:
            self._quiet = quiet and not self.isVisible()
            self.quick_scan()

    def _scan_queued(self) -> None:
        if self._queued and self.is_free():
            targets, self._queued = self._queued, []
            self.start_scan("Custom Scan", targets, keep=True)

    def leave(self) -> None:
        self._leaving = True
        self.close()

    # -------------------------------------------------------- navigation

    def open_page(self, index: int) -> None:
        self.nav.button(index).setChecked(True)
        self._show(index)

    def _show(self, index: int) -> None:
        page = self.pages.widget(index)
        self.pages.setCurrentIndex(index)
        (self.home if page is self.scan_stack else page).refresh()

    def go_home(self) -> None:
        self.scan_stack.setCurrentWidget(self.home)
        self.open_page(0)

    # ------------------------------------------------------------- scans

    @property
    def out_of_sight(self) -> bool:
        return self.isMinimized() or not self.isVisible()

    def is_free(self) -> bool:
        """No scan is running, and no files are being moved or deleted."""
        return self.job is None and self.results.threat_area.isEnabled()

    def scan_drive(self, drive: Drive, asked: bool) -> None:
        """Sticks and cards are always read in full, because ClearScan cannot know what another
        computer did to them. Large disks would take hours every time."""
        name = f"Drive Scan ({drive.title})"
        job = self.engine.new_scan(name, [drive.root], afresh=drive.kind != "USB disk")
        self._quiet = False
        self.scanning_drive = drive
        self._begin(name, job, self.found, stay=not asked)

    def scans_in(self, roots: set[str]) -> bool:
        """Whether the running scan reads files on one of these drives."""
        return self.job is not None and any(root_of(t) in roots for t in self.job.targets)

    def drive_gone(self, drive: Drive) -> None:
        if self.job:
            self._taken_out.append(drive)  # the scan may still report threats on it
            if self.scanning_drive == drive:
                self.job.cancel()
        self._forget_threats_on(drive)

    def _forget_threats_on(self, drive: Drive) -> None:
        """What was found on a drive that is gone can no longer be dealt with."""
        left = [t for t in self.found if root_of(t.path) != drive.root]
        if count := len(self.found) - len(left):
            self.found = left
            self.results.drive_taken_out(drive.title, left, count)

    def _drive_scanned(self, drive: Drive, p: Progress) -> None:
        self.drives.scan_finished(drive, p)
        if self._new:
            self.bring_forward()
            self.open_page(0)
        elif (self.out_of_sight or not self.isActiveWindow()) and not p.cancelled:
            checked = f"{plural(p.checked, 'file')} checked."
            self.tray.showMessage(
                f"{drive.title}: {'scan incomplete' if p.partial else 'no threats found'}", checked
            )

    def quick_scan(self) -> None:
        self.start_scan("Quick Scan", paths.quick_scan_targets())

    def full_scan(self) -> None:
        self.start_scan("Full Scan", paths.full_scan_targets())

    def custom_scan(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to scan")
        if folder and self.job is not None:  # a drive was plugged in while the question was open
            self._queued.append(os.path.normpath(folder))
        elif folder:
            self.start_scan("Custom Folder Scan", [os.path.normpath(folder)])

    def start_scan(self, name: str, targets: list[str], keep: bool = False) -> None:
        """keep: go on listing the threats from before that have not been dealt with."""
        if self.job is not None:
            return
        if not targets:
            tell(self, "Nothing to scan", "None of those folders exist on this computer.")
            return
        if not self.is_free():  # a question about files is open, or they are being moved
            self._queued += targets
            return
        self._begin(name, self.engine.new_scan(name, targets), self.found if keep else None)

    def startup_scan(self) -> None:
        self.home.startup.setEnabled(False)
        self.home.startup.setText("Looking for programs…")

        def done(job: ScanJob | None, error: Exception | None) -> None:
            self.home.startup.setEnabled(True)
            self.home.startup.setText("Check programs")
            if error:
                tell(self, "Startup Scan", "The list of programs could not be read.", str(error))
            elif self.is_free():
                self._begin("Startup Scan", job)
            else:
                self._queued += job.targets  # a drive was plugged in meanwhile

        in_background(self, lambda: self.engine.new_startup_scan("Startup Scan"), done)

    def _begin(
        self, name: str, job: ScanJob, older: list[Threat] | None = None, stay: bool = False
    ) -> None:
        """older: threats to go on listing. Those on a connected external drive always are, since
        the drive stays blocked because of them. stay: do not pull the user away from the page
        that is open."""
        if older is None:
            older = [t for t in self.found if root_of(t.path) in self.drives.states]
        again = [paths.norm(t) for t in job.targets]
        self.found, self._set_aside = [], []
        for t in older:
            checked_again = any(paths.is_inside(paths.norm(t.path), a) for a in again)
            (self._set_aside if checked_again else self.found).append(t)
        self._taken_out = []
        self.results.lost.clear()
        self.scan_name, self.job, self._new = name, job, []
        self.scan.begin(name)
        self.panel.begin(name)
        self.scan_stack.setCurrentWidget(self.scan)
        if not stay:
            self.open_page(0)
        self.job.start()
        self.timer.start()

    def stop_scan(self) -> None:
        if self.job:
            self.scan.stop.setEnabled(False)
            self.scan.stop.setText("Stopping…")
            self.panel.stopping()
            self.job.cancel()

    def _collect(self) -> None:
        new = self.job.take_threats()
        self._new += new
        self.found += new

    def _poll(self) -> None:
        if self.job is None:
            return
        p = self.job.progress()  # read before collecting, so no late threat is missed
        self._collect()
        self.scan.update_from(p)
        self.panel.update_from(p, self.out_of_sight and not self._quiet)
        if p.finished:
            self.timer.stop()
            self.job = None
            drive, self.scanning_drive = self.scanning_drive, None
            self.engine.record_scan(self.scan_name, p, self._new)
            if p.partial:  # it may not have got to these
                listed = {paths.norm(t.path) for t in self.found}
                self.found += [t for t in self._set_aside if paths.norm(t.path) not in listed]
            self._set_aside = []
            self.results.show_result(self.scan_name, p, self.found)
            for gone in self._taken_out:
                if gone.root not in self.drives.states:
                    self._forget_threats_on(gone)
            self.scan_stack.setCurrentWidget(self.results)
            quiet, self._quiet = self._quiet, False
            news = bool(self._new or self._arrivals)
            if drive:
                self._drive_scanned(drive, p)
            self._show_arrivals()
            if self._queued:
                self.collect.start()
            self.drives.scan_next()
            self.drives.refresh()
            if not quiet:
                QApplication.alert(self)
            elif news:
                self.bring_forward()
            elif self.job is None and not self.watcher and not self.resident:
                self.leave()

    def make_test_files(self) -> None:
        if not confirm(
            self,
            "Safe test files",
            "Create six harmless test files and scan them?",
            "They go in a new folder called “ClearScan Test Files” in your Downloads. Five should "
            "be reported and one should not.\n\nOne is EICAR, the standard antivirus test file. "
            "Your regular antivirus will probably warn about it and remove it first. "
            "That is expected.",
            "Create and scan",
        ):
            return
        try:
            folder, _ = self.engine.create_test_files()
        except OSError as exc:
            tell(self, "Test files", "The test files could not be created.", str(exc))
            return
        self.start_scan("Test Scan", [str(folder)])

    # ----------------------------------------------------------- threats

    def quarantine_selected(self) -> None:
        self._look_for_traces(delete=False)

    def delete_selected(self) -> None:
        self._look_for_traces(delete=True)

    def _look_for_traces(self, delete: bool) -> None:
        """Before anything is changed: does one of the files run, or start with Windows?"""
        chosen = self.results.table.checked()
        if not chosen or self._drive_is_busy(chosen):
            return
        self.results.set_busy(True)
        self.results.say("Checking whether these files are in use…")

        def done(traces: dict[str, Traces] | None, error: Exception | None) -> None:
            self.results.say("")
            if error:  # the files can still be removed
                self.engine.history.write("PROBLEM", f"Looking for traces: {error}")
            found = {path: t for path, t in (traces or {}).items() if t}
            # Busy until the answer is there, so that no scan changes the list meanwhile.
            if not self._decide(chosen, found, delete):
                self.results.set_busy(False)
                self._go_on()

        in_background(self, lambda: self.engine.traces(chosen), done)

    def _decide(self, chosen: list[Threat], traces: dict[str, Traces], delete: bool) -> bool:
        """Ask what is needed and go ahead. False if there is nothing to do."""
        plan = None
        if traces:
            plan = ask_clean_up(self, chosen, traces, delete)
            if plan is None:
                return False
        elif delete and not confirm_delete(
            self, [f"{t.name} (the whole file)" if t.inside else t.name for t in chosen]
        ):
            return False
        chosen = [t for t in chosen if t in self.found]  # its drive may have been taken out
        if not chosen or self.finished:
            return False
        if delete:
            self._act(
                chosen,
                lambda: self.engine.delete(chosen, traces, plan),
                "permanently deleted",
                "deleted",
            )
        else:
            self._act(
                chosen,
                lambda: self.engine.quarantine(chosen, traces, plan),
                "moved to quarantine",
                "quarantined",
            )
        return True

    def _go_on(self) -> None:
        """With what had to wait while files were being dealt with."""
        self._show_arrivals()
        self.drives.scan_next()
        self._scan_queued()

    def _drive_is_busy(self, chosen: list[Threat]) -> bool:
        busy = self.drives.is_busy(chosen)
        if busy:
            self.results.say("One moment, the drive is being blocked or ejected. Then try again.")
        return busy

    def _act(self, chosen: list[Threat], work, success: str, verb: str) -> None:
        if self._drive_is_busy(chosen):
            self.results.set_busy(False)
            return
        self.results.set_busy(True)
        self.results.say("Working…")
        work, after = self.drives.with_access(chosen, work)

        def done(outcome: Outcome | None, error: Exception | None) -> None:
            self.results.set_busy(False)
            self.results.say("")
            after()
            if outcome:
                self._drop(outcome.done)
                if outcome.done:
                    self.results.say(f"{plural(len(outcome.done), 'file')} {success}.")
            self.drives.refresh()
            report_problems(self, outcome, error, verb)
            self._go_on()

        in_background(self, work, done)

    def ignore_threat(self, threat: Threat) -> None:
        if confirm(
            self,
            "Ignore this file",
            f"Ignore “{threat.name}” from now on?",
            "Only do this if you are sure it is safe. If the file ever changes, ClearScan checks "
            "it again. You can undo this under Exclusions.",
            "Ignore file",
        ):
            self.engine.ignore(threat.sha256, threat.name)
            self._drop([t for t in self.found if t.sha256 == threat.sha256])
            self.results.say(f"“{threat.name}” will be ignored from now on.")

    def _drop(self, handled: list[Threat]) -> None:
        self.found = [t for t in self.found if t not in handled]
        self._set_aside = [t for t in self._set_aside if t not in handled]
        self.results.show_threats(self.found)
        self.drives.threats_changed()

    # ------------------------------------------------------------ closing

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt name
        shutting_down = QApplication.instance().isSavingSession()
        tray = self.tray.isVisible() and QSystemTrayIcon.isSystemTrayAvailable()
        if self.background and tray and not self._leaving and not shutting_down:
            event.ignore()
            self.hide()
            if not self.engine.settings.get("tray_explained"):
                self.engine.save_setting("tray_explained", True)
                self.tray.showMessage(
                    "ClearScan is still running",
                    f"It checks {'Downloads and ' if self.watcher else ''}drives you plug in. "
                    "Right-click this icon to quit. You can change this under Settings."
                    if self.drives.automatic
                    else "It watches Downloads. Right-click this icon to quit. You can change this "
                    "under Settings.",
                )
            return
        infected = self.drives.blocked_with_threats()
        if infected and not shutting_down and not confirm(
            self,
            "Blocked drive",
            f"Quit and unblock {infected}?",
            "There are still threats on it, and the block ends when ClearScan quits. It is safer "
            "to eject the drive or quarantine the files first.",
            "Quit and unblock",
            danger=True,
        ):
            event.ignore()
            self._leaving, self.restart_exe = False, None
            return
        if self.job is not None:
            if not shutting_down and not confirm(
                self,
                "Scan in progress",
                "Stop the scan and close ClearScan?",
                "Threats found so far are written to the history log.",
                "Stop and close",
            ):
                event.ignore()
                self._leaving, self.restart_exe = False, None
                return
            if self.job is not None:  # it may have finished while the question was open
                self.timer.stop()
                self.job.cancel()
                self.job.wait(5)
                self._collect()
                self.engine.record_scan(self.scan_name, self.job.progress(), self._new)
                self.job = None
        # Before anything is taken down, so that ClearScan can stay open if it does not work.
        if self.restart_exe and (problem := self.app_updates.install()):
            event.ignore()
            self._leaving, self.restart_exe = False, None
            self.bring_forward()
            self.app_updates.failed_to_install(problem)
            return
        self.closing.emit()
        self._stopping.set()
        self.app_updates.closing()
        if self.watcher:
            self.watcher.stop()
            self.watcher = None
        self.panel.hide()
        self.tray.hide()
        visible = self.isVisible()
        self.hide()
        QThreadPool.globalInstance().waitForDone()  # never quit halfway through moving a file
        self.drives.close_all()
        problem = self.app_updates.install()
        if problem and visible:
            tell(self, "Update", problem)
        self.finished = True
        event.accept()
        self.closed.emit()


def tidy_memory_on_this_thread(app: QApplication) -> None:
    """Python removes groups of unused objects on whichever thread happens to trigger it. If that
    is a scan thread and the group holds Qt objects, the program can crash."""
    gc.disable()
    app.tidy = QTimer(app)
    app.tidy.setInterval(10 * 1000)
    app.tidy.timeout.connect(gc.collect)
    app.tidy.start()


def build_app() -> QApplication:
    if sys.platform == "win32":
        # Gives ClearScan its own taskbar button and icon instead of one guessed from the .exe.
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ClearScan.Scanner")
    app = QApplication.instance() or QApplication(sys.argv[:1])
    tidy_memory_on_this_thread(app)
    app.setStyle("Fusion")
    theme.follow_windows()
    theme.use("system")  # until the main window has read the settings
    app.setApplicationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)  # the window may be hidden while watching Downloads
    app.setWindowIcon(QIcon(str(paths.resource_dir() / "assets" / "clearscan.ico")))
    return app


UNREACHABLE = {
    "denied": "ClearScan is already open as administrator. Use that window, or close it first.",
    "silent": "ClearScan is already open but does not answer. Wait a moment and try again. If that "
    "does not help, end ClearScan in Task Manager.",
}


def install_pending(args: list[str]) -> bool:
    """Finish an update that was waiting when Windows was shut down. True if it restarted."""
    exe = updater.own_exe()
    update = updater.pending(exe) if exe else None
    if not update:
        return False
    log = History(paths.data_dir() / "scan_history.log")
    try:
        updater.install(update, exe)
    except UpdateError as exc:
        log.write("UPDATE FAILED", str(exc))
        return False
    log.write("APP UPDATE", f"Version {update.version} installed")
    updater.restart(exe, args)
    return True


def report_crashes(window: MainWindow) -> None:
    """An error in one button must not end the program and lose the results, as Qt would do."""

    def report(kind, error, trace) -> None:
        where = traceback.extract_tb(trace)[-1:] if trace else []
        place = "".join(f" ({Path(f.filename).name}:{f.lineno})" for f in where)
        window.engine.history.write("PROBLEM", f"{kind.__name__}: {error}{place}")
        if not window.told_of_problem:
            window.told_of_problem = True  # not once per timer tick
            tell(window, "Something went wrong", "That did not work. ClearScan is still running.",
                 f"{kind.__name__}: {error}{place}")
            window.told_of_problem = False

    sys.excepthook = report


def run_app(args: list[str]) -> int:
    app = build_app()
    try:
        single = SingleInstance(paths.data_dir())
        state = single.hand_over(args)
        if state == "sent":
            return 0
        if state != "first":
            if "--tray" not in args:
                QMessageBox.information(None, APP_NAME, UNREACHABLE[state])
            return 1
        if install_pending(args):
            single.close()
            return 0
        exe = updater.own_exe()
        if older := older_copy(updater._old(exe) if exe else None):
            single.close()
            version, file = older
            if "--tray" not in args:
                QMessageBox.information(
                    None, APP_NAME,
                    f"ClearScan {version} is already open, from {paths.shown(str(Path(file).parent))}."
                    " Close it first: right-click its icon next to the clock and choose Quit. Then"
                    " start this one again.",
                )
            return 1
        engine = Engine()
    except Exception as exc:  # noqa: BLE001 - without this, a windowed .exe would just vanish
        QMessageBox.critical(None, APP_NAME, f"ClearScan could not start.\n\n{exc}")
        return 1
    window = MainWindow(engine)
    report_crashes(window)
    window.closing.connect(single.stop_listening)
    window.closed.connect(app.quit)
    single.listen(window.handle)
    if exe := updater.own_exe():
        QTimer.singleShot(5000, lambda: updater.clean_up(exe))  # the old version needs to close

    def begin() -> None:
        window.handle(args)
        window.update_if_due()
        window.app_updates.welcome()
        window.app_updates.check()
        if engine.problems and window.isVisible():
            tell(window, APP_NAME, "Some of ClearScan's files were damaged.", "\n".join(engine.problems))

    QTimer.singleShot(0, begin)
    code = app.exec()
    engine.close()
    single.close()
    if window.restart_exe:
        updater.restart(window.restart_exe, window.restart_args)
    if not online_pool().waitForDone(1000):
        os._exit(code)  # still waiting for a slow server; Python would wait for it too
    return code
