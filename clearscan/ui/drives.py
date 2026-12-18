"""The Drives screen, and everything that happens when an external drive is plugged in.

A new drive is scanned. If something is found, the drive is blocked until the user has decided
what to do. Nothing on it is changed or ejected without a click.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import QVBoxLayout

from .. import drives, paths
from ..drives import Drive, DriveError
from ..scanner import Progress, Threat
from .widgets import Card, Page, button, in_background, label, plural, row

if TYPE_CHECKING:
    from .window import MainWindow


def root_of(path: str) -> str:
    return os.path.splitdrive(paths.absolute(path))[0].upper() + "\\"


def size_text(size: int) -> str:
    return f"{size / 1e12:.1f} TB" if size >= 1e12 else f"{max(size / 1e9, 0.1):.3g} GB"


@dataclass(eq=False)
class State:
    drive: Drive
    note: str = "Not scanned."
    block: drives.Block | None = None
    automatic: bool = False  # blocked by ClearScan, not by the user
    busy: bool = False  # being blocked, opened or ejected right now
    eject_next: bool = False  # as soon as its scan has stopped
    asked: bool = False  # the user wants it scanned, so it may be unblocked for that


class DriveCard(Card):
    """One connected drive on the Drives screen."""

    def __init__(self, page: DrivesPage, root: str):
        super().__init__()
        self.title = label(wrap=True)
        self.title.setStyleSheet("font-size: 17px; font-weight: 600;")
        self.text = label(name="muted", wrap=True)
        self.scan = button("Scan now", lambda: page.scan_now(root))
        self.block = button("Block", lambda: page.toggle_block(root))
        self.eject = button("Eject", lambda: page.eject(root))
        self.body.addWidget(self.title)
        self.body.addWidget(self.text)
        self.body.addLayout(row(self.scan, self.block, self.eject, None))


class FoundOnDrive(Card):
    """On the results screen: block and eject for the drive that the listed threats are on."""

    def __init__(self, window: MainWindow):
        super().__init__()
        self.root = ""
        self.body.setContentsMargins(20, 8, 12, 8)  # the list below needs the room
        self.text = label(wrap=True)
        self.notice = label(name="muted", wrap=True)
        self.block = button("Block drive", lambda: window.drives.toggle_block(self.root))
        self.eject = button("Eject drive", lambda: window.drives.eject(self.root))
        line = row(self.text, self.block, self.eject)
        line.setStretch(0, 1)
        self.body.addLayout(line)
        self.body.addWidget(self.notice)
        self.hide()

    def show_drive(self, state: State | None, notice: str) -> None:
        self.setVisible(state is not None)
        if not state:
            return
        self.root = state.drive.root
        title = state.drive.title
        self.text.setText(
            f"{title} is blocked, so nothing on it can be opened. Quarantine and delete still work."
            if state.block
            else f"These threats are on {title}. Do not open its files."
        )
        self.notice.setText(notice)
        self.notice.setVisible(bool(notice))
        self.block.setText("Unblock" if state.block else "Block drive")
        self.block.setEnabled(not state.busy)
        self.eject.setEnabled(not state.busy)


class DrivesPage(Page):
    # Sent from the thread that watches for drives
    _known = pyqtSignal(object)
    _added = pyqtSignal(object)
    _removed = pyqtSignal(str)

    def __init__(self, window: MainWindow):
        super().__init__("Drives")
        self.window_ = window
        self.states: dict[str, State] = {}
        self.waiting: list[str] = []  # to be scanned once nothing else is going on
        self._held: set[str] = set()  # blocked, so the watcher cannot look at them
        self._cards: dict[str, DriveCard] = {}

        self.notice = label(name="notice", wrap=True)
        self.notice.hide()
        self.body.addWidget(self.notice)
        content = self.scrolling()
        self.list = QVBoxLayout()
        self.list.setSpacing(14)
        content.addLayout(self.list)
        self.empty = label("No USB stick, memory card or external disk is connected.", wrap=True)
        content.addWidget(self.empty)
        content.addWidget(
            label(
                "Blocking closes a drive to every program. It ends when you unblock the drive or "
                "quit ClearScan. Phones and cameras that do not get a drive letter cannot be "
                "scanned.",
                "muted",
                wrap=True,
            )
        )
        content.addStretch(1)

        self._known.connect(self._drive_known)
        self._added.connect(self._drive_added)
        self._removed.connect(self._drive_removed)
        self.watcher = drives.DriveWatcher(
            self._known.emit, self._added.emit, self._removed.emit, self._held
        )

    def start(self) -> None:
        self.watcher.start()

    def close_all(self) -> None:
        self.watcher.stop()
        for state in self.states.values():
            self._release(state)

    @property
    def automatic(self) -> bool:
        return paths.IS_WINDOWS and bool(self.window_.engine.settings.get("scan_drives", True))

    def is_blocked(self, path: str) -> bool:
        state = self.states.get(root_of(path))
        return bool(state and state.block)

    def is_busy(self, threats: list[Threat]) -> bool:
        roots = {root_of(t.path) for t in threats}
        return any(s.busy for r, s in self.states.items() if r in roots)

    def blocked_with_threats(self) -> str:
        return ", ".join(
            s.drive.title for r, s in sorted(self.states.items()) if s.block and self._threats_on(r)
        )

    # ------------------------------------------------------- coming and going

    def _drive_known(self, drive: Drive) -> None:
        if self.window_.finished:
            return
        self.states[drive.root] = State(
            drive, "It was already connected when ClearScan started, so it was not scanned."
        )
        self.refresh()

    def _drive_added(self, drive: Drive) -> None:
        if self.window_.finished:
            return
        self.states[drive.root] = State(drive)
        self._log("DRIVE CONNECTED", drive)
        self._say("")
        if self.automatic:
            self.waiting.append(drive.root)
            self.scan_next()
        self.refresh()

    def _drive_removed(self, root: str) -> None:
        state = self.states.pop(root, None)
        if not state:
            return
        self._release(state)
        self.waiting = [r for r in self.waiting if r != root]
        self._log("DRIVE REMOVED", state.drive)
        self.window_.drive_gone(state.drive)
        self.refresh()

    # -------------------------------------------------------------- scanning

    def scan_now(self, root: str) -> None:
        state = self.states.get(root)
        if not state or state.busy:
            return
        state.asked = True
        if root not in self.waiting:
            self.waiting.append(root)
        self.scan_next()
        self.refresh()

    def scan_next(self) -> None:
        """Scan the next waiting drive, unless something else is going on."""
        for root in list(self.waiting):
            state = self.states[root]
            if state.busy:
                continue  # its turn comes when that is done
            if not self.window_.is_free():
                return
            self.waiting.remove(root)
            asked, state.asked = state.asked, False
            if asked:
                self.unblock(root)
            if not state.block:
                self.window_.scan_drive(state.drive, asked)

    def scan_finished(self, drive: Drive, p: Progress) -> None:
        state = self.states.get(drive.root)
        if not state or state.drive != drive:
            return
        found = self._threats_on(drive.root)
        state.note = f"{plural(p.checked, 'file')} checked, {plural(found, 'threat')} found."
        if p.cancelled:
            state.note = f"Scan stopped early. {state.note}"
        elif p.partial:
            state.note = f"The scan did not cover everything. {state.note}"
        if state.eject_next:
            state.eject_next = False
            self.eject(drive.root, then_block=True)
        else:
            self._block_if_infected(state)

    # ------------------------------------------------------------- blocking

    def toggle_block(self, root: str) -> None:
        state = self.states.get(root)
        if state and state.block:
            self.unblock(root)
        elif state and not state.busy and not self._in_use_by_scan({root}):
            # Because of threats, it ends with them; blocked for another reason, it stays.
            self._start_block(state, automatic=self._threats_on(root) > 0)

    def _in_use_by_scan(self, roots: set[str]) -> bool:
        if not self.window_.scans_in(roots):
            return False
        self._say("ClearScan is checking files on this drive. Stop that scan first.")
        self.refresh()
        return True

    def _block_if_infected(self, state: State) -> None:
        wanted = self.window_.engine.settings.get("block_drives", True)
        if wanted and not state.block and not state.busy and self._threats_on(state.drive.root):
            self._start_block(state, automatic=True)

    def _start_block(self, state: State, automatic: bool) -> None:
        root = state.drive.root
        state.busy = True
        self._held.add(root)  # first, or the watcher would think that the drive was taken out
        if not automatic:
            self._say("")
        self.refresh()

        def done(block: drives.Block | None, error: Exception | None) -> None:
            state.busy = False
            if self.states.get(root) is not state:  # taken out in the meantime
                if block:
                    block.release()
                return
            if block:
                state.block, state.automatic = block, automatic
                self._log("DRIVE BLOCKED", state.drive)
            else:
                self._held.discard(root)
                self._say(f"{state.drive.title}: {error}")
                self._log("DRIVE NOT BLOCKED", state.drive, str(error))
            self.threats_changed()
            self.scan_next()

        in_background(self, lambda: drives.Block(state.drive), done)

    def unblock(self, root: str) -> None:
        state = self.states.get(root)
        if state and state.block and not state.busy:
            self._release(state)
            self._log("DRIVE UNBLOCKED", state.drive)
            self.refresh()

    def _release(self, state: State) -> None:
        if state.block:
            state.block.release()
            state.block = None
        self._held.discard(state.drive.root)

    def threats_changed(self) -> None:
        """A drive that ClearScan blocked is opened again once nothing bad is left on it."""
        for root, state in list(self.states.items()):
            if state.block and state.automatic and not self._threats_on(root):
                self.unblock(root)
        self.refresh()

    def with_access(
        self, threats: list[Threat], work: Callable[[], object]
    ) -> tuple[Callable[[], object], Callable[[], None]]:
        """Open blocked drives only while `work` runs in the background.

        Returns what to run there, and what to call on the interface thread afterwards.
        """
        roots = {root_of(t.path) for t in threats}
        opened = [s for r, s in self.states.items() if r in roots and s.block and not s.busy]
        for state in opened:
            state.busy = True
        self.refresh()

        def run() -> object:
            for state in opened:
                state.block.release()
            try:
                return work()
            finally:
                self._block_again(opened)

        def after() -> None:
            for state in opened:
                state.busy = False
                if not state.block:
                    self._say(f"{state.drive.title} is no longer blocked.")
                    self._log("DRIVE NOT BLOCKED", state.drive)
                if not state.block or self.states.get(state.drive.root) is not state:
                    self._release(state)

        return run, after

    @staticmethod
    def _block_again(states: list[State]) -> None:
        """Runs in the background. A drive that cannot be blocked again has no block after this."""
        for state in states:
            try:
                state.block = drives.Block(state.drive)
            except DriveError:
                state.block = None

    # -------------------------------------------------------------- ejecting

    def eject(self, root: str, then_block: bool = False) -> None:
        """then_block: if this fails, block what has threats on it."""
        state = self.states.get(root)
        if not state or state.busy:
            return
        # Everything on the same disk goes together, so none of it may stay blocked.
        together = [s for s in self.states.values() if s.drive.device == state.drive.device]
        if any(s.busy for s in together):
            return
        scanned = next((s for s in together if s.drive == self.window_.scanning_drive), None)
        if scanned:
            scanned.eject_next = True
            self.window_.stop_scan()
            self.refresh()
            return
        if self._in_use_by_scan({s.drive.root for s in together}):
            return
        blocked = [s for s in together if s.block]
        for s in together:
            s.busy = True
            self._held.add(s.drive.root)  # or the watcher might see it half ejected
        self._say("")
        self.refresh()

        def work() -> None:
            for s in blocked:
                s.block.release()
            try:
                drives.eject(state.drive)
            except DriveError:
                self._block_again(blocked)
                raise

        def done(_: object, error: Exception | None) -> None:
            for s in together:
                s.busy = False
                if not error or not s.block or self.states.get(s.drive.root) is not s:
                    self._release(s)
            if error:
                self._say(f"{state.drive.title}: {error}")
                self._log("NOT EJECTED", state.drive, str(error))
            else:
                state.note = "Ejected. You can take it out now."
                self._say(f"{state.drive.title} can be taken out now.")
                self._log("DRIVE EJECTED", state.drive)
            if error and then_block:
                for s in together:
                    if self.states.get(s.drive.root) is s:
                        self._block_if_infected(s)
            self.refresh()
            self.scan_next()

        in_background(self, work, done)

    # --------------------------------------------------------------- showing

    def _threats_on(self, root: str) -> int:
        return sum(root_of(t.path) == root for t in self.window_.found)

    def _log(self, event: str, drive: Drive, detail: str = "") -> None:
        more = f" | {detail}" if detail else ""
        text = f"{drive.title} ({drive.kind}, {size_text(drive.size)}){more}"
        self.window_.engine.history.write(event, text)

    def _say(self, text: str) -> None:
        self.notice.setText(text)
        self.notice.setVisible(bool(text))

    def describe(self, state: State) -> str:
        if self.window_.scanning_drive == state.drive:
            return "Stopping the scan, then ejecting…" if state.eject_next else "Being scanned now."
        if state.busy:
            return "One moment…"
        if state.drive.root in self.waiting:
            still = "Blocked. " if state.block else ""
            return f"{still}Will be scanned when ClearScan has finished what it is doing."
        return f"Blocked, so no program can open it. {state.note}" if state.block else state.note

    def refresh(self) -> None:
        self.subtitle.setText(
            "New drives are scanned when you plug them in."
            if self.automatic
            else "New drives are not scanned by themselves. You can change that under Settings."
        )
        for root in [r for r in self._cards if r not in self.states]:
            card = self._cards.pop(root)
            self.list.removeWidget(card)
            card.hide()
            card.deleteLater()
        order = sorted(self.states)
        for root in order:
            if root not in self._cards:
                self._cards[root] = DriveCard(self, root)
                self.list.insertWidget(order.index(root), self._cards[root])
            self._fill(self._cards[root], self.states[root])
        self.empty.setVisible(not self.states)
        on_drive = next((self.states[r] for r in order if self._threats_on(r)), None)
        self.window_.results.drive.show_drive(on_drive, self.notice.text())

    def _fill(self, card: DriveCard, state: State) -> None:
        drive = state.drive
        card.title.setText(drive.title)
        card.text.setText(f"{drive.kind}, {size_text(drive.size)}. {self.describe(state)}")
        idle = not state.busy and self.window_.scanning_drive != drive
        card.scan.setEnabled(idle and drive.root not in self.waiting)
        card.scan.setText("Unblock and scan" if state.block else "Scan now")
        card.block.setEnabled(idle)
        card.block.setText("Unblock" if state.block else "Block")
        card.eject.setEnabled(not state.busy and not state.eject_next)
