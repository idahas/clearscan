"""The Settings screen. Every switch that changes Windows itself is off until the user flips it."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from PyQt6.QtWidgets import QCheckBox, QLabel, QRadioButton

from .. import __version__, paths, winsetup
from . import theme
from .update import ASK, AUTO, OFF
from .widgets import Card, Page, button, in_background, label, row

if TYPE_CHECKING:
    from .window import MainWindow


def own_exe() -> str | None:
    """Windows can only be pointed at the built .exe, not at a run from source."""
    return sys.executable if getattr(sys, "frozen", False) else None


class SettingsPage(Page):
    def __init__(self, window: MainWindow):
        super().__init__("Settings", "Changes are saved straight away.")
        self.window_ = window
        self.exe = own_exe()
        self._filling = False

        self.notice = label(name="notice", wrap=True)
        self.notice.hide()
        self.body.addWidget(self.notice)  # above the scrolling part, so it is always in view
        self.list = self.scrolling(10)

        card = self._card("Protection while ClearScan is open")
        self.watch = self._switch(
            card,
            "Check new files in Downloads",
            "Files are checked as they arrive. ClearScan stays next to the clock when you close "
            "its window. It warns you; it does not block or remove anything by itself.",
        )
        self.scan_drives = self._switch(
            card,
            "Scan USB sticks and other drives when they are plugged in",
            "Also memory cards and external disks. ClearScan stays next to the clock when you "
            "close its window.",
        )
        self.block_drives = self._switch(
            card,
            "Block a drive when threats are found on it",
            "After the scan, no program can open anything on it until you have decided what to "
            "do. While the scan is still running, the drive is open.",
        )
        self.startup = self._switch(
            card, "Start with Windows", "So that all this still works after a restart."
        )
        self.watch.toggled.connect(self._watch_toggled)
        self.scan_drives.toggled.connect(self._scan_drives_toggled)
        self.block_drives.toggled.connect(self._block_drives_toggled)
        self.startup.toggled.connect(lambda on: self._windows("start_with_windows", on))

        card = self._card("Convenience")
        self.weekly = self._switch(
            card,
            "Weekly Quick Scan",
            "Sundays at 12:00, or later if the computer was off. You only hear about it if "
            "something is found.",
        )
        self.menu = self._switch(
            card,
            "“Scan with ClearScan” in File Explorer",
            "Right-click any file or folder. On Windows 11 it is under “Show more options”.",
        )
        self.weekly.toggled.connect(lambda on: self._windows("weekly_scan", on))
        self.menu.toggled.connect(lambda on: self._windows("context_menu", on))
        self.auto = self._switch(
            card,
            "Update the malware lists once a day",
            "Happens while ClearScan is open. Also uses MalwareBazaar if you entered a key under "
            "Malware list.",
        )
        self.auto.toggled.connect(self._auto_toggled)

        card = self._card("Updates to ClearScan")
        card.body.addWidget(
            label(
                f"You have version {__version__}. New versions come from ClearScan's GitHub page "
                "and are checked before they are installed.",
                "muted",
                wrap=True,
            )
        )
        self.update_modes: dict[str, QRadioButton] = {}
        for mode, text in (
            (ASK, "Ask me first"),
            (AUTO, "Install and restart without asking, when that interrupts nothing"),
            (OFF, "Do not look for updates"),
        ):
            choice = self.update_modes[mode] = QRadioButton(text)
            choice.setAccessibleDescription("Updates to ClearScan")
            choice.toggled.connect(lambda on, mode=mode: on and self._updates_chosen(mode))
            card.body.addWidget(choice)
        self.check_now = button(
            "Look for a new version", lambda: window.app_updates.check(self._say)
        )
        card.body.addLayout(row(self.check_now, None))

        card = self._card("Appearance")
        self.looks: dict[str, QRadioButton] = {}
        for look, text in (
            ("system", "Same as Windows"),
            ("light", "Light"),
            ("dark", "Dark"),
            ("black", "Black, for OLED screens"),
        ):
            self.looks[look] = QRadioButton(text)
            self.looks[look].setAccessibleDescription("Appearance")
            self.looks[look].toggled.connect(lambda on, look=look: on and self._look_chosen(look))
        line = row(*self.looks.values(), None)
        line.setSpacing(28)
        card.body.addLayout(line)

        self.recheck = button("Check every file again next time", self._forget)
        self.list.addLayout(row(self.recheck, None))
        self.list.addWidget(
            label(
                "ClearScan skips files it found clean before, as long as neither the file nor "
                "the malware list and rules have changed.",
                "muted",
                wrap=True,
            )
        )
        self.list.addStretch(1)
        self._features = {
            "start_with_windows": self.startup,
            "weekly_scan": self.weekly,
            "context_menu": self.menu,
        }

    def _card(self, title: str) -> Card:
        card = Card()
        heading = label(title)
        heading.setStyleSheet("font-size: 17px; font-weight: 600;")
        card.body.addWidget(heading)
        self.list.addWidget(card)
        return card

    def _switch(self, card: Card, title: str, text: str) -> QCheckBox:
        box = QCheckBox(title.replace("&", "&&"))
        box.setStyleSheet("font-weight: 600;")
        box.setAccessibleDescription(text)
        detail: QLabel = label(text, "muted", wrap=True)
        detail.setContentsMargins(24, 0, 0, 6)
        card.body.addWidget(box)
        card.body.addWidget(detail)
        return box

    def refresh(self) -> None:
        settings = self.window_.engine.settings
        self._set(self.watch, bool(settings.get("watch_downloads")))
        self._set(self.scan_drives, self.window_.drives.automatic)
        self._set(self.block_drives, bool(settings.get("block_drives", True)))
        self.scan_drives.setEnabled(paths.IS_WINDOWS)
        self.block_drives.setEnabled(self.window_.drives.automatic)
        self._set(self.auto, bool(settings.get("auto_update", True)))
        self._filling = True
        self.update_modes[self.window_.app_updates.mode].setChecked(True)
        self.looks[theme.known(settings.get("appearance"))].setChecked(True)
        self._filling = False
        self.notice.hide()
        if not self.exe:
            for box in self._features.values():
                box.setEnabled(False)
            self._say("The switches that change Windows work in ClearScan.exe only.")
            return
        for box in self._features.values():
            box.setEnabled(False)  # until Windows has told us how they are set
        exe = self.exe

        def done(states: dict[str, str] | None, error: Exception | None) -> None:
            if states is None:
                self._say(f"Windows did not say how these are set: {error}")
                return
            for feature, box in self._features.items():
                self._set(box, states[feature] == "on")
                box.setEnabled(True)
            # Useless with nothing to do, but an old entry must still be removable.
            set_before = states["start_with_windows"] != "off"
            self.startup.setEnabled(self.window_.background or set_before)
            if "moved" in states.values():
                self._say(
                    "ClearScan.exe has moved since some of these were switched on, so they point "
                    "to the old place. Switch them on again to fix that."
                )

        in_background(self, lambda: {f: winsetup.state(f, exe) for f in self._features}, done)

    def _set(self, box: QCheckBox, on: bool) -> None:
        self._filling = True
        box.setChecked(on)
        self._filling = False

    def _say(self, text: str) -> None:
        self.notice.setText(text)
        self.notice.show()

    def _watch_toggled(self, on: bool) -> None:
        if self._filling:
            return
        problem = self.window_.set_watching(on)
        if problem:
            self._set(self.watch, False)
            self._say(problem)
            return
        self._background_changed()

    def _scan_drives_toggled(self, on: bool) -> None:
        if not self._filling:
            self.window_.set_scan_drives(on)
            self.block_drives.setEnabled(on)
            self._background_changed()

    def _block_drives_toggled(self, on: bool) -> None:
        if not self._filling:
            self.window_.engine.save_setting("block_drives", on)
            self.window_.engine.history.write(
                "SETTING", f"{self.block_drives.text()}: {'on' if on else 'off'}"
            )

    def _background_changed(self) -> None:
        if self.exe:
            needed = self.window_.background
            self.startup.setEnabled(needed)
            if not needed and self.startup.isChecked():
                self.startup.setChecked(False)  # nothing left to do at start-up

    def _auto_toggled(self, on: bool) -> None:
        if not self._filling:
            self.window_.engine.save_setting("auto_update", on)
            if on:
                self.window_.update_if_due()

    def _updates_chosen(self, mode: str) -> None:
        if not self._filling:
            self.window_.app_updates.set_mode(mode)

    def _look_chosen(self, look: str) -> None:
        if not self._filling:
            self.window_.engine.save_setting("appearance", look)
            theme.use(look)

    def _windows(self, feature: str, on: bool) -> None:
        if self._filling or not self.exe:
            return
        box, exe = self._features[feature], self.exe
        box.setEnabled(False)

        def done(_: object, error: Exception | None) -> None:
            box.setEnabled(feature != "start_with_windows" or self.window_.background)
            if error:
                self._set(box, not on)
                self._say(str(error))
            else:
                self.notice.hide()
                self.window_.engine.history.write(
                    "SETTING", f"{box.text()}: {'on' if on else 'off'}"
                )

        in_background(
            self,
            lambda: winsetup.enable(feature, exe) if on else winsetup.disable(feature),
            done,
        )

    def _forget(self) -> None:
        self.window_.engine.cache.clear()
        self._say("Done. The next scan checks every file from scratch.")
