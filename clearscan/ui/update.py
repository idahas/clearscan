"""Updates of ClearScan itself, as the user sees them.

Either ClearScan asks before it downloads anything, or, if the user chose that, it installs
updates by itself. In both cases it restarts only when that interrupts nothing.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from .. import __version__, paths, updater
from ..updater import Update, UpdateError, UpdateStopped
from .widgets import Card, button, in_background, label, plural

if TYPE_CHECKING:
    from .window import MainWindow

ASK, AUTO, OFF = "ask", "auto", "off"
ASK_AGAIN = timedelta(hours=24)  # after "Later"
WIDTH = 480
COUNTDOWN = 30  # seconds to say no to a restart that ClearScan starts by itself

Choice = tuple[str, Callable[[], object]]  # the text of a button and what it does


def whats_new() -> str:
    """What this version brings. The same text is published with the update."""
    try:
        return (paths.resource_dir() / "data" / "whats_new.txt").read_text("utf-8").strip()
    except OSError:
        return ""


def megabytes(size: int) -> str:
    return f"{max(1, round(size / 1e6))} MB"


class UpdateWindow(QDialog):
    """One small window for the whole way: offer, download, restart, and what is new."""

    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setObjectName("page")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.setWindowTitle("ClearScan update")
        self.setFixedWidth(WIDTH)
        self._yes: Callable[[], object] = self.hide
        self._no: Callable[[], object] = self.hide
        self._closed: Callable[[], object] = self.hide

        body = QVBoxLayout(self)
        body.setContentsMargins(24, 22, 24, 20)
        body.setSpacing(14)
        head = QHBoxLayout()
        head.setSpacing(16)
        picture = label()
        picture.setPixmap(QApplication.windowIcon().pixmap(48, 48))
        head.addWidget(picture, 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(4)
        self.heading = label(wrap=True)
        self.heading.setStyleSheet("font-size: 20px; font-weight: 600;")
        self.text = label(name="muted", wrap=True)
        words.addWidget(self.heading)
        words.addWidget(self.text)
        head.addLayout(words, 1)
        body.addLayout(head)

        self.news = Card()
        self.notes = label(wrap=True)
        self.news.body.addWidget(self.notes)
        body.addWidget(self.news)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(12)
        self.bar.setAccessibleName("Download progress")
        body.addWidget(self.bar)
        self.always = QCheckBox("From now on, install updates without asking")
        body.addWidget(self.always)
        line = QHBoxLayout()
        line.setSpacing(10)
        line.addStretch(1)
        self.no = button("", lambda: self._no())
        self.yes = button("", lambda: self._yes(), "primary")
        line.addWidget(self.no)
        line.addWidget(self.yes)
        body.addLayout(line)

    def say(
        self,
        heading: str,
        text: str,
        yes: Choice,
        no: Choice | None = None,
        closed: Callable[[], object] | None = None,
        notes: str = "",
        percent: int | None = None,
        choice: bool = False,
    ) -> None:
        """closed is what Esc and the X in the corner do; normally the same as "no"."""
        self.heading.setText(heading)
        self.text.setText(text)
        self.notes.setText(notes)
        self.news.setVisible(bool(notes))
        self.bar.setVisible(percent is not None)
        self.bar.setValue(percent or 0)
        self.always.setVisible(choice)
        self.yes.setText(yes[0])
        self.no.setText(no[0] if no else "")
        self.no.setVisible(no is not None)
        self._yes = yes[1]
        self._no = no[1] if no else self.hide
        self._closed = closed or self._no
        self.yes.setDefault(True)
        self._fit()

    def _fit(self) -> None:
        """Exactly as high as the text needs. Qt itself guesses wrong for text in several lines."""
        for widget in (self, *self.findChildren(QWidget)):
            widget.ensurePolished()  # the fonts are known only after this
        layout = self.layout()
        layout.invalidate()
        layout.activate()
        self.setFixedHeight(layout.totalHeightForWidth(self.width()))

    def appear(self, take_focus: bool = True) -> None:
        """Without the focus, what the user types in another program stays there."""
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, not take_focus)
        self.show()
        if take_focus:
            self.raise_()
            self.activateWindow()
            self.yes.setFocus()

    def reject(self) -> None:
        self._closed()
        self.hide()


class AppUpdates(QWidget):
    """Never shown itself; decides what happens when."""

    _progress = pyqtSignal(int)  # percent, sent from the download thread

    def __init__(self, window: MainWindow):
        super().__init__(window)
        self.hide()
        self.window_ = window
        self.view = UpdateWindow(window)
        self.offered: Update | None = None  # known, but not downloaded
        self.ready: Update | None = None  # downloaded; installed at the latest when quitting
        self.agreed = False  # the user said yes to this update, including the restart
        self.downloading = False
        self._percent = 0
        self._checking = False
        self._to_show = False  # offered next to the clock; shown once the window is open
        self._cancel = threading.Event()
        self._closing = threading.Event()
        self._left = 0  # seconds of the countdown; 0 when there is none
        self._progress.connect(self._downloaded)
        self.wait = QTimer(self)
        self.wait.setInterval(1000)
        self.wait.timeout.connect(self._try_restart)

    # ----------------------------------------------------------- choices

    @property
    def mode(self) -> str:
        settings = self.window_.engine.settings
        if not settings.get("app_updates", True):
            return OFF
        return AUTO if settings.get("update_mode") == AUTO else ASK

    def set_mode(self, mode: str) -> None:
        if mode == self.mode:
            return
        engine = self.window_.engine
        engine.save_setting("app_updates", mode != OFF)
        if mode != OFF:
            engine.save_setting("update_mode", mode)
        engine.history.write("SETTING", f"Updates to ClearScan: {mode}")
        if mode == OFF:
            self._drop()
        elif mode == AUTO and self.ready:
            self.wait.start()
        elif mode == AUTO and self.offered:
            self._download()

    def _drop(self) -> None:
        self._cancel.set()
        self.wait.stop()
        self.offered = self.ready = None
        self.agreed = self._to_show = False
        self.view.hide()
        self._show_card()
        exe = updater.own_exe()
        if exe and not self.downloading:  # otherwise once the download has ended
            updater.discard(exe)

    # ---------------------------------------------------------- checking

    def check(self, report: Callable[[str], None] | None = None) -> None:
        """Look for a newer ClearScan. report is set when the user asked for it."""
        say = report or (lambda text: None)
        if not updater.own_exe():
            say("Only the built ClearScan.exe can update itself.")
            return
        if self.downloading:
            if report and self.offered and not self._cancel.is_set():
                self._show_download()
            else:
                say("The last download is still being stopped. Try again in a moment.")
            return
        if self._checking or (not report and self.mode == OFF):
            return
        self._checking = True
        say("Looking for a new version…")

        def done(update: Update | None, error: Exception | None) -> None:
            self._checking = False
            if not report and self.mode == OFF:
                return  # switched off in the meantime
            if error:
                say(f"No update. {error}" if isinstance(error, UpdateError) else str(error))
                if report or not isinstance(error, UpdateError):
                    self.window_.engine.history.write("UPDATE FAILED", str(error))
            elif update is None:
                say(f"Version {__version__} is the newest.")
            elif self.downloading:
                return  # begun while this was looking
            elif update == self.ready:
                say(f"Version {update.version} is ready.")
                if report:
                    self._show_ready("")
            else:
                say(f"Version {update.version} is available.")
                self.offered = update
                self._show_card()
                if report:
                    self.show_offer()
                elif self.mode == ASK:
                    self._ask()
                elif not self._tried(update):
                    self._download()

        in_background(self, updater.find, done, online=True)

    def _tried(self, update: Update) -> bool:
        """ClearScan has restarted for this version before. If that did not change anything,
        doing it again would go on for ever; from then on it is up to the user."""
        return self.window_.engine.settings.get("update_tried") == update.version

    # ------------------------------------------------------------ asking

    def _ask(self) -> None:
        """Once a day at most, and never in the middle of something."""
        window, update = self.window_, self.offered
        if not window.resident or self._asked_lately(update):
            return
        if window.out_of_sight:
            if not window.tray.isVisible():
                return
            self._to_show = True
            window.tray.showMessage(
                f"ClearScan {update.version} is available", "Click to see what is new."
            )
        elif window.interrupts():
            return
        else:
            self.show_offer()
        window.engine.save_setting(
            "update_asked",
            {"version": update.version, "when": datetime.now().isoformat(timespec="seconds")},
        )

    def _asked_lately(self, update: Update) -> bool:
        asked = self.window_.engine.settings.get("update_asked")
        try:
            passed = datetime.now() - datetime.fromisoformat(asked["when"])
            return asked["version"] == update.version and timedelta() <= passed < ASK_AGAIN
        except (KeyError, TypeError, ValueError):
            return False

    def window_opened(self) -> None:
        if self._to_show:
            self.show_offer()

    def show_offer(self) -> None:
        self._to_show = False
        update = self.offered
        if not update:
            return
        self.view.always.setChecked(self.mode == AUTO)
        self.view.say(
            f"ClearScan {update.version} is available",
            f"You have {__version__}. The download is {megabytes(update.size)}. ClearScan "
            "restarts by itself afterwards.",
            ("Update and restart", self._accept),
            ("Later", self.view.hide),
            notes=update.notes,
            choice=True,
        )
        self.view.appear()

    def _accept(self) -> None:
        if self.view.always.isChecked():
            self.set_mode(AUTO)
        elif self.mode == AUTO:
            self.set_mode(ASK)
        self._start_agreed()

    def _start_agreed(self) -> None:
        self.agreed = True
        self._download()
        if self.downloading:
            self._show_download()

    # ------------------------------------------------------- downloading

    def _download(self) -> None:
        self._cancel.clear()
        update, exe = self.offered, updater.own_exe()
        if self.downloading or not update or not exe:
            return  # one that was being stopped just now either goes on or starts again
        self.downloading, self.ready, self._percent = True, None, 0
        self.wait.stop()
        self._show_card()

        def stop() -> bool:
            return self._cancel.is_set() or self._closing.is_set()

        def done(_: object, error: Exception | None) -> None:
            self.downloading = False
            if self._cancel.is_set():
                updater.discard(exe)
                self._show_card()
            elif isinstance(error, UpdateStopped):
                self._download()  # wanted again after all
            elif error:
                self.window_.engine.history.write("UPDATE FAILED", str(error))
                self._show_card()
                if self.agreed:
                    self._show_failure(str(error))
            else:
                self.ready, self.offered = update, None
                self.window_.engine.history.write(
                    "APP UPDATE", f"Version {update.version} downloaded"
                )
                self._show_card()
                self._left = 0
                self.wait.start()
                self._try_restart()

        in_background(
            self,
            lambda: updater.download(update, exe, stop, self._progress.emit),
            done,
            online=True,
        )

    def _show_download(self) -> None:
        if not self.offered:
            return
        self.view.say(
            f"Downloading ClearScan {self.offered.version}",
            "You can keep working."
            + (" ClearScan restarts when this is done." if self.agreed else ""),
            ("Hide", self.view.hide),
            ("Cancel", self._stop),
            closed=self.view.hide,
            percent=self._percent,
        )
        self.view.appear()

    def _downloaded(self, percent: int) -> None:
        self._percent = percent
        if self.downloading and self.offered and not self._cancel.is_set():
            self.view.bar.setValue(percent)
            self.window_.home.update_text(
                f"Downloading ClearScan {self.offered.version}: {percent}%"
            )

    def _stop(self) -> None:
        self._cancel.set()
        self.agreed = False
        self.view.hide()
        self._show_card()

    def _show_failure(self, problem: str) -> None:
        self.view.say(
            "The update did not work",
            f"{problem} You still have version {__version__}, which keeps working.",
            ("Try again", self._start_agreed),
            ("Close", self.view.hide),
        )
        self.view.appear()

    # -------------------------------------------------------- restarting

    def _try_restart(self) -> None:
        """Every second while a version is ready: restart as soon as that disturbs nothing."""
        window, update = self.window_, self.ready
        wanted = self.agreed or (self.mode == AUTO and update and not self._tried(update))
        if not update or not wanted or not window.resident:
            self.wait.stop()  # it is installed when ClearScan quits
            return
        if reason := window.interrupts():
            self._left = 0
            if not self.agreed:
                self.view.hide()
            elif self.view.text.text() != self._waiting(reason):
                self._show_ready(reason)
        elif self.agreed or not window.isVisible():
            self.restart()
        elif not window.isMinimized():
            self._count_down()

    def _count_down(self) -> None:
        if self._left == 1:
            self.restart()
            return
        first = not self._left
        self._left = COUNTDOWN if first else self._left - 1
        text = f"ClearScan restarts in {plural(self._left, 'second')} to finish the update."
        if first:
            self.view.say(
                f"ClearScan {self.ready.version} is ready",
                text,
                ("Restart now", self.restart),
                ("Not now", self._postpone),
                notes=self.ready.notes,
            )
            self.view.appear(take_focus=False)
        self.view.text.setText(text)

    @staticmethod
    def _waiting(reason: str) -> str:
        return (
            f"ClearScan has not restarted yet, because {reason}. It restarts by itself after that."
            if reason
            else "It is installed when ClearScan restarts or when you quit it."
        )

    def _show_ready(self, reason: str) -> None:
        self.view.say(
            f"ClearScan {self.ready.version} is ready",
            self._waiting(reason),
            ("Restart now", self.restart),
            ("Not now", self._postpone),
            notes=self.ready.notes,
        )
        self.view.appear()

    def _postpone(self) -> None:
        self.wait.stop()
        self.agreed, self._left = False, 0
        self.view.hide()

    def restart(self) -> None:
        if not self.ready:
            return
        window = self.window_
        self._postpone()
        window.engine.save_setting("update_tried", self.ready.version)
        window.restart_exe = updater.own_exe()
        window.restart_args = [] if window.isVisible() else ["--tray"]
        window.leave()

    def install(self) -> str:
        """Put a downloaded version in place. Returns what went wrong, or ""."""
        update, exe = self.ready, updater.own_exe()
        if not update or not exe:
            return ""
        self.ready = None
        history = self.window_.engine.history
        try:
            updater.install(update, exe)
        except UpdateError as exc:
            self.offered = update  # can be tried again
            history.write("UPDATE FAILED", str(exc))
            return str(exc)
        history.write("APP UPDATE", f"Version {update.version} installed")
        return ""

    def failed_to_install(self, problem: str) -> None:
        """Instead of restarting, ClearScan has stayed open."""
        self._show_card()
        self._show_failure(problem)

    def closing(self) -> None:
        self._closing.set()
        self.wait.stop()
        self.view.hide()

    # ----------------------------------------------------------- showing

    def _show_card(self) -> None:
        home = self.window_.home
        if self.ready:
            text = f"ClearScan {self.ready.version} is ready. It is installed when you quit."
            home.show_update(text, "Restart now", self.restart)
        elif self.offered and self.downloading and not self._cancel.is_set():
            text = f"Downloading ClearScan {self.offered.version}"
            home.show_update(text, "Show", self._show_download)
        elif self.offered:
            text = f"ClearScan {self.offered.version} is available."
            home.show_update(text, "See what is new", self.show_offer)
        else:
            home.new_version.hide()

    def welcome(self) -> None:
        """Say once, after an update, that it worked and what is new."""
        window = self.window_
        settings = window.engine.settings
        if settings.get("version") == __version__:
            return
        if settings:  # otherwise ClearScan is used for the first time
            if window.out_of_sight:
                if not window.resident or not window.tray.isVisible():
                    return  # next time
                window.tray.showMessage(
                    f"ClearScan was updated to {__version__}", "It is running again."
                )
            elif window.interrupts():
                return
            else:
                self.view.say(
                    f"ClearScan was updated to {__version__}",
                    "Your settings, quarantine and history are unchanged.",
                    ("OK", self.view.hide),
                    notes=whats_new(),
                )
                self.view.appear()
        window.engine.save_setting("version", __version__)
