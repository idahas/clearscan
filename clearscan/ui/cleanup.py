"""Asks what to clean up together with malicious files: running programs and startup entries.

Only asks. Names and commands come from whoever wrote the malware, so they are always shortened,
shown as plain text, and kept from reordering the words around them.
"""

from __future__ import annotations

import html
import textwrap

from PyQt6.QtCore import QRect, Qt
from PyQt6.QtGui import QColor, QFontMetrics, QPainter, QPen
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QScrollArea,
    QSizePolicy,
    QStyle,
    QStyleOptionButton,
    QVBoxLayout,
    QWidget,
)

from .. import paths
from ..app import Plan
from ..cleanup import Program, Startup, Traces
from ..scanner import Threat
from . import theme
from .widgets import Card, PathLabel, button, label, plural, row

WIDTH = 560
TALLEST = 0.8  # of the screen
LEAST_LIST = 80  # pixels; on a very small screen the list still shows something
NAME_IN_HEADING = 280  # pixels
MOST_NAMES = 200  # of files without traces; a scan can find thousands
MIDDLE = Qt.TextElideMode.ElideMiddle


def clean(text: str, limit: int = 400) -> str:
    """One line without characters that mislead, shortened in the middle."""
    half = limit // 2
    if len(text) > limit:
        text = f"{text[:half]}…{text[-half:]}"
    return paths.shown(text)


def isolated(text: str) -> str:
    """Hebrew or Arabic letters then neither move the words around them nor change sides."""
    return f"\u200e\u2066{text}\u2069"


def tooltip(text: str) -> str:
    """The full text, in lines that fit on the screen. Qt would read it as HTML, so escape it."""
    lines = textwrap.wrap(clean(text, 2000), 90, break_on_hyphens=False)
    return f"<qt>{'<br>'.join(html.escape(line) for line in lines)}</qt>"


def line(text: str, name: str = "muted", full: str = "") -> PathLabel:
    """One line, as wide as there is room."""
    widget = PathLabel()
    widget.setObjectName(name)
    widget.show_path(isolated(clean(text)))
    widget.setToolTip(tooltip(full or text))
    return widget


class Tick(QCheckBox):
    """A tick box that shortens its text instead of stretching the window."""

    def __init__(self, text: str, spoken: str, things: tuple, full: str = ""):
        super().__init__()
        self.things = things  # what is stopped or removed if this is ticked
        self._full = isolated(clean(text))
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setAccessibleName(clean(spoken))
        self.setToolTip(tooltip(full or text))
        self.setChecked(True)
        self._show()

    def _part(self, part: QStyle.SubElement) -> QRect:
        option = QStyleOptionButton()
        self.initStyleOption(option)
        return self.style().subElementRect(part, option, self)

    def beside_box(self) -> QRect:
        """Where the text goes."""
        return self._part(QStyle.SubElement.SE_CheckBoxContents)

    def _show(self) -> None:
        text = QFontMetrics(self.font()).elidedText(self._full, MIDDLE, self.beside_box().width())
        self.setText(text.replace("&", "&&"))  # a single & would underline the next letter

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt name
        super().resizeEvent(event)
        self._show()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt name
        """The light style sheet leaves the box to Qt, which hardly shows that it has the focus."""
        super().paintEvent(event)
        if self.hasFocus() and theme.colours() is theme.LIGHT:
            painter = QPainter(self)
            painter.setPen(QPen(QColor(theme.LIGHT.action), 2))
            box = self._part(QStyle.SubElement.SE_CheckBoxIndicator)
            painter.drawRect(box.adjusted(1, 1, -1, -1))


class FileCard(Card):
    """One file: what is running and what starts it."""

    def __init__(self, threat: Threat, traces: Traces, delete: bool):
        super().__init__()
        self.body.setContentsMargins(16, 14, 16, 14)
        self.body.setSpacing(6)
        self.ticks: list[Tick] = []
        sample = Tick("", "", ())
        sample.ensurePolished()
        self.indent = sample.beside_box().left()
        name = clean(threat.name)
        title = line(full_name(threat, delete), "", threat.path)
        title.setStyleSheet("font-weight: 600;")
        self.body.addWidget(title)
        self.body.addWidget(line(threat.path))

        self.running: Tick | None = None
        self.warning = label(
            f"The file probably cannot be {'deleted' if delete else 'moved to quarantine'} "
            "while it is running.",
            wrap=True,
        )
        self.warning.hide()
        if programs := traces.programs:
            copies = f" ({len(programs):,} copies are running)" if len(programs) > 1 else ""
            self.running = self._tick(
                f"Stop the program{copies}",
                f"Stop {name}, which is running",
                programs,
                "\n".join(dict.fromkeys(p.path for p in programs)),
            )
            self.warning.setContentsMargins(self.indent, 0, 0, 0)
            self.body.addWidget(self.warning)
            self.running.toggled.connect(self._warn)

        removable = [s for s in traces.startups if not s.why_not]
        if removable:
            self._section("Remove from startup")
        for entry in removable:
            self._tick(
                entry.where,
                f"Remove from startup: {clean(entry.where, 120)}, which starts {name}",
                (entry,),
            )
            self._indented(line(entry.command))

        kept = [s for s in traces.startups if s.why_not]
        if kept:
            self._section("Stays in startup")
        for entry in kept:
            self._indented(line(entry.where, ""))
            self._indented(line(entry.command))
            reason = label(clean(entry.why_not), wrap=True)
            reason.setToolTip(tooltip(entry.why_not))
            reason.setMinimumWidth(1)  # a very long word must not widen the list
            self._indented(reason)

    def _section(self, text: str) -> None:
        self.body.addSpacing(6)
        self.body.addWidget(label(text, "muted"))

    def _tick(self, text: str, spoken: str, things: tuple, full: str = "") -> Tick:
        tick = Tick(text, spoken, things, full)
        self.ticks.append(tick)
        self.body.addWidget(tick)
        return tick

    def _indented(self, widget: QWidget) -> None:
        """In line with the text of the tick boxes."""
        holder = QHBoxLayout()
        holder.setContentsMargins(self.indent, 0, 0, 0)
        holder.addWidget(widget)
        self.body.addLayout(holder)

    def _warn(self, stop: bool) -> None:
        self.warning.setVisible(not stop)
        self.running.setAccessibleDescription("" if stop else self.warning.text())


def full_name(threat: Threat, delete: bool) -> str:
    return f"{threat.name} (the whole file)" if delete and threat.inside else threat.name


def state(running: bool, starts: bool, many: bool = False) -> str:
    words = ["are running" if many else "is running"] if running else []
    words += ["start with Windows" if many else "starts with Windows"] if starts else []
    return (" or " if many else " and ").join(words)


class CleanupWindow(QDialog):
    def __init__(
        self, parent: QWidget | None, threats: list[Threat], traces: dict[str, Traces], delete: bool
    ):
        super().__init__(parent)
        self.setObjectName("page")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.setWindowTitle("Are you sure?" if delete else "Clean up")
        self.setFixedWidth(WIDTH)
        self.delete = delete
        files = list({t.path: t for t in threats}.values())
        found = [(t, traces[t.path]) for t in files if traces.get(t.path)]
        others = [t for t in files if not traces.get(t.path)]
        self.cards = [FileCard(t, trace, delete) for t, trace in found]
        self.ticks = [tick for card in self.cards for tick in card.ticks]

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
        self.heading.ensurePolished()
        self.heading.setText(self._heading(files, found))
        self.text = label(self._text(len(files), len(others)), "" if delete else "muted", wrap=True)
        words.addWidget(self.heading)
        words.addWidget(self.text)
        head.addLayout(words, 1)
        body.addLayout(head)

        content = QWidget()
        content.setObjectName("page")
        self.list = QVBoxLayout(content)
        self.list.setContentsMargins(0, 0, 0, 0)
        self.list.setSpacing(10)
        for card in self.cards:
            self.list.addWidget(card)
        if delete and others:
            self.list.addWidget(self._names(others))
        self.area = QScrollArea()
        self.area.setWidgetResizable(True)
        self.area.setFrameShape(QFrame.Shape.NoFrame)
        self.area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.area.setAccessibleName("What was found")
        self.area.setWidget(content)
        body.addWidget(self.area)
        self.area.setVisible(self.list.count() > 0)

        self.note = label(self._note(), "muted", wrap=True)
        body.addWidget(self.note)
        self.note.setVisible(bool(self.note.text()))
        self.no = button("Cancel", self.reject)
        self.yes = button("", self.accept, "danger" if delete else "primary")
        body.addLayout(row(None, self.no, self.yes))

        for tick in self.ticks:
            tick.toggled.connect(lambda on, t=tick: self._toggled(t, on))
        self._name_button()
        first = self.no if delete else self.yes
        first.setDefault(True)
        first.setFocus()
        self._fit()

    # ------------------------------------------------------------- words

    def _heading(self, files: list[Threat], found: list[tuple[Threat, Traces]]) -> str:
        if not found:
            what = plural(len(files), "file")
            return f"Permanently delete {what}?" if self.delete else f"Move {what} to quarantine?"
        running = any(trace.programs for _, trace in found)
        starts = any(trace.startups for _, trace in found)
        if len(found) > 1:
            of = "" if len(found) == len(files) else f" of {len(files):,}"
            return f"{len(found):,}{of} files {state(running, starts, many=True)}"
        metrics = QFontMetrics(self.heading.font())
        name = metrics.elidedText(clean(found[0][0].name), MIDDLE, NAME_IN_HEADING)
        return f"“{isolated(name)}” {state(running, starts)}"

    def _text(self, count: int, others: int) -> str:
        if self.delete:
            what = "This file" if count == 1 else f"All {count:,} files"
            return f"{what} will be permanently deleted. This cannot be undone."
        text = "Nothing has been changed yet."
        if self.ticks:
            text = f"Choose what to clean up before the move to quarantine. {text}"
        if others and self.cards:
            rest = "The other file goes" if others == 1 else f"The other {others:,} files go"
            text += f" {rest} to quarantine as well."
        return text

    def _note(self) -> str:
        note = []
        if any(isinstance(thing, Program) for tick in self.ticks for thing in tick.things):
            note.append("Stopping a program can lose unsaved work in it.")
        if any(isinstance(thing, Startup) for tick in self.ticks for thing in tick.things):
            note.append(
                "Startup entries that are removed now cannot be brought back."
                if self.delete
                else "If you restore a file later, its startup entries are put back too."
            )
        return " ".join(note)

    def _names(self, others: list[Threat]) -> Card:
        card = Card()
        card.body.setContentsMargins(16, 14, 16, 14)
        card.body.setSpacing(4)
        if self.cards:
            card.body.addWidget(label("Also deleted", "muted"))
        for threat in others[:MOST_NAMES]:
            card.body.addWidget(line(full_name(threat, True), "", threat.path))
        if len(others) > MOST_NAMES:
            card.body.addWidget(label(f"…and {len(others) - MOST_NAMES:,} more", "muted"))
        return card

    # ----------------------------------------------------------- choices

    def _toggled(self, changed: Tick, on: bool) -> None:
        for tick in self.ticks:
            if tick.things == changed.things:  # the same entry can start two files
                tick.setChecked(on)
        self._name_button()
        self._fit()

    def _name_button(self) -> None:
        """The button says what happens, also if nothing is ticked."""
        if any(tick.isChecked() for tick in self.ticks):
            self.yes.setText(f"Clean up and {'delete' if self.delete else 'quarantine'}")
        else:
            self.yes.setText("Delete permanently" if self.delete else "Quarantine")

    def plan(self) -> Plan:
        """What is ticked. Nothing the user unticked anywhere, even if it is ticked elsewhere."""
        wanted = dict.fromkeys(x for t in self.ticks if t.isChecked() for x in t.things)
        refused = {x for t in self.ticks if not t.isChecked() for x in t.things}
        things = [x for x in wanted if x not in refused]
        return Plan(
            tuple(x for x in things if isinstance(x, Program)),
            tuple(x for x in things if isinstance(x, Startup)),
        )

    # -------------------------------------------------------------- size

    def _fit(self) -> None:
        """Exactly as high as the text needs, but the list scrolls before it gets too high."""
        for widget in (self, *self.findChildren(QWidget)):
            widget.ensurePolished()  # the fonts are known only after this
        screen = (self.parentWidget() or self).screen()
        most = int(screen.availableGeometry().height() * TALLEST)
        for layout in (*(card.body for card in self.cards), self.list):  # from the inside out
            layout.invalidate()
            layout.activate()
        if self.list.hasHeightForWidth():  # only if there is text in several lines
            wanted = self.list.totalHeightForWidth(WIDTH - 48)
        else:
            wanted = self.list.totalSizeHint().height()
        # Measured with the list as it is now, so that it stays where the user scrolled to.
        around = self._height(self.area.minimumHeight()) - self.area.minimumHeight()
        self._scroll(around + wanted > most)
        self.setFixedHeight(self._height(min(wanted, max(LEAST_LIST, most - around))))

    def _height(self, area: int) -> int:
        self.area.setFixedHeight(area)
        layout = self.layout()
        layout.invalidate()
        layout.activate()
        return layout.totalHeightForWidth(WIDTH)

    def _scroll(self, on: bool) -> None:
        """A list that scrolls can be reached with Tab, for the arrow keys."""
        policy = Qt.ScrollBarPolicy
        self.area.setVerticalScrollBarPolicy(
            policy.ScrollBarAlwaysOn if on else policy.ScrollBarAlwaysOff
        )
        self.area.setFocusPolicy(Qt.FocusPolicy.StrongFocus if on else Qt.FocusPolicy.NoFocus)
        self.list.setContentsMargins(0, 0, 10 if on else 0, 0)
        ring = "QScrollArea { border: 2px solid transparent; }"
        ring += "QScrollArea:focus { border-color: palette(highlight); }"
        if self.area.styleSheet() != (ring if on else ""):
            self.area.setStyleSheet(ring if on else "")


def ask(
    parent: QWidget | None, threats: list[Threat], traces: dict[str, Traces], delete: bool
) -> Plan | None:
    """What to stop and remove before the files are deleted or quarantined. None: do nothing
    at all, not even with the files. traces is by Threat.path, as cleanup.find() returns it."""
    window = CleanupWindow(parent, threats, traces, delete)
    try:
        return window.plan() if window.exec() == QDialog.DialogCode.Accepted else None
    finally:
        window.deleteLater()
