"""Small building blocks shared by the screens."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from PyQt6.QtCore import QObject, QRunnable, Qt, QThreadPool, pyqtSignal
from PyQt6.QtGui import QFontMetrics
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


def plural(count: int, word: str) -> str:
    return f"{count:,} {word}" + ("" if count == 1 else "s")


def label(text: str = "", name: str = "", wrap: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)  # file names must never be read as HTML
    widget.setWordWrap(wrap)
    if name:
        widget.setObjectName(name)
    return widget


def button(text: str, on_click: Callable[[], object], name: str = "") -> QPushButton:
    widget = QPushButton(text)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.clicked.connect(lambda: on_click())
    if name:
        widget.setObjectName(name)
    return widget


def row(*widgets: QWidget | None) -> QHBoxLayout:
    """A horizontal line of widgets; None is a stretch."""
    layout = QHBoxLayout()
    layout.setSpacing(10)
    for widget in widgets:
        layout.addStretch(1) if widget is None else layout.addWidget(widget)
    return layout


class Page(QWidget):
    def __init__(self, title: str, subtitle: str = ""):
        super().__init__()
        self.setObjectName("page")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(36, 30, 36, 28)
        self.body.setSpacing(14)
        self.title = label(title, "title", wrap=True)
        self.subtitle = label(subtitle, "subtitle", wrap=True)
        self.body.addWidget(self.title)
        self.body.addWidget(self.subtitle)

    def scrolling(self, margin: int = 0) -> QVBoxLayout:
        """The rest of the page, which scrolls when the window is too small for it."""
        content = QWidget()
        content.setObjectName("page")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, margin, 0)
        layout.setSpacing(14)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setWidget(content)
        self.body.addWidget(area, 1)
        return layout


class Card(QFrame):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(20, 18, 20, 18)
        self.body.setSpacing(8)


class PathLabel(QLabel):
    """One line that shortens long paths in the middle instead of stretching the window."""

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("muted")
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._full = ""

    def show_path(self, text: str) -> None:
        self._full = text
        metrics = QFontMetrics(self.font())
        self.setText(metrics.elidedText(text, Qt.TextElideMode.ElideMiddle, self.width()))

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt name
        super().resizeEvent(event)
        self.show_path(self._full)


class CheckTable(QTableWidget):
    """A list with a checkbox in front of every row."""

    changed = pyqtSignal()

    def __init__(self, headers: Sequence[str], widths: Sequence[int | None]):
        super().__init__(0, len(headers) + 1)
        self.setHorizontalHeaderLabels(["", *headers])
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(42)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        head = self.horizontalHeader()
        head.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        head.setHighlightSections(False)
        self.setColumnWidth(0, 44)
        head.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        for column, width in enumerate(widths, start=1):
            if width is None:
                head.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
            else:
                self.setColumnWidth(column, width)
        self.things: list = []
        self.itemChanged.connect(lambda item: item.column() == 0 and self.changed.emit())

    def fill(self, rows: Sequence[tuple[object, Sequence[str | QTableWidgetItem]]]) -> None:
        self.blockSignals(True)
        self.setRowCount(0)
        self.setRowCount(len(rows))
        self.things = [thing for thing, _ in rows]
        for index, (_, cells) in enumerate(rows):
            tick = QTableWidgetItem()
            tick.setFlags(
                Qt.ItemFlag.ItemIsUserCheckable
                | Qt.ItemFlag.ItemIsEnabled
                | Qt.ItemFlag.ItemIsSelectable
            )
            tick.setCheckState(Qt.CheckState.Unchecked)
            self.setItem(index, 0, tick)
            for column, cell in enumerate(cells, start=1):
                item = cell if isinstance(cell, QTableWidgetItem) else QTableWidgetItem(cell)
                item.setToolTip(item.text())
                self.setItem(index, column, item)
            name = self.item(index, 1).text()
            tick.setData(Qt.ItemDataRole.AccessibleTextRole, f"Select {name}")
        self.blockSignals(False)
        self.changed.emit()

    def checked(self) -> list:
        return [
            thing
            for index, thing in enumerate(self.things)
            if self.item(index, 0).checkState() == Qt.CheckState.Checked
        ]

    def check_all(self, on: bool) -> None:
        self.blockSignals(True)
        for index in range(self.rowCount()):
            self.item(index, 0).setCheckState(
                Qt.CheckState.Checked if on else Qt.CheckState.Unchecked
            )
        self.blockSignals(False)
        self.viewport().update()
        self.changed.emit()


class _Signals(QObject):
    done = pyqtSignal(object, object)  # result, error


class _Task(QRunnable):
    def __init__(self, work: Callable[[], object]):
        super().__init__()
        self.work = work
        self.signals = _Signals()

    def run(self) -> None:
        try:
            result, error = self.work(), None
        except Exception as exc:  # noqa: BLE001 - handed to the interface thread
            result, error = None, exc
        self.signals.done.emit(result, error)


class _Pools:
    online: QThreadPool | None = None


def online_pool() -> QThreadPool:
    """For work that waits for a server. Closing ClearScan does not wait for it."""
    if _Pools.online is None:
        _Pools.online = QThreadPool()
    return _Pools.online


def in_background(
    owner: QWidget,
    work: Callable[[], object],
    then: Callable[[object, Exception | None], None],
    online: bool = False,
) -> None:
    """Run work() off the interface thread, then call then(result, error) back on it."""
    task = _Task(work)
    running = owner.__dict__.setdefault("_running_tasks", set())
    running.add(task)

    def finish(result: object, error: Exception | None) -> None:
        running.discard(task)
        if not getattr(owner.window(), "finished", False):  # closed while this was still running
            then(result, error)

    task.setAutoDelete(False)
    task.signals.done.connect(finish, Qt.ConnectionType.QueuedConnection)
    (online_pool() if online else QThreadPool.globalInstance()).start(task)


def confirm(
    parent: QWidget, title: str, question: str, detail: str, yes: str, danger: bool = False
) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setIcon(QMessageBox.Icon.Warning if danger else QMessageBox.Icon.Question)
    box.setText(question)
    box.setInformativeText(detail)
    accept = box.addButton(yes, QMessageBox.ButtonRole.AcceptRole)
    accept.setObjectName("danger" if danger else "primary")
    accept.style().unpolish(accept)  # it was styled before it had this name
    accept.style().polish(accept)
    cancel = box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel if danger else accept)
    box.setEscapeButton(cancel)
    box.exec()
    return box.clickedButton() is accept


def tell(parent: QWidget, title: str, text: str, detail: str = "") -> None:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setIcon(QMessageBox.Icon.Information)
    box.setText(text)
    box.setInformativeText(detail)
    box.exec()


def name_list(names: Sequence[str], limit: int = 8) -> str:
    shown = "\n".join(f"•  {n}" for n in names[:limit])
    return shown + (f"\n…and {len(names) - limit} more" if len(names) > limit else "")
