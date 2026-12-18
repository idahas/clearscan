"""The small panel that shows a running scan while ClearScan's window is minimised or hidden."""

from __future__ import annotations

from collections.abc import Callable

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtWidgets import QApplication, QFrame, QHBoxLayout, QProgressBar, QVBoxLayout, QWidget

from ..scanner import Progress
from .widgets import PathLabel, button, label, plural, row

WIDTH, MARGIN = 360, 16


class ScanPanel(QWidget):
    """Stays above other windows without taking the keyboard away from them. Can be dragged."""

    def __init__(
        self,
        show_window: Callable[[], object],
        stop: Callable[[], object],
        moved: Callable[[list[int]], object],
        position: object = None,
    ):
        # No parent: Windows hides a window's children together with it.
        super().__init__(
            None,
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint,
        )
        self.setWindowTitle("ClearScan: scan in progress")
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setFixedWidth(WIDTH)
        self.dismissed = False  # closed by the user; stays away until the next scan
        self._moved = moved
        self._grip: QPoint | None = None
        self._place: QPoint | None = None
        if (
            isinstance(position, list)
            and len(position) == 2
            and all(type(n) is int and abs(n) < 100_000 for n in position)
        ):
            self._place = QPoint(*position)

        frame = QFrame()
        frame.setObjectName("panel")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(frame)
        body = QVBoxLayout(frame)
        body.setContentsMargins(16, 10, 10, 8)
        body.setSpacing(6)

        self.name = PathLabel()
        self.name.setObjectName("panelname")
        self.close_button = button("×", self._dismiss, "panelclose")
        self.close_button.setAccessibleName("Hide this panel")
        self.close_button.setToolTip("Hide this panel. The scan goes on.")
        top = QHBoxLayout()
        top.addWidget(self.name, 1)
        top.addWidget(self.close_button)
        body.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(12)
        self.bar.setAccessibleName("Scan progress")
        body.addWidget(self.bar)
        self.file = PathLabel()
        self.file.setAccessibleName("Current file")
        body.addWidget(self.file)
        self.counts = label(name="panelcounts")
        self.open = button("Open", show_window, "quiet")
        self.stop = button("Stop", stop, "quiet")
        body.addLayout(row(self.counts, None, self.open, self.stop))

    def begin(self, name: str) -> None:
        self.dismissed = False
        self.name.show_path(name)
        self.stop.setEnabled(True)
        self.stop.setText("Stop")

    def stopping(self) -> None:
        self.stop.setEnabled(False)
        self.stop.setText("Stopping…")

    def update_from(self, p: Progress, wanted: bool) -> None:
        """wanted: the main window is out of sight, so this panel takes its place."""
        if p.finished or not wanted or self.dismissed:
            self.hide()
            return
        self.bar.setRange(0, max(p.found, 1) if p.listing_done else 0)
        self.bar.setValue(p.done)
        self.file.show_path(p.current)
        self.counts.setText(f"{plural(p.checked, 'file')}, {plural(p.threats, 'threat')}")
        if self.counts.property("alert") != (p.threats > 0):
            self.counts.setProperty("alert", p.threats > 0)
            self.counts.style().unpolish(self.counts)
            self.counts.style().polish(self.counts)
        if not self.isVisible():
            self.adjustSize()
            self.move(self._where())
            self.show()

    def _dismiss(self) -> None:
        self.dismissed = True
        self.hide()

    def _where(self) -> QPoint:
        """Where the user put it, if that screen is still there; else bottom right."""
        screen = QApplication.screenAt(self._place) if self._place else None
        area = (screen or QApplication.primaryScreen()).availableGeometry()
        right, bottom = area.right() - self.width(), area.bottom() - self.height()
        if not screen:
            return QPoint(right - MARGIN, bottom - MARGIN)
        return QPoint(
            max(area.left(), min(self._place.x(), right)),
            max(area.top(), min(self._place.y(), bottom)),
        )

    # ---------------------------------------------------------------- dragging

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt name
        if event.button() == Qt.MouseButton.LeftButton:
            self._grip = event.globalPosition().toPoint() - self.pos()

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt name
        if self._grip is not None:
            self.move(event.globalPosition().toPoint() - self._grip)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt name
        if self._grip is not None and event.button() == Qt.MouseButton.LeftButton:
            before, self._grip = self._place, None
            self._place = self.pos()
            if self._place != before:
                self._moved([self.x(), self.y()])
