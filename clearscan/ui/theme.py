"""Colours and the style sheet, in a light and a dark version, and switching between them."""

import ctypes
import sys
from dataclasses import dataclass

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QPalette
from PyQt6.QtWidgets import QApplication

from .. import paths


@dataclass(frozen=True)
class Colours:
    paper: str  # behind everything
    card: str
    ink: str
    muted: str
    line: str  # around cards and tables
    row_line: str
    edge: str  # around buttons and text fields
    hover: str
    tint: str  # selected rows and notices
    groove: str  # the empty part of a progress bar
    off: str  # "off" is for controls that cannot be used now
    off_text: str
    action: str
    action_hover: str
    action_off: str
    on_action: str  # text on top of action
    on_action_off: str
    danger: str
    danger_hover: str
    danger_off: str
    danger_off_edge: str
    warn: str
    panel_edge: str
    rail: str
    rail_hover: str
    rail_on: str
    rail_text: str
    rail_strong: str
    rail_note: str
    rail_focus: str


LIGHT = Colours(
    paper="#F3F6F4",
    card="#FFFFFF",
    ink="#14282A",
    muted="#52666A",
    line="#D3DDD9",
    row_line="#E8EEEB",
    edge="#B4C4BE",
    hover="#EAF1EE",
    tint="#E1EFEA",
    groove="#DDE6E2",
    off="#EDF1EF",
    off_text="#8FA09C",
    action="#0B6E55",
    action_hover="#095B46",
    action_off="#A9C9BF",
    on_action="#FFFFFF",
    on_action_off="#FFFFFF",
    danger="#B3261E",
    danger_hover="#FBEDEC",
    danger_off="#C9A5A2",
    danger_off_edge="#E3CFCD",
    warn="#8A5200",
    panel_edge="#9DB3AC",
    rail="#123B3A",
    rail_hover="#1B4B49",
    rail_on="#235A57",
    rail_text="#C9DAD6",
    rail_strong="#FFFFFF",
    rail_note="#A9C2BD",
    rail_focus="#5FD3A6",
)

DARK = Colours(
    paper="#142221",
    card="#1C2D2B",
    ink="#E4EDEA",
    muted="#A3B7B2",
    line="#314643",
    row_line="#283B38",
    edge="#7E9891",
    hover="#273B38",
    tint="#24443E",
    groove="#30443F",
    off="#1A2927",
    off_text="#80948F",
    action="#55C79D",
    action_hover="#74D8B2",
    action_off="#2E5448",
    on_action="#08211A",
    on_action_off="#92ABA3",
    danger="#FF9C92",
    danger_hover="#40292A",
    danger_off="#A07F7C",
    danger_off_edge="#59413F",
    warn="#E8B465",
    panel_edge="#7E9891",
    rail="#0D2A29",
    rail_hover="#173C3A",
    rail_on="#1F4C49",
    rail_text="#C9DAD6",
    rail_strong="#FFFFFF",
    rail_note="#A9C2BD",
    rail_focus="#5FD3A6",
)


# Dark only: the light green of a filled button or box is too close to the ring around it.
DARK_FOCUSED = "#399574"


def palette(c: Colours) -> QPalette:
    p = QPalette()
    role = QPalette.ColorRole
    for which, colour in (
        (role.Window, c.paper),
        (role.Base, c.card),
        (role.AlternateBase, c.paper),
        (role.Button, c.card),
        (role.WindowText, c.ink),
        (role.Text, c.ink),
        (role.ButtonText, c.ink),
        (role.ToolTipBase, c.card),
        (role.ToolTipText, c.ink),
        (role.PlaceholderText, c.muted),
        (role.Highlight, c.action),
        (role.HighlightedText, c.on_action),
        (role.Link, c.action),
    ):
        p.setColor(which, QColor(colour))
    if c is DARK:  # Windows may be light, and then Qt fills in the rest with light greys
        for which, colour in (
            (role.Light, c.edge),
            (role.Midlight, c.line),
            (role.Mid, c.line),
            (role.Dark, c.paper),
            (role.Shadow, c.rail),
            (role.BrightText, c.rail_strong),
            (role.LinkVisited, c.action),
            (role.Accent, c.action),
        ):
            p.setColor(which, QColor(colour))
        for which in (role.WindowText, role.Text, role.ButtonText):
            p.setColor(QPalette.ColorGroup.Disabled, which, QColor(c.off_text))
    return p


def style(c: Colours) -> str:
    return f"""
* {{ font-family: "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", sans-serif;
     font-size: 14px; }}
QMainWindow, #page, QScrollArea {{ background: {c.paper}; }}
QLabel {{ color: {c.ink}; background: transparent; }}
#title {{ font-size: 28px; font-weight: 600; }}
#subtitle {{ color: {c.muted}; font-size: 15px; }}
#muted {{ color: {c.muted}; }}
#number {{ font-size: 34px; font-weight: 600; }}
#number[alert="true"] {{ color: {c.danger}; }}

#rail {{ background: {c.rail}; }}
#brand {{ color: {c.rail_strong}; font-size: 19px; font-weight: 600; padding: 6px 12px 18px 12px; }}
#rail QPushButton {{
    color: {c.rail_text}; background: transparent; border: none; border-radius: 8px;
    padding: 11px 12px; text-align: left; font-size: 15px;
}}
#rail QPushButton:hover {{ background: {c.rail_hover}; color: {c.rail_strong}; }}
#rail QPushButton:checked {{ background: {c.rail_on}; color: {c.rail_strong}; font-weight: 600; }}
#rail QPushButton:focus {{ border: 2px solid {c.rail_focus}; padding: 9px 10px; }}
#railnote {{ color: {c.rail_note}; font-size: 12px; padding: 12px; }}

#card {{ background: {c.card}; border: 1px solid {c.line}; border-radius: 12px; }}

QPushButton {{
    background: {c.card}; color: {c.ink}; border: 1px solid {c.edge}; border-radius: 8px;
    padding: 9px 16px; font-weight: 600;
}}
QPushButton:hover {{ background: {c.hover}; }}
QPushButton:focus {{ border: 2px solid {c.action}; padding: 8px 15px; }}
QPushButton:disabled {{ color: {c.off_text}; background: {c.off}; border-color: {c.line}; }}
QPushButton#primary {{ background: {c.action}; color: {c.on_action}; border-color: {c.action}; }}
QPushButton#primary:hover {{ background: {c.action_hover}; }}
QPushButton#primary:focus {{ border: 2px solid {c.ink}; }}
QPushButton#primary:disabled {{
    background: {c.action_off}; border-color: {c.action_off}; color: {c.on_action_off};
}}
QPushButton#danger {{ color: {c.danger}; border-color: {c.danger}; }}
QPushButton#danger:hover {{ background: {c.danger_hover}; }}
QPushButton#danger:disabled {{ color: {c.danger_off}; border-color: {c.danger_off_edge}; }}
QPushButton#quiet {{ border: none; background: transparent; color: {c.action}; padding: 9px 8px; }}
QPushButton#quiet:hover {{ text-decoration: underline; }}
QPushButton#quiet:disabled {{ color: {c.off_text}; }}

#panel {{ background: {c.card}; border: 1px solid {c.panel_edge}; border-radius: 12px; }}
#panelname {{ font-weight: 600; }}
#panelcounts {{ color: {c.muted}; }}
#panelcounts[alert="true"] {{ color: {c.danger}; font-weight: 600; }}
QPushButton#panelclose {{
    border: none; background: transparent; color: {c.muted}; font-size: 18px; padding: 0 8px;
}}
QPushButton#panelclose:hover {{ background: {c.hover}; color: {c.ink}; }}

QTableWidget {{
    background: {c.card}; border: 1px solid {c.line}; border-radius: 10px;
    gridline-color: transparent;
    selection-background-color: {c.tint}; selection-color: {c.ink}; outline: none;
}}
QTableWidget::item {{ border-bottom: 1px solid {c.row_line}; padding: 4px 8px; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{
    background: {c.card}; color: {c.muted}; border: none; border-bottom: 1px solid {c.line};
    padding: 9px 8px; font-weight: 600; font-size: 13px;
}}
QHeaderView::section:first {{ border-top-left-radius: 9px; }}
QHeaderView::section:last {{ border-top-right-radius: 9px; }}
QProgressBar {{ background: {c.groove}; border: none; border-radius: 6px; height: 12px; }}
QProgressBar::chunk {{ background: {c.action}; border-radius: 6px; }}
QLineEdit, QPlainTextEdit {{
    background: {c.card}; color: {c.ink}; border: 1px solid {c.edge}; border-radius: 8px;
    padding: 8px;
}}
QLineEdit:focus, QPlainTextEdit:focus {{ border: 2px solid {c.action}; padding: 7px; }}
#log {{ font-family: "Cascadia Mono", Consolas, Menlo, monospace; font-size: 12px; }}
#notice {{
    background: {c.tint}; color: {c.ink}; border-radius: 8px; padding: 10px 14px;
}}
""" + (dark_only(c) if c is DARK else "")


def dark_only(c: Colours) -> str:
    """What Qt draws well by itself on a light background, but too faintly on a dark one."""
    tick = (paths.resource_dir() / "data" / "tick.png").as_posix()
    return f"""
QCheckBox, QRadioButton {{ min-height: 24px; }}
QCheckBox:disabled, QRadioButton:disabled {{ color: {c.off_text}; }}
QCheckBox::indicator, QTableWidget::indicator, QRadioButton::indicator {{
    width: 14px; height: 14px; border: 1px solid {c.edge}; background: {c.paper};
}}
QCheckBox::indicator, QTableWidget::indicator {{ border-radius: 3px; }}
QRadioButton::indicator {{ border-radius: 8px; }}
QCheckBox::indicator:checked, QTableWidget::indicator:checked {{
    background: {c.action}; border-color: {c.action}; image: url("{tick}");
}}
QRadioButton::indicator:checked {{
    border-color: {c.action};
    background: qradialgradient(cx: 0.5, cy: 0.5, radius: 0.5, fx: 0.5, fy: 0.5,
        stop: 0 {c.action}, stop: 0.55 {c.action}, stop: 0.65 {c.paper}, stop: 1 {c.paper});
}}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {c.ink}; }}
QCheckBox::indicator:focus, QRadioButton::indicator:focus {{
    width: 12px; height: 12px; border: 2px solid {c.ink};
}}
QCheckBox::indicator:disabled, QRadioButton::indicator:disabled {{ border-color: {c.off_text}; }}
QCheckBox::indicator:checked:disabled {{ background: {c.off_text}; }}

QPushButton#primary:focus, QCheckBox::indicator:checked:focus {{ background: {DARK_FOCUSED}; }}

QScrollBar {{ background: {c.groove}; border: none; border-radius: 6px; }}
QScrollBar:vertical {{ width: 12px; }}
QScrollBar:horizontal {{ height: 12px; }}
QScrollBar::handle {{ background: {c.edge}; border-radius: 4px; margin: 2px; }}
QScrollBar::handle:vertical {{ min-height: 32px; }}
QScrollBar::handle:horizontal {{ min-width: 32px; }}
QScrollBar::handle:hover {{ background: {c.muted}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QLineEdit, QPlainTextEdit {{ placeholder-text-color: {c.muted}; }}
QToolTip {{ background: {c.card}; color: {c.ink}; border: 1px solid {c.edge}; padding: 3px; }}
QMenu {{ background: {c.card}; color: {c.ink}; border: 1px solid {c.edge}; padding: 4px; }}
QMenu::item {{ padding: 7px 28px; border-radius: 5px; }}
QMenu::item:selected {{ background: {c.tint}; }}
QMenu::item:disabled {{ color: {c.off_text}; }}
QMenu::separator {{ height: 1px; background: {c.line}; margin: 4px 8px; }}
"""


class _State:
    choice = "system"
    colours: Colours | None = None  # as shown now; None before the first use()


def colours() -> Colours:
    return _State.colours or LIGHT


def known(choice: object) -> str:
    """The saved choice, or "system" if that is missing or makes no sense."""
    return choice if choice in ("light", "dark") else "system"


def use(choice: object) -> None:
    """Show every window in "light" or "dark", or with "system" the way Windows is set."""
    _State.choice = known(choice)
    scheme = {"light": Qt.ColorScheme.Light, "dark": Qt.ColorScheme.Dark}
    # For the windows of Windows itself, such as "choose a file", and the title bars of new ones.
    QApplication.styleHints().setColorScheme(scheme.get(_State.choice, Qt.ColorScheme.Unknown))
    _show()


def follow_windows() -> None:
    """From now on, notice it when the Windows theme is changed."""
    QApplication.styleHints().colorSchemeChanged.connect(_show)


def windows_is_dark() -> bool:
    return QApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark


def _show() -> None:
    dark = _State.choice == "dark" or (_State.choice == "system" and windows_is_dark())
    wanted = DARK if dark else LIGHT
    if wanted is not _State.colours:
        _State.colours = wanted
        app = QApplication.instance()
        app.setPalette(palette(wanted))
        app.setStyleSheet(style(wanted))
        _colour_title_bars(dark)


def _colour_title_bars(dark: bool) -> None:
    """Qt does this for new windows only: at the switch it still sees the old palette."""
    if sys.platform != "win32" or QApplication.platformName() != "windows":
        return
    on = ctypes.c_int(dark)
    for window in QApplication.topLevelWidgets():
        if window.windowHandle():
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(int(window.winId())),
                20,  # DWMWA_USE_IMMERSIVE_DARK_MODE
                ctypes.byref(on),
                ctypes.sizeof(on),
            )
