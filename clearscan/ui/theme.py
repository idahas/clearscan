"""Colours and the style sheet. One light theme, so every screen looks the same everywhere."""

from PyQt6.QtGui import QColor, QPalette

PAPER = "#F3F6F4"
CARD = "#FFFFFF"
INK = "#14282A"
MUTED = "#52666A"
LINE = "#D3DDD9"
RAIL = "#123B3A"
ACTION = "#0B6E55"
DANGER = "#B3261E"
WARN = "#8A5200"


def palette() -> QPalette:
    p = QPalette()
    role = QPalette.ColorRole
    for which, colour in (
        (role.Window, PAPER),
        (role.Base, CARD),
        (role.AlternateBase, PAPER),
        (role.Button, CARD),
        (role.WindowText, INK),
        (role.Text, INK),
        (role.ButtonText, INK),
        (role.ToolTipBase, CARD),
        (role.ToolTipText, INK),
        (role.PlaceholderText, MUTED),
        (role.Highlight, ACTION),
        (role.HighlightedText, "#FFFFFF"),
        (role.Link, ACTION),
    ):
        p.setColor(which, QColor(colour))
    return p


STYLE = f"""
* {{ font-family: "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", sans-serif; font-size: 14px; }}
QMainWindow, #page, QScrollArea {{ background: {PAPER}; }}
QLabel {{ color: {INK}; background: transparent; }}
#title {{ font-size: 28px; font-weight: 600; }}
#subtitle {{ color: {MUTED}; font-size: 15px; }}
#muted {{ color: {MUTED}; }}
#number {{ font-size: 34px; font-weight: 600; }}
#number[alert="true"] {{ color: {DANGER}; }}

#rail {{ background: {RAIL}; }}
#brand {{ color: #FFFFFF; font-size: 19px; font-weight: 600; padding: 6px 12px 18px 12px; }}
#rail QPushButton {{
    color: #C9DAD6; background: transparent; border: none; border-radius: 8px;
    padding: 11px 12px; text-align: left; font-size: 15px;
}}
#rail QPushButton:hover {{ background: #1B4B49; color: #FFFFFF; }}
#rail QPushButton:checked {{ background: #235A57; color: #FFFFFF; font-weight: 600; }}
#rail QPushButton:focus {{ border: 2px solid #5FD3A6; padding: 9px 10px; }}
#railnote {{ color: #A9C2BD; font-size: 12px; padding: 12px; }}

#card {{ background: {CARD}; border: 1px solid {LINE}; border-radius: 12px; }}

QPushButton {{
    background: {CARD}; color: {INK}; border: 1px solid #B4C4BE; border-radius: 8px;
    padding: 9px 16px; font-weight: 600;
}}
QPushButton:hover {{ background: #EAF1EE; }}
QPushButton:focus {{ border: 2px solid {ACTION}; padding: 8px 15px; }}
QPushButton:disabled {{ color: #8FA09C; background: #EDF1EF; border-color: {LINE}; }}
QPushButton#primary {{ background: {ACTION}; color: #FFFFFF; border-color: {ACTION}; }}
QPushButton#primary:hover {{ background: #095B46; }}
QPushButton#primary:focus {{ border: 2px solid {INK}; }}
QPushButton#primary:disabled {{ background: #A9C9BF; border-color: #A9C9BF; color: #FFFFFF; }}
QPushButton#danger {{ color: {DANGER}; border-color: {DANGER}; }}
QPushButton#danger:hover {{ background: #FBEDEC; }}
QPushButton#danger:disabled {{ color: #C9A5A2; border-color: #E3CFCD; }}
QPushButton#quiet {{ border: none; background: transparent; color: {ACTION}; padding: 9px 8px; }}
QPushButton#quiet:hover {{ text-decoration: underline; }}
QPushButton#quiet:disabled {{ color: #8FA09C; }}

QTableWidget {{
    background: {CARD}; border: 1px solid {LINE}; border-radius: 10px; gridline-color: transparent;
    selection-background-color: #E1EFEA; selection-color: {INK}; outline: none;
}}
QTableWidget::item {{ border-bottom: 1px solid #E8EEEB; padding: 4px 8px; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{
    background: {CARD}; color: {MUTED}; border: none; border-bottom: 1px solid {LINE};
    padding: 9px 8px; font-weight: 600; font-size: 13px;
}}
QHeaderView::section:first {{ border-top-left-radius: 9px; }}
QHeaderView::section:last {{ border-top-right-radius: 9px; }}
QProgressBar {{ background: #DDE6E2; border: none; border-radius: 6px; height: 12px; }}
QProgressBar::chunk {{ background: {ACTION}; border-radius: 6px; }}
QLineEdit, QPlainTextEdit {{
    background: {CARD}; color: {INK}; border: 1px solid #B4C4BE; border-radius: 8px; padding: 8px;
}}
QLineEdit:focus, QPlainTextEdit:focus {{ border: 2px solid {ACTION}; padding: 7px; }}
#log {{ font-family: "Cascadia Mono", Consolas, Menlo, monospace; font-size: 12px; }}
#notice {{
    background: #E1EFEA; color: {INK}; border-radius: 8px; padding: 10px 14px;
}}
"""
