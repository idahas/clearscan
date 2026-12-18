"""Light and dark: readable, switched at once, and following Windows."""

from __future__ import annotations

import hashlib
import json

import pytest
from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QColor, QPalette
from PyQt6.QtWidgets import QCheckBox
from test_ui import app, click, samples, scan, shot, window  # noqa: F401 - fixtures

from clearscan.app import Engine
from clearscan.ui import theme
from clearscan.ui import window as ui

# Of the style sheet in 2.0.1, plus the scan panel that 2.1 added
LIGHT_STYLE = "43d3f5da8cdf9424d55d46344cd99c057230291e6676a1920ec2d504d978f3b8"
BOTH = pytest.mark.parametrize("c", [theme.LIGHT, theme.DARK], ids=["light", "dark"])


def luminance(colour):
    parts = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(c, pair):
    """pair: names of colours in c, or colours themselves, as "ink on card"."""
    darker, lighter = sorted(luminance(getattr(c, name, name)) for name in pair.split(" on "))
    return (lighter + 0.05) / (darker + 0.05)


def too_low(c, pairs, least):
    return {pair: round(contrast(c, pair), 2) for pair in pairs if contrast(c, pair) < least}


@BOTH
def test_text_is_readable(c):
    pairs = [f"{text} on {back}" for text in ("ink", "muted") for back in ("paper", "card", "tint")]
    for text in ("action", "danger", "warn"):
        pairs += [f"{text} on paper", f"{text} on card"]
    pairs += ["ink on hover", "on_action on action", "on_action on action_hover"]
    pairs += ["danger on danger_hover", "rail_text on rail", "rail_note on rail"]
    pairs += ["rail_strong on rail", "rail_strong on rail_hover", "rail_strong on rail_on"]
    assert too_low(c, pairs, 4.5) == {}


@BOTH
def test_focus_and_progress_can_be_seen(c):
    pairs = ["action on paper", "action on card", "action on groove"]
    pairs += ["rail_focus on rail", "rail_focus on rail_on"]
    assert too_low(c, pairs, 3) == {}


def test_outlines_and_disabled_controls_in_dark():
    pairs = [f"edge on {back}" for back in ("paper", "card", "tint", "groove")]
    pairs += ["off_text on off", "off_text on card", "on_action_off on action_off"]
    pairs += ["danger_off on card", "panel_edge on card", "on_action on off_text"]
    pairs += [f"ink on {theme.DARK_FOCUSED}"]  # the focus ring
    assert too_low(theme.DARK, pairs, 3) == {}
    assert too_low(theme.DARK, [f"on_action on {theme.DARK_FOCUSED}"], 4.5) == {}


def test_light_is_what_it_was_in_2_0():
    """A change here must be meant: until 2.1 this was the only look ClearScan had."""
    text = " ".join(theme.style(theme.LIGHT).split())
    assert "indicator" not in text and "QScrollBar" not in text  # drawn by Qt, as before
    assert hashlib.sha256(text.encode()).hexdigest() == LIGHT_STYLE


def same(one, other):
    return one.toImage() == other.toImage()


def back_of(widget):
    """The colour it really has on screen, in a corner where there is no text."""
    return widget.grab().toImage().pixelColor(QPoint(3, widget.height() // 2)).name().upper()


def test_switching_and_back(window, samples):  # noqa: F811
    scan(window, samples)
    r = window.results
    r.table.setCurrentCell(1, 1)
    r.table.item(2, 0).setCheckState(Qt.CheckState.Checked)
    risks = [r.table.item(i, 2) for i in range(r.table.rowCount())]
    risks[0].setText("Medium")
    assert [i.foreground().color().name().upper() for i in risks[:2]] == ["#8A5200", "#B3261E"]
    light, heights = window.grab(), {b: b.height() for b in window.findChildren(QCheckBox)}

    theme.use("dark")
    wanted = [theme.DARK.warn, theme.DARK.danger]
    assert [i.foreground().color().name().upper() for i in risks[:2]] == wanted
    assert back_of(r) == theme.DARK.paper
    assert {b: b.height() for b in heights} == heights  # nothing moves
    shot(window, "dark-3-results")
    assert len(r.table.checked()) == 1 and r.table.currentRow() == 1

    theme.use("light")
    assert same(window.grab(), light)


def test_risk_colour_reaches_the_screen(window, samples):  # noqa: F811
    scan(window, samples)
    table = window.results.table
    theme.use("dark")
    table.setCurrentCell(0, 1)
    where = table.visualItemRect(table.item(1, 2))
    image = table.viewport().grab(where).toImage()
    seen = {
        image.pixelColor(x, y).name().upper()
        for x in range(image.width())
        for y in range(image.height())
    }
    assert theme.DARK.card in seen
    assert any(QColor(s).red() > QColor(s).blue() + 60 for s in seen)  # the red of "High"


def test_choice_in_settings_is_applied_and_saved(window):  # noqa: F811
    click(window.nav.button(6))
    page = window.settings_page
    assert page.looks["system"].isChecked() and theme.colours() is theme.LIGHT
    page.looks["dark"].click()
    assert theme.colours() is theme.DARK
    assert json.loads((window.engine.data / "settings.json").read_text("utf-8"))[
        "appearance"
    ] == "dark"
    shot(window, "dark-10-settings")
    page.refresh()
    assert page.looks["dark"].isChecked()

    theme.use("system")
    again = Engine()  # as after a restart
    other = ui.MainWindow(again)
    assert theme.colours() is theme.DARK
    other.close()
    again.close()
    page.looks["light"].click()
    assert theme.colours() is theme.LIGHT and window.engine.settings["appearance"] == "light"


@pytest.mark.parametrize("junk", ["", "DARK", "blue", None, 1, True, ["dark"], {"a": 1}])
def test_odd_saved_choice_counts_as_same_as_windows(window, monkeypatch, junk):  # noqa: F811
    window.engine.save_setting("appearance", junk)
    monkeypatch.setattr(theme, "windows_is_dark", lambda: True)
    theme.use("light")
    theme.use(junk)
    assert theme.colours() is theme.DARK
    window.settings_page.refresh()
    assert window.settings_page.looks["system"].isChecked()
    assert window.engine.settings["appearance"] == junk  # looking at the page changes nothing


def test_following_windows(window, app, monkeypatch):  # noqa: F811
    def windows_changes_to(dark):
        monkeypatch.setattr(theme, "windows_is_dark", lambda: dark)
        scheme = Qt.ColorScheme.Dark if dark else Qt.ColorScheme.Light
        app.styleHints().colorSchemeChanged.emit(scheme)

    windows_changes_to(True)
    assert theme.colours() is theme.DARK and back_of(window.home) == theme.DARK.paper
    windows_changes_to(False)
    assert theme.colours() is theme.LIGHT and back_of(window.home) == theme.LIGHT.paper
    theme.use("light")
    windows_changes_to(True)
    assert theme.colours() is theme.LIGHT  # a fixed choice wins
    theme.use("system")
    assert theme.colours() is theme.DARK


def test_everything_else_gets_the_dark_palette(window, app):  # noqa: F811
    theme.use("dark")
    assert window.palette().color(QPalette.ColorRole.Window) == QColor(theme.DARK.paper)
    menu = window.tray.contextMenu()
    menu.ensurePolished()
    assert back_of(menu) in (theme.DARK.card, theme.DARK.edge)
    window.panel.adjustSize()
    frame = window.panel.grab().toImage()
    assert frame.pixelColor(8, frame.height() // 2).name().upper() == theme.DARK.card


def test_the_tick_is_found(window):  # noqa: F811
    """A picture that is missing would only show as an empty green box."""
    theme.use("dark")
    window.nav.button(3).click()
    table = window.exclusions.table
    table.fill([("a", ("File", "a")), ("b", ("File", "b"))])
    table.check_all(True)
    table.setCurrentCell(1, 1)
    image = table.viewport().grab(table.visualItemRect(table.item(0, 0))).toImage()
    seen = {
        image.pixelColor(x, y).name().upper()
        for x in range(image.width())
        for y in range(image.height())
    }
    assert {theme.DARK.action, theme.DARK.on_action} <= seen
