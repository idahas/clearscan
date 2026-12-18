"""The question about what to clean up together with malicious files. Nothing real is touched."""

from __future__ import annotations

import pytest
from PyQt6.QtCore import QPoint, QRect, Qt, QTimer
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QLabel, QWidget
from test_ui import app, click, shot  # noqa: F401 - app is a fixture

from clearscan.cleanup import Program, Startup, Traces
from clearscan.scanner import Threat
from clearscan.ui import cleanup as ui
from clearscan.ui import theme

FOLDER = "C:\\Users\\Anna\\AppData\\Roaming\\"
FILE = FOLDER + "Updater\\updater.exe"
WHY = "ClearScan does not change Windows services."


def threat(path=FILE, inside=""):
    return Threat(path, "0" * 64, 1000, "Trojan", "Bad.", "High", "Evil", inside)


def programs(path=FILE, count=1):
    return tuple(Program(100 + i, path, 5) for i in range(count))


def entry(where="Scheduled task Updater", command=f'"{FILE}" /silent', why_not=""):
    return Startup("task", where, command, (where, command), why_not)


@pytest.fixture
def show(app):  # noqa: F811
    windows = []

    def build(threats, traces, delete=False):
        w = ui.CleanupWindow(None, threats, traces, delete)
        windows.append(w)
        w.show()
        w.activateWindow()
        QTest.qWait(20)
        return w

    yield build
    for w in windows:
        w.hide()
        w.deleteLater()


def words(w):
    """Everything that can be read, without the marks that keep names in place."""
    labels = [x for x in w.findChildren(QLabel) if x.isVisible()]
    text = "\n".join(x.text() for x in labels) + "\n" + "\n".join(t.text() for t in w.ticks)
    return "".join(c for c in text if c not in "\u200e\u2066\u2069")


def assert_nothing_is_cut_off(w):
    for text in w.findChildren(QLabel):
        if text.isVisible() and text.wordWrap():
            assert text.height() >= text.heightForWidth(text.width()), text.text()
        elif text.isVisible() and text.text():
            assert text.height() >= text.fontMetrics().height(), text.text()
    inside = w.rect()
    for b in (w.no, w.yes):
        assert inside.contains(QRect(b.mapTo(w, QPoint()), b.size()))
        assert b.width() >= b.sizeHint().width()
    for tick in w.ticks:
        assert tick.fontMetrics().horizontalAdvance(tick.text()) <= tick.width()


def test_one_file(show):
    one, two = entry(), entry("Starts with Windows (registry: Run)")
    w = show([threat()], {FILE: Traces(programs(count=3), (one, two))})
    text = words(w)
    assert "“updater.exe” is running and starts with Windows" in text
    for part in ("3 copies", one.where, two.where, "/silent", FILE, "unsaved work", "put back"):
        assert part in text
    assert len(w.ticks) == 3 and all(t.isChecked() for t in w.ticks)
    assert w.plan() == ui.Plan(programs(count=3), (one, two))
    assert w.yes.text() == "Clean up and quarantine" and w.yes.objectName() == "primary"
    assert w.yes.isDefault() and w.focusWidget() is w.yes
    assert_nothing_is_cut_off(w)
    shot(w, "cleanup-1-one")


@pytest.mark.parametrize(
    ("traces", "heading"),
    [
        (Traces(programs()), "“updater.exe” is running"),
        (Traces((), (entry(),)), "“updater.exe” starts with Windows"),
    ],
)
def test_the_heading_says_what_was_found(show, traces, heading):
    w = show([threat()], {FILE: traces})
    assert words(w).count(heading) == 1 and "copies" not in words(w)
    assert ("unsaved" in words(w)) == bool(traces.programs)
    assert ("put back" in words(w)) == bool(traces.startups)


def test_several_files(show):
    paths = [f"{FOLDER}{i}.exe" for i in range(4)]
    files = [threat(p) for p in paths]
    w = show(files, {paths[0]: Traces(programs(paths[0])), paths[1]: Traces((), (entry(),))})
    assert w.heading.text() == "2 of 4 files are running or start with Windows"
    assert "The other 2 files go to quarantine" in w.text.text()
    w = show(files[:2], {p: Traces(programs(p)) for p in paths})
    assert w.heading.text() == "2 files are running"


def test_what_is_unticked_is_left_alone(show):
    keep, remove = entry("Scheduled task A"), entry("Scheduled task B")
    w = show([threat()], {FILE: Traces(programs(), (keep, remove))})
    running, first, second = w.ticks
    before = w.height()
    assert not w.cards[0].warning.isVisible()
    click(running)
    QTest.qWait(20)
    warning = w.cards[0].warning
    assert warning.isVisible() and "probably cannot be moved to quarantine" in warning.text()
    assert running.accessibleDescription() == warning.text()
    assert before < w.height() <= before + warning.height() + w.cards[0].body.spacing()
    assert_nothing_is_cut_off(w)
    click(first)
    assert w.plan() == ui.Plan((), (remove,))
    click(second)
    assert w.plan() == ui.Plan((), ()) and w.yes.text() == "Quarantine"
    click(running)
    QTest.qWait(20)
    assert not warning.isVisible() and w.height() == before
    assert w.plan() == ui.Plan(programs(), ())


def test_an_entry_that_starts_two_files_is_one_choice(show):
    other, both = FOLDER + "b.exe", entry()
    traces = {FILE: Traces((), (both,)), other: Traces(programs(other), (both,))}
    w = show([threat(), threat(other)], traces)
    assert w.plan().remove == (both,)
    click(w.ticks[0])
    assert [t.isChecked() for t in w.ticks] == [False, True, False]
    assert w.plan() == ui.Plan(programs(other), ())


def test_what_clearscan_cannot_remove_is_explained(show):
    kept, gone = entry("Windows service Updater", why_not=WHY), entry()
    w = show([threat()], {FILE: Traces((), (kept, gone))})
    assert kept.where in words(w) and WHY in words(w)
    assert len(w.ticks) == 1 and w.plan() == ui.Plan((), (gone,))
    assert_nothing_is_cut_off(w)
    w = show([threat()], {FILE: Traces((), (kept,))})
    assert not w.ticks and w.plan() == ui.Plan((), ())
    assert w.yes.text() == "Quarantine" and not w.note.isVisible()
    assert_nothing_is_cut_off(w)


def test_deleting_names_every_file_and_defaults_to_cancel(show):
    archive = threat(FOLDER + "all.zip", "inner/evil.js")
    others = [threat(f"{FOLDER}file{i}.dll") for i in range(12)]
    w = show([threat(), archive, *others], {FILE: Traces(programs(), (entry(),))}, delete=True)
    text = words(w)
    assert "All 14 files will be permanently deleted. This cannot be undone." in text
    assert "cannot be brought back" in text and "all.zip (the whole file)" in text
    assert all(t.name in text for t in others)
    assert w.yes.text() == "Clean up and delete" and w.yes.objectName() == "danger"
    assert w.no.isDefault() and not w.yes.isDefault() and w.focusWidget() is w.no
    click(w.ticks[0])
    assert "probably cannot be deleted" in words(w)
    QTest.keyClick(w.ticks[0], Qt.Key.Key_Return)  # in the list, Enter is the default button
    assert not w.isVisible() and w.result() == 0


def test_thousands_of_files_open_quickly_and_are_counted(show):
    others = [threat(f"{FOLDER}file{i}.dll") for i in range(5000)]
    w = show([threat(), *others], {FILE: Traces(programs())}, delete=True)
    assert "All 5,001 files" in words(w) and "…and 4,800 more" in words(w)


@pytest.mark.parametrize("look", theme.LOOKS)
def test_dozens_of_entries_scroll(show, look):
    theme.use(look)
    try:
        files = [threat(f"{FOLDER}{i}\\program-{i}.exe") for i in range(30)]
        traces = {
            t.path: Traces(programs(t.path), tuple(entry(f"Task {t.name} {k}") for k in range(4)))
            for t in files
        }
        w = show(files, traces)
        assert w.height() <= w.screen().availableGeometry().height() * ui.TALLEST
        bar = w.area.verticalScrollBar()
        assert bar.maximum() > 0 and w.area.horizontalScrollBar().maximum() == 0
        assert len(w.plan().remove) == 120 and len(w.plan().stop) == 30
        assert_nothing_is_cut_off(w)

        last = w.cards[-1].running
        last.setFocus()
        w.area.ensureWidgetVisible(last)
        place, height = bar.value(), w.height()
        assert place > 0
        click(last)  # the list stays where it is
        QTest.qWait(20)
        assert bar.value() == place and w.height() == height
        assert len(w.plan().stop) == 29
    finally:
        theme.use("system")


def test_small_screen(show, monkeypatch):
    monkeypatch.setattr(ui, "TALLEST", 0.48)  # 384 pixels: a small laptop with large text
    w = show([threat()], {FILE: Traces(programs(), (entry(), entry("Scheduled task B")))})
    assert w.height() <= 384 and w.area.verticalScrollBar().maximum() > 0
    assert_nothing_is_cut_off(w)


def test_few_entries_give_a_small_window(show):
    w = show([threat()], {FILE: Traces(programs())})
    assert w.height() < 340 and w.area.verticalScrollBar().maximum() == 0
    assert w.area.height() == w.cards[0].height()  # no empty space
    assert w.area.focusPolicy() == Qt.FocusPolicy.NoFocus
    assert_nothing_is_cut_off(w)


def test_names_cannot_distort_the_window(show):
    plain = show([threat()], {FILE: Traces(programs(), (entry(),))})
    nasty = "<b>big<img src=x>&\u202e\u2066\n\n\x07" + "W" * 250 + ".exe"
    where = "Scheduled task <h1>&A\n\nשלום\u202e" + "x" * 400
    command = "cmd \u202e\n" + "A" * 30000 + "<script>"
    path = FOLDER + nasty
    w = show([threat(path)], {path: Traces(programs(path), (entry(where, command),))})
    assert w.width() == plain.width() and w.height() <= plain.height() + 30
    assert_nothing_is_cut_off(w)
    shown = [x for x in w.findChildren(QLabel) if x.isVisible()] + w.ticks
    for x in shown:
        assert not set(x.text()) & set("\u202e\n\x07"), x.text()
        assert len(x.toolTip()) < 5000 and "<b>" not in x.toolTip() and "<h1>" not in x.toolTip()
        assert not set(x.accessibleName()) & set("\u202e\n\x07")
    assert all(x.textFormat() == Qt.TextFormat.PlainText for x in w.findChildren(QLabel))
    assert "&&A" in w.ticks[1].text()  # shown as one &, not as an underlined A
    assert "&lt;h1&gt;&amp;A" in w.ticks[1].toolTip()
    assert w.plan().remove[0].command == command  # only what is shown is changed


def test_hebrew_names_stay_on_the_left(show):
    path = FOLDER + "שלום.exe"
    w = show([threat(path)], {path: Traces(programs(path))})
    names = [x.text() for x in w.findChildren(QLabel) if "שלום" in x.text()]
    assert len(names) == 3 and not any(name.isspace() for name in names)
    for name in names:
        before, _, after = name.partition("\u2066")
        assert not any("\u0590" <= c <= "\u05ff" for c in before) and "\u2069" in after


def test_keyboard(show):
    w = show([threat()], {FILE: Traces(programs(), (entry(),))})
    seen = []
    for _ in range(4):
        seen.append(w.focusWidget())
        QTest.keyClick(seen[-1], Qt.Key.Key_Tab)
    assert seen == [w.yes, *w.ticks, w.no] and w.focusWidget() is w.yes
    assert [t.accessibleName() for t in w.ticks] == [
        "Stop updater.exe, which is running",
        "Remove from startup: Scheduled task Updater, which starts updater.exe",
    ]
    tick = w.ticks[0]
    without = tick.grab().toImage()
    tick.setFocus()
    assert tick.grab().toImage() != without  # the focus can be seen
    QTest.keyClick(tick, Qt.Key.Key_Space)
    assert not tick.isChecked()
    QTest.keyClick(tick, Qt.Key.Key_Escape)
    assert not w.isVisible() and w.result() == 0


@pytest.mark.parametrize("agree", [True, False])
def test_ask(app, agree):  # noqa: F811
    parent = QWidget()
    one = entry()
    seen = []

    def answer():
        w = QApplication.activeModalWidget()
        seen.append(w)
        (w.yes if agree else w.no).click()

    QTimer.singleShot(50, answer)
    plan = ui.ask(parent, [threat()], {FILE: Traces(programs(), (one,))}, delete=True)
    assert plan == (ui.Plan(programs(), (one,)) if agree else None)
    assert isinstance(seen[0], ui.CleanupWindow) and seen[0].parentWidget() is parent
