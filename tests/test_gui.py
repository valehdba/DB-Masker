"""The real window, without a screen. No database is needed here; test_gui_workflow.py uses one."""

import csv
import io
import json
import threading
import time
import zipfile

import pytest

pytest.importorskip("PySide6")  # the Oracle 11 test client has no desktop

import gui_driver as driver  # noqa: E402
from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence, QShortcut
from shiboken6 import isValid

from dbmasker import reports
from dbmasker.db.checks import Identity
from dbmasker.detect import custom
from dbmasker.detect.coverage import Manifest, TableCoverage
from dbmasker.detect.scanner import ScanResult
from dbmasker.errors import InputError
from dbmasker.gui.components.options import blockers
from dbmasker.gui.design.tokens import theme
from dbmasker.gui.i18n import install, tr
from dbmasker.gui.main_window import MainWindow
from dbmasker.gui.services import profiles
from dbmasker.models import Column, ConnectionConfig, Finding, MaskRule, ServerInfo, Table

INFO = ServerInfo("PostgreSQL 14 (synthetic)", "tester", "copy", False, "user")
SECRET = "Sup3r-secret-pw"


def config(database="copy"):
    return ConnectionConfig("postgresql", "db.example", 5432, database, "tester", SECRET)


def finding(number=0, **changes):
    values = {"schema": f"s{number % 20}", "table": f"t{number % 2000}", "column": f"c{number}", "data_type": "text",
              "category": "email", "confidence": "High", "score": 0.5 + number % 50 / 100, "evidence": "column name",
              "method": "email", "advice": "", "sensitivity": ("critical", "high", "medium")[number % 3]}
    return Finding(**{**values, **changes})


def scan_result(findings, status="sampled"):
    tables, covered = {}, []
    for f in findings:
        tables.setdefault((f.schema, f.table), []).append(Column(f.column, "text", "string"))
    for schema, name in tables:
        covered.append(TableCoverage(schema, name, status, detail="permission denied" if status == "denied" else ""))
    return ScanResult(findings, [Table(s, n, c) for (s, n), c in tables.items()],
                      manifest=Manifest(scan_id="0" * 32, created="2026-01-01T00:00:00", tables=covered))


@pytest.fixture
def window():
    driver.application()
    found = MainWindow()
    found.resize(1366, 768)
    found.show()
    yield found
    found.state._saved = found.state._snapshot()  # no question about unsaved changes
    if isValid(found):  # a language switch replaces the window
        found.close()
        driver.dispose(found)


def press(window, sequence):
    shortcut = next(s for s in window.findChildren(QShortcut) if s.key() == QKeySequence(sequence))
    shortcut.activated.emit()
    driver.application().processEvents()


def test_every_page_opens_in_every_theme(window):
    for mode in ("dark", "light", "contrast"):
        window.prefs.set("theme", mode)
        assert theme.dark == (mode != "light")
        for page in window.pages:
            window.go(page)
            driver.application().processEvents()
            assert window.current() is window.pages[page]


def test_every_navigation_entry_and_shortcut_leads_somewhere(window):
    for page, (button, *_) in window.sidebar.buttons.items():
        button.click()
        assert window.current() is window.pages[page]
    keys = {s.key().toString() for s in window.findChildren(QShortcut)}
    assert {"Ctrl+K", "Ctrl+F", "F5"} <= keys


def test_execute_is_blocked_until_every_step_is_done(window):
    state, page = window.state, window.execution_page
    window.go("execution")
    assert not page.execute_button.isEnabled() and "Not connected" in blockers(state)[0]
    state.set_connection(config(), INFO, Identity("postgresql", {"database": "copy"}, "n1"), "UNKNOWN")
    assert not page.execute_button.isEnabled() and "not an approved masking target" in blockers(state)[0]
    state.set_connection(config(), INFO, state.identity, "PRODUCTION")
    assert "not an approved masking target" in blockers(state)[0]
    state.set_connection(config(), INFO, state.identity, "TEST")
    assert "empty" in blockers(state)[0]
    state.set_scan(scan_result([finding()]))
    state.add_rule("s0", "t0", MaskRule("c0", "email"))
    assert blockers(state)  # approval and validation are open: the button does them itself, a gap in the plan stops it
    assert page.execute_button.isEnabled() == state.readiness().ready


def test_a_partial_scan_is_shown_as_incomplete(window):
    state = window.state
    state.set_connection(config(), INFO, None, "TEST")
    state.set_scan(scan_result([finding()], status="denied"))
    window.go("scan")
    assert "INCOMPLETE" in window.pages["scan"].summary.text().upper()
    assert window.scans.failed_tables() == ["s0.t0"]
    state.add_rule("s0", "t0", MaskRule("c0", "email"))
    assert not state.readiness().ready


def test_results_of_the_old_connection_are_ignored(window):
    state, gate, seen = window.state, threading.Event(), []
    state.set_connection(config("one"), INFO)
    state.run(lambda _: gate.wait(10), seen.append, seen.append)
    state.set_scan(scan_result([finding()]))
    state.set_connection(config("two"), INFO)
    assert state.scan is None and not state.tables  # nothing of the other database stays
    gate.set()
    driver.settle(state)
    assert seen == []


def test_plan_changes_can_be_undone_and_are_marked(window):
    state = window.state
    state.set_scan(scan_result([finding(0), finding(1)]))
    state.add_rule("s0", "t0", MaskRule("c0", "email"))
    state.exclude([("s1", "t1", "c1")], "not personal")
    assert state.dirty and "*" in window.windowTitle()
    state.undo()
    assert not state.plan.exclusions and state.plan.rule_count() == 1
    state.undo()
    assert state.plan.rule_count() == 0 and not state.dirty
    state.redo()
    state.redo()
    assert state.plan.rule_count() == 1 and state.plan.exclusions[0]["reason"] == "not personal"


def test_only_an_unchanged_approved_plan_is_trusted(window, tmp_path):
    state, path = window.state, str(tmp_path / "plan.json")
    state.set_scan(scan_result([finding()]))
    state.add_rule("s0", "t0", MaskRule("c0", "email"))
    assert not state.save_plan(path)  # a draft
    assert state.seal_plan() and state.save_plan(path) and not state.dirty
    state.open_plan(path)
    assert state.approved
    data = json.loads((tmp_path / "plan.json").read_text())
    data["tables"][0]["rules"][0]["method"] = "nullify"
    (tmp_path / "plan.json").write_text(json.dumps(data))
    state.open_plan(path)
    assert not state.approved and not state.seal_plan()  # needs fresh evidence from the database


def test_an_edit_removes_the_approval(window):
    state = window.state
    state.set_scan(scan_result([finding(0), finding(1)]))
    state.add_rule("s0", "t0", MaskRule("c0", "email"))
    assert state.seal_plan() and state.approved
    state.add_rule("s1", "t1", MaskRule("c1", "email"))
    assert not state.approved


def test_passwords_never_reach_the_disk(window, tmp_path):
    profiles.save({"copy": {**config().__dict__, "folder": "Test"}})
    page = window.pages["connections"]
    window.go("connections")
    page.open_profile("copy")
    assert page.password.text() == ""
    profiles.export(tmp_path / "out.json")
    profiles.import_from(tmp_path / "out.json")
    assert set(profiles.load()) == {"copy", "copy (2)"}
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert files and not any(SECRET.encode() in p.read_bytes() for p in files)


def test_100000_findings_stay_usable(window):
    began = time.perf_counter()
    window.state.set_scan(scan_result([finding(i) for i in range(100_000)]))
    window.go("scan")
    grid = window.pages["scan"].grid
    assert grid.proxy.rowCount() == 100_000
    loaded = time.perf_counter()
    grid.proxy.sort_keys([(3, Qt.SortOrder.DescendingOrder)])
    grid.set_search("t1999")
    assert grid.proxy.rowCount() == 50
    searched = time.perf_counter()
    grid.clear_filters()
    assert grid.proxy.rowCount() == 100_000
    # generous: shared CI machines are slow. A tenth of this is normal.
    assert loaded - began < 20 and searched - loaded < 10


def test_the_window_closes_while_work_is_running(window, monkeypatch):
    from dbmasker.gui import main_window

    monkeypatch.setattr(main_window, "confirm", lambda *a, **k: True, raising=False)
    stopped = threading.Event()

    def task(worker):
        worker.cancel.wait(20)
        stopped.set()

    window.state.run(task, lambda _: pytest.fail("a result reached a closed window"))
    window.state.shutdown()
    assert stopped.is_set() and not window.state.busy


def test_an_error_in_a_task_is_reported_without_its_message(window):
    def task(_):
        raise ValueError(f"duplicate key value ({SECRET})")

    window.state.run(task, lambda _: None)
    driver.settle(window.state)
    assert window.state.notices[0].level == "fail" and SECRET not in window.state.notices[0].text


def test_commands_find_tables_and_columns(window):
    window.state.set_scan(scan_result([finding(7, column="loyalty_no")]))
    names = [text for _, text, *_ in window.commands()]
    assert "s7.t7" in names and "s7.t7.loyalty_no" in names


# -- languages ----------------------------------------------------------------------------
@pytest.mark.parametrize("language", ["az", "tr", "ru"])
def test_every_text_is_translated(language):
    import string
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import translations

    words = translations.catalog(language)
    texts = translations.texts()
    assert [t for t in texts if not words.get(t)] == []

    def names(text):
        return sorted(name for _, name, _, _ in string.Formatter().parse(text) if name)

    assert [t for t in texts if names(t) != names(words[t])] == []
    driver.application()
    assert install(language) == language
    try:
        assert tr("Execution Center") == words["Execution Center"]  # the built catalog is current
        assert [t for t in texts if tr(t) != words[t]] == []
    finally:
        install("en")


def test_the_language_changes_while_the_plan_stays(window):
    app = driver.application()
    window.state.set_scan(scan_result([finding()]))
    window.state.add_rule("s0", "t0", MaskRule("c0", "email"))
    window.prefs.set("language", "ru")
    driver.wait(lambda: app.property("main_window") not in (None, window), what="new window")
    fresh = app.property("main_window")
    try:
        assert fresh.state is window.state and fresh.state.plan.rule_count() == 1
        assert tr("Execution Center") != "Execution Center"
        assert fresh.sidebar.buttons["execution"][0].text().strip() == tr("Execution Center")
    finally:
        fresh.state._saved = fresh.state._snapshot()
        fresh.close()
        driver.dispose(fresh)
        app.setProperty("main_window", None)
        install("en")


def test_english_can_be_chosen_from_any_language(window):
    app = driver.application()
    install("az")
    window.prefs.set("language", "az")
    driver.wait(lambda: app.property("main_window") not in (None, window), what="Azerbaijani window")
    azeri = app.property("main_window")
    azeri.go("plans")
    actions = {a.text(): a for a in azeri._languages().actions()}
    assert {"English", "Azərbaycanca", "Türkçe", "Русский"} <= set(actions) and actions["Azərbaycanca"].isChecked()
    assert "English" in [text for _, text, _, _ in azeri.commands()]
    actions["English"].trigger()
    driver.wait(lambda: app.property("main_window") is not azeri, what="English window")
    english = app.property("main_window")
    try:
        assert english.current() is english.pages["plans"]  # the page stays
        assert english.sidebar.buttons["execution"][0].text().strip() == "Execution Center"
    finally:
        english.close()
        driver.dispose(english)
        app.setProperty("main_window", None)
        install("en")


# -- own rules ----------------------------------------------------------------------------
def test_own_rules_find_values_and_survive_a_restart():
    rule = custom.CustomRule("loyalty", "Loyalty number", ["loyalty_no"], ["LC-999999"])
    custom.save(custom.RuleSet([rule], ["postal_code"]))
    found = custom.load()
    assert found.rules == [rule] and found.disabled == ["postal_code"]
    column = Column("loyalty_no", "text", "string")
    hit = custom.match(found, Table("s", "t", [column]), column, ["LC-123456", "LC-000001"])
    assert hit is not None and hit.category == "loyalty"
    other = Column("remark", "text", "string")
    assert custom.match(found, Table("s", "t", [other]), other, ["hello"]) is None


@pytest.mark.parametrize("data", [
    {"rules": [{"id": "Bad Id", "label": "x"}]}, {"rules": [{"id": "ok_id", "label": "x", "code": "import os"}]},
    {"rules": [{"id": "ok_id", "label": "x", "names": ["a"], "method": "no such method"}]}])
def test_rule_files_are_data_and_checked(data):
    with pytest.raises(InputError):
        custom.parse(data)


# -- reports ------------------------------------------------------------------------------
def facts():
    from dbmasker.engine import history

    hostile = finding(0, table="=cmd|' /C calc'!A0", column="<script>alert(1)</script>")
    return reports.Facts("PostgreSQL copy", history.scan_data(scan_result([hostile]), "PostgreSQL copy", 1.0))


@pytest.mark.parametrize("kind", list(reports.KINDS))
def test_every_report_is_written_in_every_format(kind, tmp_path):
    from dbmasker.gui.services.pdf import write_pdf

    driver.application()
    report = reports.build(kind, facts())
    for name in ("html", "json", "csv", "xlsx"):
        reports.write(report, tmp_path / f"r.{name}")
    write_pdf(report, str(tmp_path / "r.pdf"))
    assert "<script>" not in (tmp_path / "r.html").read_text()
    json.loads((tmp_path / "r.json").read_text())
    rows = list(csv.reader(io.StringIO((tmp_path / "r.csv").read_text(encoding="utf-8-sig"))))
    assert not [c for row in rows for c in row if c.startswith(("=", "@", "+"))]
    assert zipfile.ZipFile(tmp_path / "r.xlsx").testzip() is None
    sheets = [n for n in zipfile.ZipFile(tmp_path / "r.xlsx").namelist() if "sheet" in n]
    assert sheets and not any(b"<f>" in zipfile.ZipFile(tmp_path / "r.xlsx").read(n) for n in sheets)
    assert (tmp_path / "r.pdf").read_bytes().startswith(b"%PDF")


def test_icon_and_author():
    """The executable's icon has every size Windows asks for, and the build finds the author."""
    import re
    import struct
    from pathlib import Path

    from dbmasker import __author__

    root = Path(__file__).resolve().parent.parent
    data = (root / "packaging" / "dbmasker.ico").read_bytes()
    count = struct.unpack("<HHH", data[:6])[2]
    assert [data[6 + 16 * n] or 256 for n in range(count)] == [16, 24, 32, 48, 64, 128, 256]
    source = (root / "src" / "dbmasker" / "__init__.py").read_text(encoding="utf-8")
    assert re.search('__author__ = "([^"]+)"', source)[1] == __author__


def test_logo_follows_the_theme(window):
    from dbmasker.gui.components.brand import BrandLogo
    from dbmasker.gui.design.tokens import theme

    logo, before = BrandLogo(), theme.mode
    logo.resize(logo.sizeHint())
    try:
        seen = []
        for mode in ("light", "dark"):
            theme.configure(mode, False, theme.font_size)
            theme.changed.emit()
            assert logo.renderer.isValid()
            seen.append(logo.grab().toImage())
        assert seen[0] != seen[1]
    finally:
        theme.configure(before, False, theme.font_size)
        theme.changed.emit()
