"""The whole way through the window, on a real PostgreSQL with synthetic telecom data."""

import os
from dataclasses import replace

import demo_data
import pytest

pytest.importorskip("PySide6")  # the Oracle 11 test client has no desktop

import gui_driver as driver  # noqa: E402
from PySide6.QtWidgets import QDialog  # noqa: E402
from test_integration import ENGINES, Db

from dbmasker.db import create_adapter
from dbmasker.engine import targets
from dbmasker.engine.state import JobState
from dbmasker.gui.components import script_dialog
from dbmasker.gui.components.options import blockers
from dbmasker.gui.components.steps import steps
from dbmasker.gui.main_window import MainWindow
from dbmasker.gui.pages.execution import ConfirmDialog, database_name
from dbmasker.models import MaskPlan


@pytest.fixture(params=[e for e in ENGINES if e == "postgresql"] or [pytest.param("", marks=pytest.mark.skip)])
def demo(request):
    found = Db(request.param)
    base = found.config
    found.adapter.close()
    name = f"dbm_demo_{os.getpid()}"
    demo_data.create(base.host, base.port, name, base.user, base.password, rows=300)
    yield replace(base, database=name)
    demo_data.drop(base.host, base.port, name, base.user, base.password)


@pytest.fixture
def window():
    driver.application()
    found = MainWindow()
    found.show()
    yield found
    found.state.shutdown()
    found.state._saved = found.state._snapshot()
    found.close()
    driver.dispose(found)


def emails(config):
    adapter = create_adapter(config)
    adapter.connect()
    try:
        return {r[0] for r in adapter.query("SELECT email FROM crm.customers")}
    finally:
        adapter.close()


def test_from_connection_to_release_decision(demo, window):
    state, before = window.state, emails(demo)
    driver.connect(window, demo)
    assert state.connected and state.environment == "UNKNOWN"
    driver.scan(window)
    assert "not an approved masking target" in blockers(state)[0]  # reading is allowed, writing is not
    driver.plan_everything(window)
    driver.approve_database(window)
    assert state.environment == "TEST" and "not approved" in blockers(state)[0]
    assert state.seal_plan()
    assert "Validate" in blockers(state)[0]
    driver.validate(window)
    assert blockers(state) == []
    window.go("execution")
    window.execution_page.dry_run()
    driver.settle(state)
    assert emails(demo) == before
    window.jobs.start(state.copy_plan(), window.options.options(False))
    driver.settle(state)
    assert window.jobs.result.release.ready
    assert not emails(demo) & before
    window.go("history")
    assert window.pages["history"].grid.proxy.rowCount() == 1
    window.go("verification")
    assert window.pages["verification"].grid.proxy.rowCount() > 20


def test_revoking_the_approval_closes_the_way_again(demo, window):
    driver.connect(window, demo)
    driver.approve_database(window)
    assert window.state.environment == "TEST"
    targets.revoke("demo-copy")
    window.state.refresh_environment()
    assert "not an approved masking target" in blockers(window.state)[0]


def test_a_stopped_job_waits_for_recovery_and_resumes(demo, window):
    state, before = window.state, emails(demo)
    driver.connect(window, demo)
    driver.approve_database(window)
    driver.scan(window)
    driver.plan_everything(window)
    assert state.seal_plan()
    driver.validate(window)
    options = replace(window.options.options(False), batch_size=100, pause_ms=150)
    window.jobs.start(state.copy_plan(), options)
    driver.wait(lambda: window.jobs.totals()["rows"] > 0, what="first batch")
    window.jobs.stop()
    driver.settle(state)
    jobs = JobState.unfinished()
    assert len(jobs) == 1
    window.go("active")
    assert window.pages["active"].grid.proxy.rowCount() == 1
    window.jobs.start(MaskPlan.from_dict(jobs[0].plan), window.options.options(False), jobs[0])
    driver.settle(state)
    assert not JobState.unfinished() and window.jobs.result.release.ready
    assert not emails(demo) & before


def test_confirmation_needs_the_name_and_the_statement(demo, window):
    driver.connect(window, demo)
    dialog = ConfirmDialog(None, database_name(window.state), [], [])
    assert not dialog.ok.isEnabled()
    dialog.name.setText(demo.database)
    assert not dialog.ok.isEnabled()
    dialog.backup.setChecked(True)
    assert dialog.ok.isEnabled()
    dialog.name.setText(demo.database.upper())
    assert not dialog.ok.isEnabled()
    dialog.close()


def test_one_button_approves_validates_asks_and_masks(demo, window, monkeypatch):
    state, page, before = window.state, window.execution_page, emails(demo)
    driver.connect(window, demo)
    driver.scan(window)
    driver.plan_everything(window)
    window.go("execution")
    assert not page.execute_button.isEnabled()  # the database is not registered
    driver.approve_database(window)
    assert page.execute_button.isEnabled() and not state.approved

    asked = []
    monkeypatch.setattr(ConfirmDialog, "exec", lambda self: asked.append(self.expected) or QDialog.DialogCode.Rejected)
    page.execute()
    driver.settle(state)
    assert asked == [demo.database] and not state.approved  # a cancelled start leaves no approval behind
    assert emails(demo) == before and page.execute_button.isEnabled()

    monkeypatch.setattr(ConfirmDialog, "exec", lambda self: QDialog.DialogCode.Accepted)
    phases, texts = set(), set()
    window.jobs.changed.connect(lambda: (phases.add(window.jobs.phase()), texts.add(page.bar.format())))
    page.execute()
    driver.wait(lambda: window.jobs.result is not None, what="masking")
    driver.settle(state)
    assert window.jobs.result.ok and not emails(demo) & before
    assert {"Preparing", "Masking"} <= phases and "100%" in page.bar.format(), (phases, texts)
    assert page.numbers["started"].text() != "–" and page.numbers["finish"].text()[0] != "~"
    assert [done for _, _, done in steps(state, window.jobs)] == [True] * 6


def test_a_script_is_saved_for_the_dba(demo, window, monkeypatch, tmp_path):
    driver.connect(window, demo)
    driver.scan(window)
    driver.plan_everything(window)
    target = tmp_path / "out.sql"
    monkeypatch.setattr(script_dialog.QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    monkeypatch.setattr(script_dialog.QMessageBox, "exec", lambda self: 0)
    script = script_dialog.save_script(window, window.state)
    text = target.read_text(encoding="utf-8")
    assert script.columns + len(script.missing) == window.state.plan.rule_count() and script.columns > 10
    assert demo.password not in text and f"'{demo.database}'" in text and text.count("COMMIT;") == script.tables


def test_a_broken_check_leaves_no_approval(demo, window, monkeypatch):
    state, page = window.state, window.execution_page
    driver.connect(window, demo)
    driver.scan(window)
    driver.plan_everything(window)
    driver.approve_database(window)

    def broken(self):
        raise ConnectionError("server went away")

    monkeypatch.setattr("dbmasker.gui.services.jobs.JobRunner.inspect", broken)
    page.execute()
    driver.settle(state)
    assert not state.approved and page.execute_button.isEnabled() and not window.jobs.running
