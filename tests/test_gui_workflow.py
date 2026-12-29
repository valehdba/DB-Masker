"""The whole way through the window, on a real PostgreSQL with synthetic telecom data."""

import os
from dataclasses import replace

import demo_data
import pytest

pytest.importorskip("PySide6")  # the Oracle 11 test client has no desktop

import gui_driver as driver  # noqa: E402
from test_integration import ENGINES, Db

from dbmasker.db import create_adapter
from dbmasker.engine import targets
from dbmasker.engine.state import JobState
from dbmasker.gui.components.options import blockers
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
