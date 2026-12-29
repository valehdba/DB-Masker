"""Right-click preview of table data, against real databases and in the (headless) window."""

import os
import time

import pytest
from test_integration import ENGINES, Db

from dbmasker.db.base import PREVIEW_CHARS

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
LONG = "x" * 3000

TYPES = {
    "postgresql": ("text", "jsonb", "bytea", "int[]", "'{1,2}'", "'\\x00'"),
    "mysql": ("LONGTEXT", "JSON", "BLOB", "GEOMETRY", "ST_GeomFromText('POINT(1 1)')", "'b'"),
    "mssql": ("nvarchar(max)", "xml", "varbinary(max)", "geography", "geography::Point(1, 1, 4326)", "0x00"),
    "oracle": ("CLOB", "XMLTYPE", "BLOB", "INTERVAL DAY TO SECOND", "INTERVAL '1' DAY", "EMPTY_BLOB()"),
}


@pytest.fixture(params=ENGINES)
def db(request):
    database = Db(request.param)
    long_type, doc_type, blob, other, other_value, blob_value = TYPES[request.param]
    database.drop("dbm_t_view")
    names = [database.q(c) for c in ("id", "body", "doc", "bin", "odd")]
    database.adapter.execute(
        f"CREATE TABLE {database.t('dbm_t_view')} ({names[0]} INT PRIMARY KEY, {names[1]} {long_type}, "
        f"{names[2]} {doc_type}, {names[3]} {blob}, {names[4]} {other})")
    doc = "'{\"a\": 1}'" if "json" in doc_type.lower() else "'<a>1</a>'"
    for i in range(130):
        database.adapter.execute(
            f"INSERT INTO {database.t('dbm_t_view')} VALUES ({i}, '{LONG}', {doc}, {blob_value}, {other_value})")
    database.adapter.commit()
    yield database
    database.adapter.rollback()
    database.drop("dbm_t_view")
    database.adapter.close()


def test_preview_returns_100_short_rows(db):
    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n("dbm_t_view"))
    rows = db.adapter.preview_rows(table, 100)
    assert len(rows) == 100
    assert all(len(r[1]) == PREVIEW_CHARS for r in rows)  # cut by the server
    assert "1" in str(rows[0][2]) and rows[0][3].startswith("<") and rows[0][4].startswith("<")


def test_right_click_opens_the_preview(db):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from dbmasker.gui.common import AppState
    from dbmasker.gui.pages.scan import ScanPage

    app = QApplication.instance() or QApplication([])
    state = AppState()
    page = ScanPage(state, lambda: None)
    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n("dbm_t_view"))
    state.tables = {(table.schema, table.name): table}
    assert not page.table_menu(table.schema, table.name).actions()[0].isEnabled()  # not connected
    state.config = db.config
    action = page.table_menu(table.schema, table.name).actions()[0]
    assert action.isEnabled() and "first 100 rows" in action.text()
    dialog = page.preview_table(table.schema, table.name)
    deadline = time.monotonic() + 30
    while dialog.grid.rowCount() == 0 and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    assert dialog.grid.rowCount() == 100 and "not saved" in dialog.status.text()
    dialog.close()
    state.shutdown()
