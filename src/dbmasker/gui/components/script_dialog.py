"""Write the plan as an SQL script for a DBA, and say what the script leaves out."""

from __future__ import annotations

import re
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QMessageBox, QWidget

from dbmasker.engine.script import Script, generate
from dbmasker.gui.common import show_error, show_exception
from dbmasker.gui.i18n import tr
from dbmasker.gui.services.session import AppState


def database_name(state: AppState) -> str:
    """The name the server gives itself, when it says it."""
    fields = state.identity.fields if state.identity else {}
    for key in ("database", "container", "name"):
        if fields.get(key):
            return str(fields[key])
    return (state.info.database if state.info else "") or (state.config.database if state.config else "")


def make_script(state: AppState, file: str) -> Script:
    assert state.config is not None
    return generate(state.config.engine, database_name(state), state.plan, state.tables,
                    state.info.version if state.info else "", state.approved, file)


def save_script(parent: QWidget, state: AppState) -> Script | None:
    if state.config is None or not state.plan.rule_count():
        show_error(parent, tr("Generate SQL script"), tr("Connect to a database and make a masking plan first."))
        return None
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", database_name(state)) or "database"
    path, _ = QFileDialog.getSaveFileName(parent, tr("Generate SQL script"), f"masking_{name}.sql", "SQL (*.sql)")
    if not path:
        return None
    try:
        script = make_script(state, Path(path).name)
        # SQL Server tools recognise UTF-8 only by its mark, the other clients do not expect one
        encoding = "utf-8-sig" if state.config.engine == "mssql" else "utf-8"
        Path(path).write_text(script.text, encoding=encoding, newline="\n")
    except OSError as exc:
        show_exception(parent, tr("Generate SQL script"), exc)
        return None
    text = tr("The script masks {c} columns in {t} tables. Nothing was executed.", c=script.columns, t=script.tables)
    state.notify(text, "warn" if script.missing else "ok", "plans")
    box = QMessageBox(QMessageBox.Icon.Warning if script.missing else QMessageBox.Icon.Information,
                      tr("Generate SQL script"), text, QMessageBox.StandardButton.Ok, parent)
    notes = tr("Read the notes at its top before running it: it has no checkpoints and no verification, and its values "
               "differ from those of the application.")
    if script.missing:
        notes = tr("{n} columns are NOT masked by the script and stay readable. They are listed below and in the script.",
                   n=len(script.missing)) + "\n\n" + notes
        box.setDetailedText("\n".join(f"{column}: {why}" for column, why in script.missing))
    box.setInformativeText(notes)
    box.exec()
    return script
