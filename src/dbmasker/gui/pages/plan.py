"""Edit which columns are masked and how."""

from __future__ import annotations

import json
from dataclasses import replace

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QSpinBox,
    QWidget,
)

from dbmasker.gui.common import AppState, button, make_table, page_layout, set_row, show_error
from dbmasker.masking import lists
from dbmasker.masking.methods import METHODS
from dbmasker.models import MaskPlan, MaskRule


class RuleDialog(QDialog):
    """Method and parameters for one or many columns."""

    def __init__(self, parent: QWidget, kinds: set[str], rule: MaskRule) -> None:
        super().__init__(parent)
        self.setWindowTitle("Masking method")
        self.setMinimumWidth(460)
        self.rule = rule
        self.widgets: dict[str, QWidget] = {}
        self.form = QFormLayout(self)
        self.method = QComboBox()
        for method in METHODS.values():
            if not kinds or kinds <= set(method.kinds):
                self.method.addItem(method.label, method.id)
        index = self.method.findData(rule.method)
        self.method.setCurrentIndex(max(index, 0))
        self.method.currentIndexChanged.connect(lambda _: self._rebuild())
        self.help = QLabel()
        self.help.setWordWrap(True)
        self.help.setObjectName("hint")
        self.form.addRow("Method", self.method)
        self.form.addRow(self.help)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.form.addRow(buttons)
        self._rebuild()

    def _rebuild(self) -> None:
        for widget in self.widgets.values():
            self.form.removeRow(widget)
        self.widgets = {}
        method = METHODS[self.method.currentData()]
        self.help.setText(method.help)
        current = self.rule.params if method.id == self.rule.method else {}
        for name, default in method.params.items():
            value = current.get(name, default)
            if name == "fields":
                widget = QPlainTextEdit("\n".join(f"{f['path']} = {f['method']}" for f in value))
                widget.setPlaceholderText("/customer/email = email\n/customer/@phone = phone")
                widget.setMinimumHeight(160)
            elif name == "list":
                widget = QComboBox()
                widget.addItems([*lists.user_list_names(), *lists.BUILTIN])
                widget.setCurrentText(str(value) or widget.itemText(0))
            elif isinstance(default, bool):
                widget = QCheckBox()
                widget.setChecked(bool(value))
            elif isinstance(default, int):
                widget = QSpinBox()
                widget.setRange(-2_000_000_000, 2_000_000_000)
                widget.setValue(int(value))
            else:
                widget = QLineEdit(str(value))
            self.widgets[name] = widget
            self.form.insertRow(self.form.rowCount() - 1, name.replace("_", " "), widget)

    def _fields(self, text: str) -> list[dict]:
        """``path = method`` lines; category and parameters survive for unchanged lines."""
        known = {f["path"]: f for f in self.rule.params.get("fields", [])}
        fields = []
        for line in filter(str.strip, text.splitlines()):
            path, _, method = (part.strip() for part in line.rpartition("="))
            if not path:  # no "=": the whole line is a path
                path, method = method, "format_preserving"
            old = known.get(path)
            fields.append(old if old and old["method"] == method
                          else {"path": path, "method": method, "params": {}, "category": ""})
        return fields

    def result_rule(self) -> MaskRule:
        params = {}
        for name, widget in self.widgets.items():
            if isinstance(widget, QPlainTextEdit):
                params[name] = self._fields(widget.toPlainText())
            elif isinstance(widget, QComboBox):
                params[name] = widget.currentText()
            elif isinstance(widget, QCheckBox):
                params[name] = widget.isChecked()
            elif isinstance(widget, QSpinBox):
                params[name] = widget.value()
            else:
                params[name] = widget.text()
        return replace(self.rule, method=self.method.currentData(), params=params)


class AddColumnDialog(QDialog):
    def __init__(self, parent: QWidget, state: AppState) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add a column")
        self.setMinimumWidth(420)
        self.state = state
        form = QFormLayout(self)
        self.table = QComboBox()
        for schema, name in sorted(state.tables):
            self.table.addItem(f"{schema}.{name}", (schema, name))
        self.column = QComboBox()
        self.table.currentIndexChanged.connect(lambda _: self._columns())
        form.addRow("Table", self.table)
        form.addRow("Column", self.column)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self._columns()

    def key(self) -> tuple[str, str]:
        return tuple(self.table.currentData())

    def _columns(self) -> None:
        self.column.clear()
        for column in self.state.tables[self.key()].columns:
            if not column.generated:
                self.column.addItem(f"{column.name}  ({column.data_type})", column.name)


class PlanPage(QWidget):
    def __init__(self, state: AppState, go_to_run) -> None:
        super().__init__()
        self.state = state
        layout = page_layout(
            self, "Masking plan",
            "Double-click a row to change the method. Equal values are masked to equal results for the same "
            "category, so joins between tables keep working.",
        )
        self.grid = make_table(["Schema", "Table", "Column", "Type", "Method", "Parameters"], stretch=5)
        self.grid.doubleClicked.connect(lambda _: self._edit())
        layout.addWidget(self.grid, 1)

        row = QHBoxLayout()
        row.addWidget(button("Change method...", self._edit))
        row.addWidget(button("Add column...", self._add))
        row.addWidget(button("Remove", self._remove))
        row.addStretch()
        row.addWidget(button("Load plan...", self._load))
        row.addWidget(button("Save plan...", self._save))
        row.addWidget(button("Continue to run →", go_to_run, "primary"))
        layout.addLayout(row)
        state.plan_changed.connect(self.refresh)
        self.refresh()

    def _rows(self) -> list[tuple[str, str, MaskRule]]:
        return [(t.schema, t.table, r) for t in self.state.plan.tables for r in t.rules]

    def _column(self, schema: str, table: str, column: str):
        found = self.state.tables.get((schema, table))
        return found.column(column) if found else None

    def refresh(self) -> None:
        rows = self._rows()
        self.grid.setRowCount(len(rows))
        for index, (schema, table, rule) in enumerate(rows):
            column = self._column(schema, table, rule.column)
            method = METHODS.get(rule.method)
            set_row(self.grid, index, [
                schema, table, rule.column, column.data_type if column else "?",
                method.label if method else rule.method,
                ", ".join(f"{k}={len(v) if isinstance(v, list) else v}" for k, v in rule.params.items()),
            ])
        self.grid.resizeColumnsToContents()

    def _selected(self) -> list[tuple[str, str, MaskRule]]:
        rows = self._rows()
        return [rows[i.row()] for i in self.grid.selectionModel().selectedRows()]

    def _edit(self) -> None:
        selected = self._selected()
        if not selected:
            show_error(self, "No selection", "Select one or more rows first.")
            return
        columns = [self._column(s, t, r.column) for s, t, r in selected]
        dialog = RuleDialog(self, {c.kind for c in columns if c}, selected[0][2])
        if dialog.exec() != QDialog.Accepted:
            return
        chosen = dialog.result_rule()
        for schema, table, rule in selected:
            self.state.plan.add(schema, table, MaskRule(rule.column, chosen.method, dict(chosen.params),
                                                        rule.category))
        self.state.plan_changed.emit()

    def _add(self) -> None:
        if not self.state.tables:
            show_error(self, "No tables", "Run a scan first so the table list is known.")
            return
        picker = AddColumnDialog(self, self.state)
        if picker.exec() != QDialog.Accepted or picker.column.currentData() is None:
            return
        schema, table = picker.key()
        column = self._column(schema, table, picker.column.currentData())
        dialog = RuleDialog(self, {column.kind}, MaskRule(column.name, "format_preserving", {}, "custom"))
        if dialog.exec() == QDialog.Accepted:
            self.state.plan.add(schema, table, dialog.result_rule())
            self.state.plan_changed.emit()

    def _remove(self) -> None:
        for schema, table, rule in self._selected():
            for plan in self.state.plan.tables:
                if (plan.schema, plan.table) == (schema, table):
                    plan.rules = [r for r in plan.rules if r.column != rule.column]
        self.state.plan.tables = [t for t in self.state.plan.tables if t.rules]
        self.state.plan_changed.emit()

    def _save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save plan", "masking.plan.json", "Masking plan (*.json)")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(self.state.plan.to_dict(), handle, indent=2)
            except OSError as exc:
                show_error(self, "Save failed", str(exc))

    def _load(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load plan", "", "Masking plan (*.json)")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as handle:
                self.state.plan = MaskPlan.from_dict(json.load(handle))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            show_error(self, "Load failed", f"Not a valid masking plan: {exc}")
            return
        self.state.plan_changed.emit()
