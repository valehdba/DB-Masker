"""The masking plan: which columns are masked, how, and whether the plan may be executed."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QInputDialog,
    QLineEdit,
    QListWidget,
    QMenu,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dbmasker.appdirs import sub_dir
from dbmasker.engine import approval
from dbmasker.errors import SafeError
from dbmasker.gui.common import AppState, Page, ask, show_error, show_exception
from dbmasker.gui.components.basics import (
    Badge,
    Panel,
    ToolButton,
    button,
    form_layout,
    label,
    narrow,
    scrolled,
    splitter,
)
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.components.rule_dialog import RuleDialog, RuleEditor
from dbmasker.gui.components.script_dialog import save_script
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.services.jobs import JobController
from dbmasker.masking.methods import METHODS
from dbmasker.models import MaskPlan, MaskRule
from dbmasker.reports import RISK, category_label

__all__ = ["PlanPage", "RuleDialog"]


class AddColumnDialog(QDialog):
    def __init__(self, parent: QWidget, state: AppState) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Add columns"))
        self.resize(560, 560)
        layout = QVBoxLayout(self)
        planned = state.planned()
        self.rows = [{"s": t.schema, "t": t.name, "c": c} for t in state.tables.values() for c in t.columns
                     if not c.generated and (t.schema, t.name, c.name) not in planned]
        self.grid = DataGrid([Col(tr("Schema"), lambda r: r["s"], 120), Col(tr("Table"), lambda r: r["t"], 170),
                              Col(tr("Column"), lambda r: r["c"].name, 150),
                              Col(tr("Type"), lambda r: r["c"].data_type, 100)], "add-columns", checkable=True)
        self.grid.set_records(self.rows)
        layout.addWidget(self.grid, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class CompareDialog(QDialog):
    """What differs between the plan in use and another one."""

    def __init__(self, parent: QWidget, other: MaskPlan, now: MaskPlan, title: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(900, 480)
        layout = QVBoxLayout(self)

        def rules(plan: MaskPlan) -> dict:
            return {(t.full_name, r.column): f"{r.method} {json.dumps(r.params, sort_keys=True)}"
                    for t in plan.tables for r in t.rules}

        old, new = rules(other), rules(now)
        self.rows = [(tr("Added") if k not in old else tr("Removed") if k not in new else tr("Changed"), *k,
                      old.get(k, ""), new.get(k, "")) for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k)]
        for sign, first, second in ((tr("Excluded"), now, other), (tr("No longer excluded"), other, now)):
            gone = {(e["schema"], e["table"], e.get("column", "")) for e in second.exclusions}
            self.rows += [(sign, f"{e['schema']}.{e['table']}", e.get("column", ""), "", e.get("reason", ""))
                          for e in first.exclusions if (e["schema"], e["table"], e.get("column", "")) not in gone]
        grid = DataGrid([Col(title_, lambda r, i=i: r[i], width) for i, (title_, width) in enumerate((
            (tr("Change"), 120), (tr("Table"), 200), (tr("Column"), 150), (tr("Before"), 200), (tr("Now"), 200)))],
            "compare", empty=("git-compare", tr("No differences"), tr("Both plans mask the same columns in the same "
                                                                      "way.")))
        grid.set_records(self.rows)
        layout.addWidget(grid)
        layout.addWidget(button(tr("Close"), self.accept), 0, Qt.AlignmentFlag.AlignRight)


def seal_or_ask(parent: QWidget, state: AppState) -> bool:
    """Approve the plan. Without a credential store a passphrase has to protect the approval."""
    if state.seal_plan():
        return True
    if not state.trusted:
        return False
    text, ok = QInputDialog.getText(parent, tr("Passphrase"), tr("No credential store is available. Enter a passphrase "
                                                                 "for this plan and its jobs:"),
                                    QLineEdit.EchoMode.Password)
    if not ok or not text:
        return False
    state.passphrase = text
    return state.seal_plan()


class PlanPage(Page):
    def __init__(self, state: AppState, jobs: JobController, go) -> None:
        super().__init__(state, tr("Masking Plans"), tr("Equal values of one mapping domain get equal results, so joins "
                                                        "between tables keep working."))
        self.jobs, self.go = jobs, go
        self.clipboard: MaskRule | None = None
        self.status = Badge("DRAFT")
        self.approve_button = button(tr("Approve plan"), self.approve, "primary", icon="badge-check")
        self.revalidate_button = button(tr("Revalidate"), self.revalidate, icon="refresh-cw",
                                        tip=tr("Scan again and give the plan fresh evidence"))
        more = QPushButton(tr("File"))
        menu = QMenu(more)
        for text, slot in ((tr("Open plan..."), self.open), (tr("Save plan"), self.save),
                           (tr("Save plan as..."), self.save_as), (tr("Compare with file..."), self.compare),
                           (tr("Version history..."), self.versions),
                           (tr("Generate SQL script..."), lambda: save_script(self, self.state)),
                           (tr("New empty plan"), self.new)):
            menu.addAction(text, slot)
        more.setMenu(menu)
        for widget in (self.status, more, self.revalidate_button, self.approve_button):
            self.actions.addWidget(widget)

        left = Panel(tr("Tables"))
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setAccessibleName(tr("Tables"))
        self.tree.itemSelectionChanged.connect(self._filter)
        left.body.addWidget(self.tree, 1)
        self.exclusions = QListWidget()
        self.exclusions.setMaximumHeight(130)
        left.body.addWidget(label(tr("Excluded with a reason"), "muted"))
        left.body.addWidget(self.exclusions)
        left.body.addWidget(button(tr("Remove exclusion"), self.unexclude))

        middle = Panel()
        self.grid = DataGrid([
            Col(tr("Schema"), lambda r: r["s"], 80), Col(tr("Table"), lambda r: r["t"], 105),
            Col(tr("Column"), lambda r: r["r"].column, 115), Col(tr("Method"), lambda r: r["method"], 175),
            Col(tr("Category"), lambda r: category_label(r["r"].category), 160),
            Col(tr("Type"), lambda r: r["type"], 130),
            Col(tr("Mapping domain"), lambda r: r["r"].params.get("group") or r["r"].category, 130),
            Col(tr("Parameters"), lambda r: r["params"], 200),
            Col(tr("State"), lambda r: r["state"], 110, lambda r: tr(r["state"]), tone=lambda r: tone_of(r["state"])),
        ], "plan", empty=("clipboard-list", tr("The plan is empty"), tr("Scan the database and create a plan from the "
                                                                        "findings, or open a saved plan.")))
        self.grid.menu = self._menu
        self.grid.opened.connect(lambda r: r and self.edit())
        self.grid.view.selectionModel().selectionChanged.connect(lambda *_: self._selected())
        self.undo_button = ToolButton("undo-2", tr("Undo (Ctrl+Z)"), state.undo)
        self.redo_button = ToolButton("redo-2", tr("Redo (Ctrl+Y)"), state.redo)
        for number, widget in enumerate((
            ToolButton("plus", tr("Add columns"), self.add), ToolButton("trash-2", tr("Remove from plan"), self.remove),
            ToolButton("copy", tr("Copy settings"), self.copy), ToolButton("clipboard-paste", tr("Paste settings"),
                                                                           self.paste),
            self.undo_button, self.redo_button,
        )):
            self.grid.bar.insertWidget(number, widget)
        middle.body.addWidget(self.grid, 3)
        self.open_label = label(tr("Open before this plan can run"), "section")
        self.open_list = QListWidget()
        self.open_list.setMaximumHeight(130)
        self.open_list.setWordWrap(True)
        middle.body.addWidget(self.open_label)
        middle.body.addWidget(self.open_list)

        right = Panel(tr("Settings"))
        self.chosen = label(tr("Select one or more columns"), "muted", wrap=True)
        self.editor = RuleEditor()
        self.whole = narrow(QComboBox())
        for key, title in (("selection", tr("the selected columns")), ("category", tr("all columns of this category")),
                           ("schema", tr("all matching columns of this schema"))):
            self.whole.addItem(title, key)
        form = form_layout()
        form.addRow(tr("Apply to"), self.whole)
        self.apply_button = button(tr("Apply"), self.apply, "primary")
        self.reset_button = button(tr("Reset to suggestion"), self.reset, icon="rotate-ccw")
        right.body.addWidget(self.chosen)
        holder = QWidget()
        inner = QVBoxLayout(holder)
        inner.setContentsMargins(0, 0, 0, 0)
        inner.addWidget(self.editor, 1)
        right.body.addWidget(scrolled(holder), 1)
        right.body.addLayout(form)
        right.body.addWidget(self.apply_button)
        right.body.addWidget(self.reset_button)
        self.layout_.addWidget(splitter(left, middle, right, sizes=(200, 780, 280), name="plan"), 1)
        for signal in (state.plan_changed, state.tables_changed, state.scan_changed, state.connection_changed):
            signal.connect(self.refresh)
        self.refresh()

    # -- view --------------------------------------------------------------------------
    def refresh(self) -> None:
        state = self.state
        findings = {(f.schema, f.table, f.column): f for f in state.scan.findings} if state.scan else {}
        rows = []
        for t in state.plan.tables:
            for r in t.rules:
                column = state.column(t.schema, t.table, r.column)
                method = METHODS.get(r.method)
                fits = method is not None and (column is None or column.kind in method.kinds)
                rows.append({
                    "s": t.schema, "t": t.table, "r": r, "column": column, "type": column.data_type if column else "?",
                    "method": method.label if method else r.method, "finding": findings.get((t.schema, t.table, r.column)),
                    "params": ", ".join(f"{k}={len(v) if isinstance(v, list) else v}" for k, v in r.params.items()
                                        if k != "group"), "state": "OK" if fits else "Blocked"})
        chosen = {(r["s"], r["t"], r["r"].column) for r in self.grid.selected()}
        self.rows = rows
        self._filter()
        self._reselect(chosen)
        self.tree.blockSignals(True)
        keep = {i.data(0, 256) for i in self.tree.selectedItems()}
        self.tree.clear()
        schemas: dict[str, QTreeWidgetItem] = {}
        for t in state.plan.tables:
            if t.schema not in schemas:
                schemas[t.schema] = QTreeWidgetItem([t.schema])
                schemas[t.schema].setData(0, 256, (t.schema, ""))
                self.tree.addTopLevelItem(schemas[t.schema])
                schemas[t.schema].setExpanded(True)
            item = QTreeWidgetItem([f"{t.table}  ({len(t.rules)})"])
            item.setData(0, 256, (t.schema, t.table))
            schemas[t.schema].addChild(item)
            item.setSelected((t.schema, t.table) in keep)
        self.tree.blockSignals(False)
        self.exclusions.clear()
        for e in state.plan.exclusions:
            name = ".".join(x for x in (e["schema"], e["table"], e.get("column", "")) if x)
            self.exclusions.addItem(f"{name}: {e.get('reason', '')}")
        self._state()

    def _state(self) -> None:
        state = self.state
        ready, approved = state.readiness(), state.approved
        problems = [*ready.coverage, *ready.decisions] if state.plan.rule_count() or state.plan.manifest else []
        if state.plan.manifest and not state.trusted:
            problems.insert(0, tr("The file was changed after its approval, or approved elsewhere. Revalidate it."))
        self.open_list.clear()
        self.open_list.addItems(problems[:500])
        self.open_label.setVisible(bool(problems))
        self.open_list.setVisible(bool(problems))
        name = "APPROVED" if approved and ready.ready else "INCOMPLETE" if problems else "DRAFT"
        self.status.set(name, text=tr(name) + (" *" if state.dirty else ""))
        has = bool(state.plan.rule_count())
        self.approve_button.setEnabled(has and ready.ready and state.trusted and not approved)
        self.revalidate_button.setEnabled(has and state.connected and not state.busy)
        self.undo_button.setEnabled(state.can_undo)
        self.redo_button.setEnabled(state.can_redo)
        self._selected()

    def shown(self) -> None:
        self._state()

    def _filter(self) -> None:
        keys = [i.data(0, 256) for i in self.tree.selectedItems()]
        self.grid.set_records([r for r in self.rows if not keys or (r["s"], "") in keys or (r["s"], r["t"]) in keys])

    def _reselect(self, keys: set) -> None:
        selection = self.grid.view.selectionModel()
        for row in range(self.grid.proxy.rowCount()) if keys else ():
            index = self.grid.proxy.index(row, 0)
            r = self.grid.model.records[self.grid.proxy.mapToSource(index).row()]
            if (r["s"], r["t"], r["r"].column) in keys:
                selection.select(index, selection.SelectionFlag.Select | selection.SelectionFlag.Rows)

    def _selected(self) -> None:
        rows = self.grid.selected()
        for widget in (self.editor, self.apply_button, self.reset_button, self.whole):
            widget.setEnabled(bool(rows))
        if not rows:
            self.chosen.setText(tr("Select one or more columns"))
            return
        first = rows[0]
        self.chosen.setText(f"{first['s']}.{first['t']}.{first['r'].column}" if len(rows) == 1
                            else tr("{n} columns", n=len(rows)))
        self.editor.load(first["r"], {r["column"].kind for r in rows if r["column"]})

    # -- edit --------------------------------------------------------------------------
    def _set(self, rows: list[dict], rule: MaskRule) -> None:
        self.state.add_rules([(r["s"], r["t"], MaskRule(r["r"].column, rule.method, json.loads(json.dumps(rule.params)),
                                                        r["r"].category)) for r in rows])

    def _targets(self, rule: MaskRule) -> list[dict]:
        rows, scope = self.grid.selected(), self.whole.currentData()
        if scope == "selection" or not rows:
            return rows
        first = rows[0]
        kinds = set(METHODS[rule.method].kinds)
        return [r for r in self.rows if r["r"].category == first["r"].category
                and (scope == "category" or r["s"] == first["s"]) and (r["column"] is None or r["column"].kind in kinds)]

    def apply(self) -> None:
        rule = self.editor.result()
        rows = self._targets(rule)
        if rows:
            self._set(rows, rule)

    def edit(self) -> None:
        rows = self.grid.selected()
        if not rows:
            show_error(self, tr("No selection"), tr("Select one or more rows first."))
            return
        dialog = RuleDialog(self, {r["column"].kind for r in rows if r["column"]}, rows[0]["r"])
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._set(rows, dialog.result_rule())

    def add(self) -> None:
        if not self.state.tables:
            show_error(self, tr("No tables"), tr("Scan the database or open the explorer first, so that its tables are "
                                                 "known."))
            return
        picker = AddColumnDialog(self, self.state)
        if picker.exec() != QDialog.DialogCode.Accepted:
            return
        rows = picker.grid.chosen()
        if not rows:
            return
        dialog = RuleDialog(self, {r["c"].kind for r in rows},
                            MaskRule(rows[0]["c"].name, "format_preserving", {}, "custom"))
        if dialog.exec() == QDialog.DialogCode.Accepted:
            rule = dialog.result_rule()
            self.state.add_rules([(r["s"], r["t"], MaskRule(r["c"].name, rule.method, dict(rule.params), "custom"))
                                  for r in rows])

    def remove(self) -> None:
        self.state.remove_rules([(r["s"], r["t"], r["r"].column) for r in self.grid.selected()])

    def copy(self) -> None:
        rows = self.grid.selected()
        if rows:
            self.clipboard = rows[0]["r"]
            self.state.notify(tr("Settings copied"), "info")

    def paste(self) -> None:
        if self.clipboard is None:
            return
        kinds = METHODS[self.clipboard.method].kinds
        rows = [r for r in self.grid.selected() if r["column"] is None or r["column"].kind in kinds]
        if len(rows) < len(self.grid.selected()):
            self.state.notify(tr("The method does not fit every selected column"), "warn")
        self._set(rows, self.clipboard)

    def reset(self) -> None:
        from dbmasker.masking.methods import rule_from

        rows = [r for r in self.grid.selected() if r["finding"] is not None and r["column"] is not None]
        self.state.add_rules([(r["s"], r["t"], rule_from(r["column"], r["finding"])) for r in rows])

    def unexclude(self) -> None:
        row = self.exclusions.currentRow()
        if row >= 0:
            self.state.edit_plan(lambda plan: plan.exclusions.pop(row))

    def set_domain(self) -> None:
        rows = self.grid.selected()
        name, ok = QInputDialog.getText(self, tr("Mapping domain"), tr("Columns of one domain get equal results for "
                                                                       "equal values:"),
                                        text=rows[0]["r"].params.get("group", "") or rows[0]["r"].category)
        if ok:
            self.state.add_rules([(r["s"], r["t"], MaskRule(
                r["r"].column, r["r"].method, {**{k: v for k, v in r["r"].params.items() if k != "group"},
                                               **({"group": name.strip()} if name.strip() else {})}, r["r"].category))
                for r in rows])

    def _menu(self, menu: QMenu, rows: list[dict]) -> None:
        for text, slot in ((tr("Change method..."), self.edit), (tr("Set mapping domain..."), self.set_domain),
                           (tr("Copy settings"), self.copy), (tr("Paste settings"), self.paste),
                           (tr("Reset to suggestion"), self.reset), (tr("Remove from plan"), self.remove)):
            menu.addAction(text, slot)

    # -- approve -----------------------------------------------------------------------
    def approve(self) -> None:
        plan = self.state.plan
        risks = Counter(r["finding"].sensitivity for r in self.rows if r["finding"] is not None)
        text = tr("Approve this plan? {c} columns in {t} tables will be masked, {e} exclusions are recorded.",
                  c=plan.rule_count(), t=len(plan.tables), e=len(plan.exclusions))
        if risks:
            text += "\n" + ", ".join(f"{tr(RISK[k])}: {risks[k]}" for k in RISK if risks[k])
        if not ask(self, tr("Approve plan"), text):
            return
        if not seal_or_ask(self, self.state):
            return
        self.state.plan_changed.emit()
        self.state.notify(tr("The plan is approved"), "ok", "validation")

    def revalidate(self) -> None:
        if self.jobs.revalidate(lambda: self.state.notify(tr("The plan has new scan evidence"), "ok", "plans")):
            self.status.set("RUNNING", text=tr("Scanning..."))

    # -- files -------------------------------------------------------------------------
    def may_discard(self) -> bool:
        return not self.state.dirty or ask(self, tr("Unsaved plan"), tr("The masking plan has unsaved changes. Continue "
                                                                       "and lose them?"))

    def new(self) -> None:
        if self.may_discard():
            self.state.reset_plan(MaskPlan())
            if self.state.scan is not None:
                self.state.attach_scan()

    def open(self, path: str = "") -> None:
        if not self.may_discard():
            return
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, tr("Open plan"), "", tr("Masking plan") + " (*.json)")
        if path:
            try:
                self.state.open_plan(path)
            except (SafeError, OSError) as exc:
                show_exception(self, tr("Open failed"), exc)

    def save(self) -> bool:
        return self._save(self.state.plan_path) if self.state.plan_path else self.save_as()

    def save_as(self) -> bool:
        path, _ = QFileDialog.getSaveFileName(self, tr("Save plan"), self.state.plan_path or "masking.plan.json",
                                              tr("Masking plan") + " (*.json)")
        return bool(path) and self._save(path)

    def _save(self, path: str) -> bool:
        try:
            approved = self.state.save_plan(path)
        except (SafeError, OSError) as exc:
            show_exception(self, tr("Save failed"), exc)
            return False
        self.state.notify(tr("Approved plan saved") if approved else tr("Draft saved: it has to be approved before it "
                                                                        "can run"), "ok" if approved else "warn")
        return True

    def compare(self, path: str = "") -> None:
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, tr("Compare with file"), "", tr("Masking plan") + " (*.json)")
        if path:
            try:
                CompareDialog(self, approval.load_plan(path), self.state.plan, Path(path).name).exec()
            except (SafeError, OSError) as exc:
                show_exception(self, tr("Open failed"), exc)

    def versions(self) -> None:
        found = sorted(sub_dir("plan-versions").glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:100]
        if not found:
            show_error(self, tr("Version history"), tr("Each saved plan is kept here. Nothing was saved yet."))
            return
        name, ok = QInputDialog.getItem(self, tr("Version history"), tr("Compare the plan in use with:"),
                                        [p.stem for p in found], 0, False)
        if ok:
            self.compare(str(next(p for p in found if p.stem == name)))

    def search(self) -> None:
        self.grid.focus_search()

    def export(self) -> None:
        self.go("reports", "plan")

