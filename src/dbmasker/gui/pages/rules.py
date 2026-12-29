"""Built-in and own detection rules, with a test that uses synthetic values."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, replace

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from dbmasker.detect import custom
from dbmasker.detect.custom import CustomRule, RuleSet
from dbmasker.detect.rules import BY_ID, CATEGORIES, TELECOM
from dbmasker.detect.scanner import analyze_column
from dbmasker.errors import InputError, SafeError
from dbmasker.gui.common import AppState, Page, ask, show_error, show_exception
from dbmasker.gui.components.basics import Panel, button, label, splitter
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.masking.methods import METHODS
from dbmasker.models import Column, Table
from dbmasker.reports import RISK, category_label


class CustomRuleDialog(QDialog):
    def __init__(self, parent: QWidget, rule: CustomRule, new: bool) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Detection rule"))
        self.setMinimumWidth(520)
        self.rule = rule
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.id, self.label = QLineEdit(rule.id), QLineEdit(rule.label)
        self.id.setReadOnly(not new)
        self.names = QLineEdit(", ".join(rule.names))
        self.names.setPlaceholderText("loyalty_no, *_badge, badge_*")
        self.shapes = QPlainTextEdit("\n".join(rule.shapes))
        self.shapes.setPlaceholderText("AZE99999999")
        self.shapes.setMaximumHeight(80)
        self.validator = QComboBox()
        self.validator.addItems(["", *custom.VALIDATORS])
        self.validator.setCurrentText(rule.validator)
        self.kinds = {k: QCheckBox(k) for k in custom.KINDS}
        kinds = QHBoxLayout()
        for key, box in self.kinds.items():
            box.setChecked(key in rule.kinds)
            kinds.addWidget(box)
        self.method = QComboBox()
        for m in METHODS.values():
            if m.id != "document":
                self.method.addItem(m.label, m.id)
        self.method.setCurrentIndex(max(0, self.method.findData(rule.method)))
        self.sensitivity = QComboBox()
        for level in custom.SENSITIVITIES:
            self.sensitivity.addItem(tr(RISK[level]), level)
        self.sensitivity.setCurrentIndex(self.sensitivity.findData(rule.sensitivity))
        self.action = QComboBox()
        self.action.addItem(tr("A person decides"), "review")
        self.action.addItem(tr("Propose masking"), "mask")
        self.action.setCurrentIndex(self.action.findData(rule.action))
        self.advice = QLineEdit(rule.advice)
        for title, widget in ((tr("Id"), self.id), (tr("Label"), self.label), (tr("Column names"), self.names),
                              (tr("Value shapes"), self.shapes), (tr("Validator"), self.validator),
                              (tr("Column types"), kinds), (tr("Method"), self.method), (tr("Risk"), self.sensitivity),
                              (tr("Finding"), self.action), (tr("Advice"), self.advice)):
            form.addRow(title, widget)
        layout.addLayout(form)
        layout.addWidget(label(tr("Shapes: 9 is a digit, A a letter, X either; other characters stand for themselves. "
                                  "Rules are data: they cannot run code or SQL."), "hint", wrap=True))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def result_rule(self) -> CustomRule:
        return replace(
            self.rule, id=self.id.text().strip(), label=self.label.text().strip(),
            names=[n.strip() for n in self.names.text().split(",") if n.strip()],
            shapes=[s.strip() for s in self.shapes.toPlainText().splitlines() if s.strip()],
            validator=self.validator.currentText(), kinds=[k for k, b in self.kinds.items() if b.isChecked()],
            method=self.method.currentData(), params=self.rule.params if self.method.currentData() == self.rule.method
            else {}, sensitivity=self.sensitivity.currentData(), action=self.action.currentData(),
            advice=self.advice.text().strip())

    def _check(self) -> None:
        try:
            self.result_rule().check()
        except InputError as exc:
            show_error(self, tr("Not a valid rule"), str(exc))
            return
        self.accept()


class RulesPage(Page):
    def __init__(self, state: AppState) -> None:
        super().__init__(state, tr("Classification Rules"), tr("How columns are recognized. Switching a built-in rule off "
                                                               "is reported in every scan."))
        self.rules = RuleSet()
        for text, slot, icon, style in (
            (tr("New rule"), self.add, "plus", "primary"), (tr("Edit"), self.edit, "pencil", ""),
            (tr("Duplicate"), self.duplicate, "copy", ""), (tr("Switch on / off"), self.toggle, "circle-dot", ""),
            (tr("Delete"), self.delete, "trash-2", ""), (tr("Import"), self.import_, "upload", ""),
            (tr("Export"), self.export, "download", ""),
        ):
            self.actions.addWidget(button(text, slot, style, icon=icon))
        self.grid = DataGrid([
            Col(tr("Category"), lambda r: r["label"], 220), Col(tr("Group"), lambda r: r["group"], 130),
            Col(tr("State"), lambda r: r["state"], 110, lambda r: tr(r["state"]),
                tone=lambda r: "ok" if r["state"] == "Enabled" else "idle"),
            Col(tr("Risk"), lambda r: RISK[r["risk"]], 110, lambda r: tr(RISK[r["risk"]]),
                tone=lambda r: tone_of(RISK[r["risk"]])),
            Col(tr("Found"), lambda r: r["found"], 80, number=True), Col(tr("Method"), lambda r: r["method"], 200),
            Col(tr("Advice"), lambda r: r["advice"], 320),
        ], "rules")
        self.grid.opened.connect(lambda _: self.edit())
        tester = Panel(tr("Test"), tr("Enter a column name and made-up values. Nothing is stored."))
        form = QFormLayout()
        self.column = QLineEdit("loyalty_no")
        self.kind = QComboBox()
        self.kind.addItems(custom.KINDS)
        self.profile = QComboBox()
        self.profile.addItem(tr("General"), "")
        self.profile.addItem(tr("Telecom and Azerbaijan"), "az-telecom")
        self.values = QPlainTextEdit()
        self.values.setPlaceholderText("+994501234567\n0551112233")
        for title, widget in ((tr("Column name"), self.column), (tr("Type"), self.kind), (tr("Profile"), self.profile),
                              (tr("Values"), self.values)):
            form.addRow(title, widget)
        tester.body.addLayout(form)
        tester.body.addWidget(button(tr("Test"), self.test, "primary", icon="play"))
        self.answer = label("", wrap=True)
        tester.body.addWidget(self.answer)
        tester.body.addStretch()
        self.layout_.addWidget(splitter(self.grid, tester, sizes=(820, 330), name="rules"), 1)
        state.scan_changed.connect(self.refresh)
        self.refresh()

    def search(self) -> None:
        self.grid.focus_search()

    def refresh(self) -> None:
        try:
            self.rules = custom.load()
        except InputError as exc:
            self.state.notify(str(exc), "fail", "rules")
            self.rules = RuleSet()
        found = Counter(f.category for f in self.state.scan.findings) if self.state.scan else Counter()
        rows = [{"rule": r, "label": r.label, "group": tr("Own rules"), "risk": r.sensitivity, "id": r.id,
                 "state": "Enabled" if r.enabled else "Disabled", "found": found[r.id],
                 "method": METHODS[r.method].label, "advice": r.advice} for r in self.rules.rules]
        telecom = {c.id for c in TELECOM}
        own = {r.id for r in self.rules.rules}
        for c in [*CATEGORIES, *(BY_ID[i] for i in sorted(set(BY_ID) - {c.id for c in CATEGORIES} - own))]:
            if c.id in own or c.id not in custom.BUILT_IN:
                continue
            rows.append({"rule": None, "id": c.id, "label": c.label, "risk": c.sensitivity, "found": found[c.id],
                         "group": tr("Telecom") if c.id in telecom else tr("General"),
                         "state": "Disabled" if c.id in self.rules.disabled else "Enabled",
                         "method": METHODS[c.method].label if c.method in METHODS else c.method, "advice": c.advice})
        self.grid.set_records(rows)

    def _save(self, rule_set: RuleSet) -> bool:
        try:
            custom.save(rule_set)
        except (SafeError, OSError) as exc:
            show_exception(self, tr("Not saved"), exc)
            return False
        self.refresh()
        return True

    def _own(self) -> CustomRule | None:
        rows = self.grid.selected()
        if not rows or rows[0]["rule"] is None:
            show_error(self, tr("Own rules only"), tr("Select one of your own rules. Built-in rules can be switched "
                                                      "off, not edited."))
            return None
        return rows[0]["rule"]

    def add(self) -> None:
        self._edit(CustomRule("", ""), new=True)

    def edit(self) -> None:
        rule = self._own()
        if rule:
            self._edit(rule, new=False)

    def _edit(self, rule: CustomRule, new: bool) -> None:
        dialog = CustomRuleDialog(self, rule, new)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            fresh = dialog.result_rule()
            rules = [*self.rules.rules, fresh] if new else [fresh if r is rule else r for r in self.rules.rules]
            self._save(RuleSet(rules, self.rules.disabled))

    def duplicate(self) -> None:
        rule = self._own()
        if rule:
            copy = custom.duplicate(rule, {r.id for r in self.rules.rules} | set(BY_ID))
            self._save(RuleSet([*self.rules.rules, copy], self.rules.disabled))

    def toggle(self) -> None:
        rows = self.grid.selected()
        ids = {r["id"] for r in rows if r["rule"] is None}
        own = [r["rule"] for r in rows if r["rule"] is not None]
        rules = [replace(r, enabled=not r.enabled) if any(r is x for x in own) else r for r in self.rules.rules]
        if rows:
            self._save(RuleSet(rules, sorted(set(self.rules.disabled) ^ ids)))

    def delete(self) -> None:
        rule = self._own()
        if rule and ask(self, tr("Delete rule"), tr("Delete the rule '{x}'?", x=rule.label)):
            self._save(RuleSet([r for r in self.rules.rules if r is not rule], self.rules.disabled))

    def import_(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Import"), "", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, encoding="utf-8-sig") as handle:
                fresh = custom.parse(json.load(handle))
        except (OSError, ValueError) as exc:
            show_exception(self, tr("Import failed"), exc)
            return
        taken = {r.id for r in self.rules.rules}
        added = [custom.duplicate(r, taken) if r.id in taken else r for r in fresh.rules]
        if self._save(RuleSet([*self.rules.rules, *added], self.rules.disabled)):
            self.state.notify(tr("{n} rules imported", n=len(added)), "ok")

    def export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, tr("Export"), "rules.json", "JSON (*.json)")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump({"version": 1, "rules": [asdict(r) for r in self.rules.rules],
                               "disabled": self.rules.disabled}, handle, indent=2)
            except OSError as exc:
                show_exception(self, tr("Export failed"), exc)

    def test(self) -> None:
        kind = self.kind.currentText()
        values: list = [x.strip() for x in self.values.toPlainText().splitlines() if x.strip()]
        if kind in ("int", "decimal"):
            values = [int(x) for x in values if x.lstrip("-").isdigit()]
        column = Column(self.column.text().strip() or "column", kind, kind)
        table = Table("test", "test", [column])
        found = analyze_column(table, column, values, self.profile.currentData(), rule_set=self.rules)
        if found is None:
            self.answer.setText(tr("No rule recognizes this column."))
        else:
            off = " " + tr("(this rule is switched off)") if found.category in self.rules.disabled else ""
            self.answer.setText(f"{category_label(found.category)}{off}\n{found.score:.0%}, {found.evidence}\n"
                                f"{METHODS[found.method].label if found.method in METHODS else found.method}")
