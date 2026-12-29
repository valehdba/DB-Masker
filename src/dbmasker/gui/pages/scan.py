"""Sensitive data discovery: what is scanned, what was found, and what a person decided about it."""

from __future__ import annotations

from collections import Counter

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QProgressBar,
    QSpinBox,
    QTabWidget,
    QWidget,
)

from dbmasker.detect.coverage import assess
from dbmasker.detect.rules import BY_ID
from dbmasker.engine.approval import plan_from_scan
from dbmasker.gui.common import AppState, Page, show_error, show_exception
from dbmasker.gui.components.basics import Badge, Panel, ToolButton, button, label, scrolled, splitter
from dbmasker.gui.components.charts import ShareChart
from dbmasker.gui.components.grid import DataGrid, framed
from dbmasker.gui.components.rule_dialog import RuleDialog
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.pages.preview import PREVIEW_LIMIT, TablePreviewDialog
from dbmasker.gui.services.jobs import SCAN_MODES, ScanController, ScanOptions
from dbmasker.gui.services.preferences import preferences
from dbmasker.masking.methods import METHODS, rule_from, suggest_rule
from dbmasker.models import Finding, MaskRule
from dbmasker.report import export_findings, scan_status
from dbmasker.reports import RISK, category_label

KINDS = (("string", "Text"), ("int", "Whole numbers"), ("decimal", "Decimal numbers"), ("date", "Dates"),
         ("datetime", "Date and time"), ("json", "JSON"), ("xml", "XML"))
CONFIDENCE = ("Low", "Medium", "High")
RISK_ORDER = {"critical": 0, "high": 1, "normal": 2, "low": 3}
REVIEW_TONES = {"In plan": "ok", "Approved": "ok", "Rejected": "idle", "Excluded": "idle", "Open": "warn"}


def duration(seconds: float | None) -> str:
    if seconds is None:
        return "–"
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02}:{rest:02}" if hours else f"{minutes}:{rest:02}"


class ScanPage(Page):
    def __init__(self, state: AppState, go, scans: ScanController | None = None) -> None:
        super().__init__(state, tr("Sensitive Data Scan"), tr("Finds personal, payment and telecom data by names, "
                                                              "comments and sampled values. Values stay hidden."))
        self.go = go
        self.scans = scans or ScanController(state)
        self.only: list[str] = []
        self._planned: dict = {}
        self._coverage: dict[tuple[str, str, str], str] = {}
        prefs = preferences()
        self.start_button = button(tr("Start scan"), self.start, "primary", icon="scan-search")
        self.cancel_button = button(tr("Cancel"), self.scans.cancel, icon="ban")
        self.retry_button = button(tr("Retry failed"), self.scans.retry_failed, icon="rotate-ccw")
        self.export_button = button(tr("Export"), self.export, icon="download")
        for widget in (self.start_button, self.cancel_button, self.retry_button, self.export_button):
            self.actions.addWidget(widget)

        setup = Panel(tr("Scope"))
        form = QFormLayout()
        self.mode = QComboBox()
        for key, (title, help_, *_) in SCAN_MODES.items():
            self.mode.addItem(tr(title), key)
            self.mode.setItemData(self.mode.count() - 1, tr(help_), Qt.ItemDataRole.ToolTipRole)
        self.mode.setCurrentIndex(max(0, self.mode.findData(prefs.get("scan_mode"))))
        self.mode_help = label("", "small", wrap=True)
        self.sample = QSpinBox()
        self.sample.setRange(20, 100_000)
        self.sample.setValue(prefs.get("sample"))
        self.sample.setGroupSeparatorShown(True)
        self.profile = QComboBox()
        self.profile.addItem(tr("General"), "")
        self.profile.addItem(tr("Telecom and Azerbaijan"), "az-telecom")
        self.profile.setCurrentIndex(max(0, self.profile.findData(prefs.get("profile"))))
        self.confidence = QComboBox()
        for name in CONFIDENCE:
            self.confidence.addItem(tr(name), name)
        self.confidence.setCurrentIndex(max(0, self.confidence.findData(prefs.get("min_confidence"))))
        self.confidence.setToolTip(tr("Findings from this level are ticked and proposed for the plan"))
        self.confidence.currentIndexChanged.connect(lambda _: self.refresh())
        self.schemas = QListWidget()
        self.schemas.setMinimumHeight(90)
        self.schemas.setToolTip(tr("Nothing ticked: every schema this account can see"))
        self.kinds: dict[str, QCheckBox] = {}
        kinds = QWidget()
        box = QFormLayout(kinds)
        box.setContentsMargins(0, 0, 0, 0)
        for (first, a), (second, b) in zip(KINDS[::2], [*KINDS[1::2], ("", "")], strict=True):
            row = QHBoxLayout()
            for key, title in ((first, a), (second, b)):
                if key:
                    check = self.kinds[key] = QCheckBox(tr(title))
                    check.setChecked(True)
                    row.addWidget(check, 1)
            box.addRow(row)
        self.scope = label("", "small", wrap=True)
        self.unscope = button(tr("Scan whole schemas again"), lambda: self.set_tables([]))
        for title, widget in ((tr("Mode"), self.mode), ("", self.mode_help), (tr("Rows per table"), self.sample),
                              (tr("Profile"), self.profile), (tr("Confidence from"), self.confidence),
                              (tr("Schemas"), self.schemas), (tr("Column types"), kinds), ("", self.scope),
                              ("", self.unscope)):
            form.addRow(title, widget)
        setup.body.addLayout(form)
        setup.body.addStretch()
        self.mode.currentIndexChanged.connect(lambda _: self._mode())

        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.now = label("", "small")
        self.risk = ShareChart()
        self.risk.setMinimumHeight(62)
        self.risk.setMaximumHeight(62)

        columns = [
            Col(tr("Database"), lambda f: self._database(), 130, hidden=True),
            Col(tr("Schema"), lambda f: f.schema, 120), Col(tr("Table"), lambda f: f.table, 150),
            Col(tr("Column"), lambda f: f.column, 150), Col(tr("Type"), lambda f: f.data_type, 110),
            Col(tr("Rows (estimate)"), lambda f: f.row_estimate, 110, number=True),
            Col(tr("Category"), lambda f: category_label(f.category), 170),
            Col(tr("Confidence"), lambda f: f.score, 130, lambda f: f"{f.score:.0%}", bar=lambda f: f.score),
            Col(tr("Risk"), lambda f: RISK_ORDER.get(f.sensitivity, 9), 110,
                lambda f: tr(RISK.get(f.sensitivity, "UNKNOWN")),
                tone=lambda f: tone_of(RISK.get(f.sensitivity, "UNKNOWN"))),
            Col(tr("Evidence"), lambda f: f.evidence, 220),
            Col(tr("Method"), lambda f: METHODS[f.method].label if f.method in METHODS else f.method, 170),
            Col(tr("Scan status"), lambda f: self._coverage.get((f.schema, f.table, f.column), ""), 120,
                lambda f: tr(self._coverage.get((f.schema, f.table, f.column), "")), hidden=True),
            Col(tr("Review"), self._review, 110, lambda f: tr(self._review(f)),
                tone=lambda f: REVIEW_TONES[self._review(f)]),
        ]
        self.grid = DataGrid(columns, "findings", checkable=True, empty=(
            "scan-search", tr("No findings"), tr("Start a scan. An empty result after a complete scan is a sampled "
                                                 "result, not a proof.")))
        self.grid.menu = self._menu
        self.grid.picked.connect(self._pick)
        self.grid.opened.connect(lambda f: f and self.change_method([f]))
        tools = (
            ("plus", tr("Add ticked or selected to plan"), lambda: self.add_to_plan(self.grid.chosen())),
            ("circle-check", tr("Approve"), lambda: self.review(self.grid.chosen(), "approved")),
            ("circle-x", tr("Reject as false finding"), lambda: self.review(self.grid.chosen(), "rejected")),
            ("ban", tr("Exclude with a reason"), lambda: self.exclude(self.grid.chosen())),
        )
        for number, (icon, tip, slot) in enumerate(tools):
            self.grid.bar.insertWidget(number, ToolButton(icon, tip, slot))
        self.coverage = DataGrid([
            Col(tr("Schema"), lambda t: t.schema, 130), Col(tr("Table"), lambda t: t.table, 180),
            Col(tr("Status"), lambda t: t.status, 140, lambda t: tr(t.status), tone=lambda t: tone_of(t.status)),
            Col(tr("Rows examined"), lambda t: t.rows_examined, 120, number=True),
            Col(tr("Rows (estimate)"), lambda t: t.row_estimate, 120, number=True),
            Col(tr("Columns"), lambda t: len(t.columns), 90, number=True),
            Col(tr("How"), lambda t: t.method, 220), Col(tr("Detail"), lambda t: t.detail, 300),
        ], "coverage", empty=("table", tr("Nothing scanned yet"), tr("Each table is listed with what was read.")))
        self.coverage.menu = lambda menu, rows: self._table_actions(menu, rows[0].schema, rows[0].table)
        self.tabs = QTabWidget()
        self.tabs.addTab(framed(self.grid), tr("Findings"))
        self.tabs.addTab(framed(self.coverage), tr("Coverage"))
        middle = Panel()
        middle.body.addWidget(self.progress)
        middle.body.addWidget(self.now)
        middle.body.addWidget(self.risk)
        middle.body.addWidget(self.tabs, 1)
        self.plan_button = button(tr("Create plan from findings"), self.create_plan, "primary", icon="clipboard-list")
        foot = QHBoxLayout()
        self.summary = label("", "small", wrap=True)
        foot.addWidget(self.summary, 1)
        foot.addWidget(self.plan_button)
        middle.body.addLayout(foot)
        self.details = FindingPanel(self)
        self.layout_.addWidget(splitter(scrolled(setup), middle, self.details, sizes=(270, 720, 290), name="scan"), 1)
        self.scans.changed.connect(self._running)
        state.scan_changed.connect(self.refresh)
        state.plan_changed.connect(self._plan_changed)
        state.tables_changed.connect(self._schemas)
        state.connection_changed.connect(self._connected)
        self._mode()
        self._connected()
        self.refresh()

    def _database(self) -> str:
        return self.state.config.database if self.state.config else ""

    # -- scope -------------------------------------------------------------------------
    def set_tables(self, names: list[str]) -> None:
        self.only = names
        self.unscope.setVisible(bool(names))
        self.scope.setText(tr("Only: {x}", x=", ".join(names[:6]) + (f" (+{len(names) - 6})" if len(names) > 6 else ""))
                           if names else "")

    def _mode(self) -> None:
        _, help_, reads, *_ = SCAN_MODES[self.mode.currentData()]
        self.mode_help.setText(tr(help_))
        self.sample.setEnabled(reads)

    def _connected(self) -> None:
        self.set_tables([])
        self._schemas()
        self._running()

    def _schemas(self) -> None:
        ticked = set(self.chosen_schemas())
        self.schemas.clear()
        for name in sorted({schema for schema, _ in self.state.tables}):
            item = QListWidgetItem(name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if name in ticked else Qt.CheckState.Unchecked)
            self.schemas.addItem(item)

    def chosen_schemas(self) -> list[str]:
        items = [self.schemas.item(i) for i in range(self.schemas.count())]
        return [i.text() for i in items if i.checkState() == Qt.CheckState.Checked]

    def options(self) -> ScanOptions:
        kinds = [k for k, box in self.kinds.items() if box.isChecked()]
        return ScanOptions(self.mode.currentData(), self.sample.value(), self.chosen_schemas(), list(self.only),
                           [] if len(kinds) == len(self.kinds) else kinds, self.profile.currentData())

    # -- run ---------------------------------------------------------------------------
    def start(self) -> None:
        if self.state.config is None:
            show_error(self, tr("Not connected"), tr("Connect to a database first."))
        elif not any(box.isChecked() for box in self.kinds.values()):
            show_error(self, tr("No column types"), tr("Choose at least one column type."))
        else:
            self.scans.start(self.options())

    def _running(self) -> None:
        scans, on = self.scans, self.scans.running
        self.start_button.setEnabled(not on and self.state.connected)
        self.cancel_button.setEnabled(on)
        self.retry_button.setEnabled(not on and bool(scans.failed_tables()))
        self.progress.setVisible(on)
        self.now.setVisible(on)
        if on:
            self.progress.setRange(0, max(0, scans.total))
            self.progress.setValue(scans.done)
            speed = scans.done / scans.elapsed if scans.elapsed > 1 else 0
            left = (scans.total - scans.done) / speed if speed else None
            self.now.setText(tr("{done} of {total} tables, {speed} tables/s, {left} left: {table}", done=scans.done,
                                total=scans.total or "?", speed=f"{speed:.1f}", left=duration(left), table=scans.table))

    def refresh(self) -> None:
        scan = self.state.scan
        self._planned = self.state.planned()
        self.export_button.setEnabled(scan is not None)
        self.plan_button.setEnabled(scan is not None and bool(scan.findings))
        self._coverage = {}
        if scan is None:
            self.grid.set_records([])
            self.coverage.set_records([])
            self.risk.set([])
            self.summary.setText("")
            self.details.show_finding(None)
            return
        self._coverage = {(t.schema, t.table, c.name): c.status for t in scan.manifest.tables for c in t.columns}
        least = CONFIDENCE.index(self.confidence.currentData())
        self.grid.set_records(scan.findings, [
            f for f in scan.findings if CONFIDENCE.index(f.confidence) >= least and f.action == "mask"])
        self.coverage.set_records(scan.manifest.tables)
        by_risk = Counter(f.sensitivity for f in scan.findings)
        self.risk.set([(tr(RISK[k]), by_risk[k], token) for k, token in
                       (("critical", "critical"), ("high", "orange"), ("normal", "warning"), ("low", "info"))])
        problems = [*scan.manifest.problems, *scan.errors]
        self.summary.setText(scan_status(scan.manifest, assess(plan_from_scan(scan, "Low"))) + (
            "\n" + "; ".join(problems[:3]) if problems else ""))
        self._running()

    def _plan_changed(self) -> None:
        self._planned = self.state.planned()
        self.grid.model.touch()
        self.details.show_finding(self.details.finding)

    # -- decisions ---------------------------------------------------------------------
    def _review(self, finding: Finding) -> str:
        return self.state.review_state(finding, self._planned)

    def _pick(self, finding: Finding | None) -> None:
        self.details.show_finding(finding)

    def rule(self, finding: Finding) -> MaskRule | None:
        column = self.state.column(finding.schema, finding.table, finding.column)
        return rule_from(column, finding) if column is not None else None

    def add_to_plan(self, findings: list[Finding]) -> None:
        items = [(f.schema, f.table, rule) for f in findings if (rule := self.rule(f)) is not None]
        if items:
            for f in findings:
                self.state.reviews[(f.schema, f.table, f.column)] = "approved"
            self.state.add_rules(items)

    def review(self, findings: list[Finding], what: str) -> None:
        """Rejecting is recorded in the plan as well: masking must know that a person looked at it."""
        for f in findings:
            self.state.reviews[(f.schema, f.table, f.column)] = what
        if what == "rejected" and findings:
            self.state.exclude([(f.schema, f.table, f.column) for f in findings], "reviewed: not sensitive")
        self._plan_changed()

    def exclude(self, findings: list[Finding]) -> None:
        if not findings:
            return
        reason, ok = QInputDialog.getText(self, tr("Exclude"), tr("Reason for leaving {n} columns unmasked:",
                                                                  n=len(findings)))
        if ok and reason.strip():
            for f in findings:
                self.state.reviews[(f.schema, f.table, f.column)] = "excluded"
            self.state.exclude([(f.schema, f.table, f.column) for f in findings], reason.strip())

    def change_method(self, findings: list[Finding]) -> None:
        columns = [self.state.column(f.schema, f.table, f.column) for f in findings]
        kinds = {c.kind for c in columns if c is not None}
        first = self._planned.get((findings[0].schema, findings[0].table, findings[0].column)) or self.rule(findings[0])
        if first is None:
            return
        dialog = RuleDialog(self, kinds, first)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            chosen = dialog.result_rule()
            self.state.add_rules([(f.schema, f.table, MaskRule(f.column, chosen.method, dict(chosen.params), f.category))
                                  for f in findings])

    def change_category(self, findings: list[Finding]) -> None:
        labels = {category_label(k): k for k in BY_ID}
        name, ok = QInputDialog.getItem(self, tr("Change classification"), tr("Category:"), sorted(labels),
                                        sorted(labels).index(category_label(findings[0].category)), False)
        if not ok:
            return
        for f in findings:
            column = self.state.column(f.schema, f.table, f.column)
            if column is None:
                continue
            f.category = labels[name]
            f.sensitivity = BY_ID[f.category].sensitivity
            rule = suggest_rule(column, f.category)
            f.method, f.params, f.action = rule.method, rule.params, "mask"
        self.state.scan.manifest.candidates = [
            {**c, "category": f.category, "sensitivity": f.sensitivity, "action": f.action}
            if (f := next((x for x in findings if (x.schema, x.table, x.column)
                           == (c["schema"], c["table"], c["column"])), None)) else c
            for c in self.state.scan.manifest.candidates]
        planned = [(f.schema, f.table, rule) for f in findings
                   if (f.schema, f.table, f.column) in self._planned and (rule := self.rule(f))]
        if self.state.plan.manifest:
            self.state.attach_scan()
        if planned:
            self.state.add_rules(planned)
        self._plan_changed()

    def create_plan(self) -> None:
        """Ticked findings, in one step."""
        chosen = [f for f in self.grid.model.checked_records() if self._review(f) not in ("Rejected", "Excluded")]
        if not chosen:
            show_error(self, tr("Nothing ticked"), tr("Tick the findings that belong into the plan."))
            return
        self.add_to_plan(chosen)
        self.go("plans")

    # -- menus and export --------------------------------------------------------------
    def _menu(self, menu: QMenu, findings: list[Finding]) -> None:
        menu.addAction(tr("Add to plan"), lambda: self.add_to_plan(findings))
        menu.addAction(tr("Approve"), lambda: self.review(findings, "approved"))
        menu.addAction(tr("Reject as false finding"), lambda: self.review(findings, "rejected"))
        menu.addAction(tr("Exclude with a reason"), lambda: self.exclude(findings))
        menu.addAction(tr("Change method..."), lambda: self.change_method(findings))
        menu.addAction(tr("Change classification..."), lambda: self.change_category(findings))
        menu.addSeparator()
        menu.addAction(tr("Tick"), lambda: self.grid.model.set_checked(findings, True))
        menu.addAction(tr("Untick"), lambda: self.grid.model.set_checked(findings, False))
        menu.addSeparator()
        self._table_actions(menu, findings[0].schema, findings[0].table)

    def _table_actions(self, menu: QMenu, schema: str, table: str) -> None:
        for action in self.table_menu(schema, table).actions():
            action.setParent(menu)
            menu.addAction(action)

    def table_menu(self, schema: str, table: str) -> QMenu:
        menu = QMenu(self)
        action = menu.addAction(tr("Preview data (first {n} rows)", n=PREVIEW_LIMIT),
                                lambda: self.preview_table(schema, table).open())
        action.setEnabled(self.state.connected and (schema, table) in self.state.tables)
        return menu

    def preview_table(self, schema: str, table: str) -> TablePreviewDialog:
        return TablePreviewDialog(self, self.state, self.state.tables[(schema, table)])

    def search(self) -> None:
        self.grid.focus_search()

    def export(self) -> None:
        """The findings that are visible with the present filters."""
        scan = self.state.scan
        if scan is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, tr("Export findings"), "findings.html",
                                              "HTML (*.html);;CSV (*.csv);;JSON (*.json)")
        if path:
            try:
                plan = self.state.plan if self.state.plan.manifest else plan_from_scan(scan, "Low")
                export_findings(self.grid.visible(), path, self.state.config.label() if self.state.config else "",
                                scan.manifest, assess(plan))
            except OSError as exc:
                show_exception(self, tr("Export failed"), exc)
                return
            self.state.notify(tr("Exported to {x}", x=path), "ok")


class FindingPanel(Panel):
    """What is known about one finding, and the decisions about it."""

    def __init__(self, page: ScanPage) -> None:
        super().__init__(tr("Details"))
        self.page, self.finding = page, None
        self.name = label(tr("Select a finding"), "section", wrap=True, selectable=True)
        self.risk = Badge("UNKNOWN")
        self.form = QFormLayout()
        self.values = {}
        for key, title in (("category", tr("Category")), ("confidence", tr("Confidence")), ("evidence", tr("Evidence")),
                           ("type", tr("Type")), ("rows", tr("Rows (estimate)")), ("coverage", tr("Scan status")),
                           ("method", tr("Method")), ("review", tr("Review")), ("advice", tr("Advice")),
                           ("comment", tr("Comment"))):
            value = self.values[key] = label("", wrap=True, selectable=True)
            self.form.addRow(label(title, "muted"), value)
        content = QWidget()
        content.setLayout(self.form)
        self.body.addWidget(self.name)
        self.body.addWidget(self.risk)
        self.body.addWidget(scrolled(content), 1)
        self.buttons = [
            button(tr("Add to plan"), lambda: page.add_to_plan([self.finding]), "primary", icon="plus"),
            button(tr("Approve"), lambda: page.review([self.finding], "approved"), icon="circle-check"),
            button(tr("Reject"), lambda: page.review([self.finding], "rejected"), icon="circle-x"),
            button(tr("Exclude with a reason"), lambda: page.exclude([self.finding]), icon="ban"),
            button(tr("Change method..."), lambda: page.change_method([self.finding]), icon="pencil"),
            button(tr("Change classification..."), lambda: page.change_category([self.finding]), icon="tags"),
        ]
        for widget in self.buttons:
            self.body.addWidget(widget)
        self.show_finding(None)

    def sizeHint(self) -> QSize:
        return QSize(290, 500)

    def show_finding(self, f: Finding | None) -> None:
        self.finding = f
        for widget in self.buttons:
            widget.setEnabled(f is not None)
        self.risk.setVisible(f is not None)
        if f is None:
            self.name.setText(tr("Select a finding"))
            for value in self.values.values():
                value.setText("")
            return
        page = self.page
        self.name.setText(f"{f.schema}.{f.table}.{f.column}")
        self.risk.set(RISK.get(f.sensitivity, "UNKNOWN"))
        column = page.state.column(f.schema, f.table, f.column)
        rule = page._planned.get((f.schema, f.table, f.column))
        method = rule.method if rule else f.method
        for key, text in {
            "category": category_label(f.category), "confidence": f"{f.score:.0%} ({tr(f.confidence)})",
            "evidence": f.evidence + (f"\n{f.matches} / {f.examined}" if f.examined else ""), "type": f.data_type,
            "rows": f"~{f.row_estimate:,}", "coverage": tr(page._coverage.get((f.schema, f.table, f.column), "unknown")),
            "method": METHODS[method].label if method in METHODS else method, "review": tr(page._review(f)),
            "advice": f.advice, "comment": column.comment if column else "",
        }.items():
            self.values[key].setText(text)
