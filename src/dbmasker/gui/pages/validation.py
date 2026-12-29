"""Everything that is checked before a write, and what masked values would look like."""

from __future__ import annotations

import csv
import json

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QCheckBox, QFileDialog, QHBoxLayout, QMenu, QTabWidget

from dbmasker.engine.runner import JobResult
from dbmasker.engine.validation import GROUPS, Item, Validation, to_dict
from dbmasker.gui.common import AppState, Page, ask, show_exception
from dbmasker.gui.components.basics import Badge, Panel, button, label, scrolled, splitter
from dbmasker.gui.components.grid import DataGrid, framed
from dbmasker.gui.components.options import OptionsPanel, blockers
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.services.jobs import JobController
from dbmasker.report import _csv_safe


class ValidationPage(Page):
    def __init__(self, state: AppState, jobs: JobController, options: OptionsPanel, go) -> None:
        super().__init__(state, tr("Preview & Validation"), tr("Nothing is written here. The same checks run again right "
                                                               "before masking starts."))
        self.jobs, self.options, self.go = jobs, options, go
        self.validate_button = button(tr("Validate"), self.validate, "primary", icon="shield-check")
        self.preview_button = button(tr("Preview masked values"), self.preview, icon="eye")
        self.next_button = button(tr("Continue to execution"), lambda: go("execution"), icon="play")
        for widget in (self.validate_button, self.preview_button, self.next_button):
            self.actions.addWidget(widget)
        main = Panel()
        head = QHBoxLayout()
        self.badge = Badge("UNKNOWN")
        self.summary = label("", wrap=True)
        head.addWidget(self.badge)
        head.addWidget(self.summary, 1)
        main.body.addLayout(head)
        self.tabs = QTabWidget()
        self.grid = DataGrid([
            Col(tr("Status"), lambda i: ("BLOCK", "UNKNOWN", "WARNING", "PASS").index(i.status)
                if i.status in ("BLOCK", "UNKNOWN", "WARNING", "PASS") else 9, 140, lambda i: tr(i.status),
                tone=lambda i: tone_of(i.status)),
            Col(tr("Check"), lambda i: i.title, 210, lambda i: tr(i.title)),
            Col(tr("Stops the job"), lambda i: i.blocking, 110, lambda i: tr("yes") if i.blocking else ""),
            Col(tr("Object"), lambda i: i.object, 170), Col(tr("Reason"), lambda i: i.reason, 330),
            Col(tr("What to do"), lambda i: i.remedy, 330, lambda i: tr(i.remedy) if i.remedy else ""),
        ], "validation", empty=("shield-check", tr("Not validated yet"), tr("Validate the plan against the connected "
                                                                            "database.")))
        self.grid.menu = self._menu
        self.values = DataGrid([
            Col(tr("Table"), lambda r: r[0], 200), Col(tr("Column"), lambda r: r[1], 160),
            Col(tr("Original"), lambda r: r[2], 260), Col(tr("Masked"), lambda r: r[3], 260)],
            "preview-values", empty=("eye", tr("No preview yet"), tr("A dry run shows example values. Originals are "
                                                                     "hidden unless you ask for them.")))
        preview = framed(self.values)
        self.show_originals = QCheckBox(tr("Show original values on this screen"))
        self.show_originals.toggled.connect(self._originals)
        preview.layout().insertWidget(0, self.show_originals)
        self.strategies = DataGrid([Col(tr("Table"), lambda r: r[0], 240), Col(tr("How it is processed"),
                                                                              lambda r: r[1], 600)], "strategies",
                                   empty=("table", tr("Not validated yet"), tr("The way through each table is listed "
                                                                               "here.")))
        self.tabs.addTab(framed(self.grid), tr("Checks"))
        self.tabs.addTab(preview, tr("Masked values"))
        self.tabs.addTab(framed(self.strategies), tr("Processing"))
        main.body.addWidget(self.tabs, 1)
        side = Panel(tr("Job options"))
        self.holder = scrolled(options)
        side.body.addWidget(self.holder, 1)
        self.layout_.addWidget(splitter(main, side, sizes=(860, 330), name="validation"), 1)
        for signal in (state.validation_changed, state.plan_changed, state.connection_changed, state.busy_changed):
            signal.connect(lambda *_: self.refresh())
        jobs.finished.connect(self._previewed)
        state.connection_changed.connect(lambda: self.values.set_records([]))
        self.refresh()

    def shown(self) -> None:
        self.options.refresh()
        self.refresh()

    def refresh(self) -> None:
        state, found = self.state, self.state.validation
        idle = state.connected and not state.busy and bool(state.plan.rule_count())
        self.validate_button.setEnabled(idle)
        self.preview_button.setEnabled(idle and not blockers(state, validated=False))
        self.preview_button.setToolTip(" ".join(blockers(state, validated=False)))
        self.next_button.setEnabled(not blockers(state))
        if found is None:
            self.badge.set("UNKNOWN", text=tr("Not validated"))
            self.summary.setText(" ".join(blockers(state)))
            self.grid.set_records([])
            self.strategies.set_records([])
            return
        blocking = sum(i.blocking for i in found.items)
        self.badge.set("READY" if found.ready else "BLOCKED")
        self.summary.setText(tr("{b} blocking, {w} warnings, {p} passed. {c} columns in {t} tables, about {r} rows.",
                                b=blocking, w=found.count("WARNING"), p=found.count("PASS"), c=found.columns,
                                t=found.tables, r=f"{found.rows:,}"))
        self.grid.set_records(found.items)
        self.strategies.set_records(list(found.strategies.items()))

    def validate(self) -> None:
        def done(found: Validation) -> None:
            blocking = sum(i.blocking for i in found.items)
            self.state.notify(tr("The plan is valid") if found.ready else tr("{n} problems stop this job", n=blocking),
                              "ok" if found.ready else "fail", "validation")
            self.tabs.setCurrentIndex(0)

        if self.jobs.validate(self.options.options(False), done):
            self.summary.setText(tr("Checking..."))

    def preview(self) -> None:
        options = self.options.options(True)
        options.preview_originals = self.show_originals.isChecked()
        self.values.set_records([])
        self.tabs.setCurrentIndex(1)
        self.jobs.start(self.state.copy_plan(), options)

    def _originals(self, on: bool) -> None:
        if on and not ask(self, tr("Original values"), tr("The next preview shows real personal data on this screen. It is "
                                                          "not saved. Continue?")):
            self.show_originals.setChecked(False)
        elif not on:
            self.values.set_records([])

    def _previewed(self, result: JobResult) -> None:
        if result.dry_run:
            self.values.set_records([(t.table, *row) for t in result.tables for row in t.preview])

    def _menu(self, menu: QMenu, items: list[Item]) -> None:
        text = "\n".join(f"[{i.status}] {i.title}, {i.object}: {i.reason}" + (f" -> {i.remedy}" if i.remedy else "")
                         for i in items)
        menu.addAction(tr("Copy diagnostics"), lambda: QGuiApplication.clipboard().setText(text))

    def search(self) -> None:
        self.grid.focus_search()

    def export(self) -> None:
        found = self.state.validation
        if found is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, tr("Export"), "validation.json", "JSON (*.json);;CSV (*.csv)")
        if not path:
            return
        try:
            if path.lower().endswith(".csv"):
                with open(path, "w", encoding="utf-8-sig", newline="") as handle:
                    writer = csv.writer(handle)
                    writer.writerow(["Status", "Check", "Object", "Blocking", "Reason", "Remediation"])
                    writer.writerows([[_csv_safe(x) for x in (i.status, i.title, i.object, i.blocking, i.reason,
                                                              i.remedy)] for i in found.items])
            else:
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(to_dict(found), handle, indent=2)
        except OSError as exc:
            show_exception(self, tr("Export failed"), exc)


CHECK_TITLES = tuple(title for title, _ in GROUPS.values())
