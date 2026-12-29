"""Overview. Every number comes from the connected session or the recorded history."""

from __future__ import annotations

from collections import Counter

from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QStackedLayout, QVBoxLayout, QWidget

from dbmasker.engine import history
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import EmptyState, KpiCard, Panel, button, scrolled
from dbmasker.gui.components.brand import BrandLogo
from dbmasker.gui.components.charts import BarChart, LineChart, ShareChart
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.components.steps import StepsBar
from dbmasker.gui.design.tokens import SPACE, tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.services.jobs import JobController
from dbmasker.reports import category_label

RISKS = (("critical", "CRITICAL", "critical"), ("high", "HIGH", "orange"), ("normal", "MEDIUM", "warning"),
         ("low", "LOW", "info"))
COVERAGE_TOKENS = {"sampled": "success", "inspected": "success", "empty": "muted", "metadata only": "warning",
                   "excluded": "muted"}
STATUS_TOKENS = {"ok": "success", "warn": "warning", "fail": "critical", "idle": "muted", "run": "accent"}


def activity() -> list[dict]:
    """Scans and jobs, newest first."""
    rows = [{"kind": tr("Scan"), "id": s["scan_id"], "when": s["started"], "source": s["source"],
             "status": s["status"], "what": tr("{n} findings in {t} tables", n=len(s["findings"]), t=s["tables"]),
             "page": "scan"} for s in history.entries("scan", 40)]
    rows += [{"kind": tr("Masking job"), "id": j["job_id"], "when": j["started"], "source": j.get("source", ""),
              "status": j["status"], "what": tr("{n} rows in {t} tables", n=f"{sum(t['rows'] for t in j['tables']):,}",
                                                t=len(j["tables"])), "page": "history"}
             for j in history.entries("job", 40)]
    return sorted(rows, key=lambda r: r["when"].replace("T", " "), reverse=True)


class DashboardPage(Page):
    def __init__(self, state: AppState, jobs: JobController, go) -> None:
        super().__init__(state, tr("Dashboard"), tr("State of discovery and masking for the connected database."))
        self.jobs, self.go = jobs, go
        for text, page, icon, style in (
            (tr("New connection"), "connections", "plug", ""), (tr("Start scan"), "scan", "scan-search", ""),
            (tr("Open plan"), "plans", "clipboard-list", ""), (tr("Validate"), "validation", "shield-check", ""),
        ):
            self.actions.addWidget(button(text, lambda p=page: go(p), style, icon=icon))
        self.actions.addSpacing(SPACE)
        self.actions.addWidget(BrandLogo())

        self.layout_.addWidget(StepsBar(state, jobs, go))
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(SPACE + 4)
        self.cards: dict[str, KpiCard] = {}
        cards = QGridLayout()
        cards.setSpacing(SPACE)
        for index, (key, title, icon, page) in enumerate((
            ("connection", tr("Connected database"), "database", "connections"),
            ("tables", tr("Scanned tables"), "table", "scan"), ("columns", tr("Scanned columns"), "columns-3", "scan"),
            ("sensitive", tr("Sensitive columns"), "eye", "scan"),
            ("critical", tr("Critical findings"), "octagon-alert", "scan"),
            ("masked", tr("Masked columns"), "shield", "history"),
            ("failed", tr("Failed objects"), "circle-x", "reports"),
            ("verified", tr("Verification"), "badge-check", "verification"),
        )):
            card = self.cards[key] = KpiCard(title, icon)
            card.clicked.connect(lambda p=page: go(p))
            cards.addWidget(card, index // 4, index % 4)
        layout.addLayout(cards)

        self.category, self.schema = BarChart(), BarChart()
        self.risk, self.coverage, self.status = ShareChart(), ShareChart(), ShareChart()
        self.throughput = LineChart(tr("rows/s"))
        self.progress = BarChart()
        self.category.picked.connect(lambda _: go("scan"))
        self.schema.picked.connect(lambda _: go("scan"))
        charts = QGridLayout()
        charts.setSpacing(SPACE + 4)
        for index, (title, chart) in enumerate((
            (tr("Sensitive columns by category"), self.category), (tr("Sensitive columns by schema"), self.schema),
            (tr("Risk distribution"), self.risk), (tr("Scan coverage (tables)"), self.coverage),
            (tr("Masking progress (% of rows)"), self.progress), (tr("Throughput"), self.throughput),
        )):
            panel = Panel(title)
            panel.body.addWidget(chart, 1)
            charts.addWidget(panel, index // 2, index % 2)
        layout.addLayout(charts)

        bottom = QHBoxLayout()
        bottom.setSpacing(SPACE + 4)
        recent = Panel(tr("Recent activity"))
        self.recent = DataGrid([
            Col(tr("Type"), lambda r: r["kind"], 110), Col(tr("Started"), lambda r: r["when"].replace("T", " "), 150),
            Col(tr("Status"), lambda r: r["status"], 160, lambda r: tr(r["status"]), tone=lambda r: tone_of(r["status"])),
            Col(tr("Result"), lambda r: r["what"], 210), Col(tr("Database"), lambda r: r["source"], 260),
        ], "recent", searchable=False, empty=("history", tr("Nothing recorded yet"),
                                               tr("Finished scans and masking jobs appear here.")))
        self.recent.setMinimumHeight(220)
        self.recent.opened.connect(lambda r: r and go(r["page"]))
        recent.body.addWidget(self.recent)
        states = Panel(tr("Recent job status"))
        states.body.addWidget(self.status)
        states.body.addStretch()
        bottom.addWidget(recent, 3)
        bottom.addWidget(states, 1)
        layout.addLayout(bottom)

        self.stack = QStackedLayout()
        welcome = EmptyState("database", tr("No database connected"),
                             tr("Connect to an isolated copy of your data. Then scan it, review the findings, approve the "
                                "masking plan, validate, and run it. Production databases are never masked."),
                             button(tr("Connect to a database"), lambda: go("connections"), "primary"))
        self.stack.addWidget(welcome)
        self.stack.addWidget(scrolled(body))
        self.layout_.addLayout(self.stack, 1)
        for signal in (state.connection_changed, state.scan_changed, state.history_changed, state.plan_changed):
            signal.connect(self.refresh)
        jobs.changed.connect(self._running)
        self.refresh()

    def shown(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        state, scan = self.state, self.state.scan
        rows = activity()
        self.stack.setCurrentIndex(1 if state.connected or rows else 0)
        self.recent.set_records(rows)
        jobs = history.entries("job", 40)
        label = state.config.label() if state.config else ""
        mine = [j for j in jobs if j.get("source") == label]
        last = mine[0] if mine else None
        card = self.cards
        card["connection"].set("1" if state.connected else "0", label or tr("not connected"),
                               "success" if state.connected else "muted")
        none = tr("no scan yet")
        if scan is None:
            for key in ("tables", "columns", "sensitive", "critical"):
                card[key].set("–", none, "muted")
            for chart in (self.category, self.schema, self.risk, self.coverage):
                chart.set([])
        else:
            manifest = scan.manifest
            card["tables"].set(f"{manifest.readable:,}", tr("of {n} visible", n=f"{len(manifest.tables):,}"))
            card["columns"].set(f"{sum(c.values > 0 for t in manifest.tables for c in t.columns):,}",
                                tr("of {n} listed", n=f"{sum(len(t.columns) for t in manifest.tables):,}"))
            planned = state.planned()
            card["sensitive"].set(f"{len(scan.findings):,}", tr("{n} in the plan", n=len(planned)), "warning")
            by_risk = Counter(f.sensitivity for f in scan.findings)
            open_ = sum(f.sensitivity == "critical" and (f.schema, f.table, f.column) not in planned
                        for f in scan.findings)
            card["critical"].set(f"{by_risk['critical']:,}", tr("{n} not in the plan", n=open_),
                                 "critical" if by_risk["critical"] else "success")
            self.category.set([(category_label(k), v, "accent") for k, v in
                               Counter(f.category for f in scan.findings).most_common()])
            self.schema.set([(k, v, "accent2") for k, v in Counter(f.schema for f in scan.findings).most_common()])
            self.risk.set([(tr(name), by_risk[key], token) for key, name, token in RISKS])
            self.coverage.set([(tr(k), v, COVERAGE_TOKENS.get(k, "critical")) for k, v in manifest.totals().items()])
        failed = (len(scan.errors) if scan else 0) + (
            sum(t["status"] != "done" for t in last["tables"]) if last else 0)
        card["failed"].set(f"{failed:,}" if scan or last else "–", tr("scan and last job"),
                           "critical" if failed else "success" if scan or last else "muted")
        if last:
            done = [t for t in last["tables"] if t["status"] == "done"]
            card["masked"].set(f"{sum(len(t['methods']) for t in done):,}", tr("last job on this database"), "success")
            ready = (last.get("release") or {}).get("ready")
            bad = any(c["status"] == "fail" for c in last["checks"])
            card["verified"].set(tr("Ready") if ready else tr("Failed") if bad else tr("Open"),
                                 tr("strict") if last["verification"] == "strict" else tr(last["verification"]),
                                 "success" if ready else "critical" if bad else "warning")
        else:
            card["masked"].set("–", tr("no job on this database"), "muted")
            card["verified"].set("–", tr("no job on this database"), "muted")
        self.status.set([(tr(k), v, STATUS_TOKENS.get(tone_of(k), "muted"))
                         for k, v in Counter(j["status"] for j in jobs).most_common()])
        self._running()

    def _running(self) -> None:
        if not self.isVisible():
            return
        items = [(name, round(100 * done / total) if total and state != "done" else 100 * (state == "done"),
                  "success" if state == "done" else "accent") for name, (done, total, state) in self.jobs.tables().items()]
        self.progress.set(items)
        self.throughput.set(list(self.jobs.speeds))
