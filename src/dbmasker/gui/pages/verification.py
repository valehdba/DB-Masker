"""What was proven about a masked copy, and whether it may be handed over."""

from __future__ import annotations

from collections import Counter

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QListWidget

from dbmasker.engine import history
from dbmasker.engine.release import OUTSIDE, PSEUDONYMS, STRICT
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Badge, KpiCard, Panel, button, label, splitter
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col


def decision(job: dict) -> str:
    release, failed = job["release"], any(c["status"] == "fail" for c in job["checks"])
    if release["ready"]:
        return "READY FOR APPROVED USE"
    if failed or job["status"] != "Completed":
        return "BLOCKED"
    if job["verification"] != "strict":
        return "VERIFICATION INCOMPLETE"
    return "MANUAL REVIEW REQUIRED"


def scope(job: dict) -> str:
    if job["verification"] == "strict":
        proven = {(c["table"], c["column"]) for c in job["checks"] if c["name"] == STRICT}
        planned = {(t["table"], column) for t in job["tables"] for column in t["methods"]}
        return "Full" if planned <= proven else "Partial"
    return "Sampled" if job["verification"] == "sampled" else "Unverified"


class VerificationPage(Page):
    def __init__(self, state: AppState, go) -> None:
        super().__init__(state, tr("Verification"), tr("A finished job is not yet proof. This page shows what was compared and "
                                                       "what is still open."))
        self.go = go
        self.pick = QComboBox()
        self.pick.setMinimumWidth(320)
        self.pick.setAccessibleName(tr("Job"))
        self.pick.currentIndexChanged.connect(lambda _: self._show())
        self.actions.addWidget(self.pick)
        self.actions.addWidget(button(tr("Export report..."), self.export, icon="download"))
        cards = QHBoxLayout()
        self.cards = {}
        for key, title, icon in (("scope", tr("Scope"), "scan-search"), ("pass", tr("Checks passed"), "circle-check"),
                                 ("fail", tr("Checks failed"), "circle-x"), ("skip", tr("Not checked"), "circle-help")):
            card = self.cards[key] = KpiCard(title, icon)
            cards.addWidget(card)
        self.layout_.addLayout(cards)
        left = Panel(tr("Release decision"))
        self.badge = Badge("UNKNOWN")
        left.body.addWidget(self.badge)
        self.reasons, self.remedies = QListWidget(), QListWidget()
        for title, box in ((tr("Open points"), self.reasons), (tr("What to do"), self.remedies)):
            box.setWordWrap(True)
            left.body.addWidget(label(title, "muted"))
            left.body.addWidget(box, 1)
        for text in (PSEUDONYMS, OUTSIDE):
            left.body.addWidget(label(tr(text), "small", wrap=True))
        right = Panel(tr("Checks"))
        self.grid = DataGrid([
            Col(tr("Result"), lambda c: ("fail", "info", "pass").index(c["status"])
                if c["status"] in ("fail", "info", "pass") else 1, 110, lambda c: tr(c["status"].upper()),
                tone=lambda c: tone_of(c["status"].upper())),
            Col(tr("Table"), lambda c: c["table"], 180), Col(tr("Column"), lambda c: c["column"], 140),
            Col(tr("Check"), lambda c: c["name"], 220), Col(tr("Detail"), lambda c: c["detail"], 400)],
            "checks", empty=("badge-check", tr("No checks"), tr("Run a job with verification.")))
        right.body.addWidget(self.grid)
        self.layout_.addWidget(splitter(left, right, sizes=(420, 760), name="verification"), 1)
        state.history_changed.connect(self.refresh)
        self.refresh()

    def shown(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        chosen = self.pick.currentData()
        self.jobs = {j["job_id"]: j for j in history.entries("job", 100)}
        self.pick.blockSignals(True)
        self.pick.clear()
        for job_id, job in self.jobs.items():
            self.pick.addItem(f"{job_id}  {tr(job['status'])}", job_id)
        self.pick.setCurrentIndex(max(0, self.pick.findData(chosen)) if self.jobs else -1)
        self.pick.blockSignals(False)
        self._show()

    def open_job(self, job_id: str) -> None:
        self.refresh()
        self.pick.setCurrentIndex(max(0, self.pick.findData(job_id)))

    def _show(self) -> None:
        job = self.jobs.get(self.pick.currentData() or "")
        self.reasons.clear()
        self.remedies.clear()
        if job is None:
            self.badge.set("UNKNOWN", text=tr("No finished job"))
            self.grid.set_records([])
            for card in self.cards.values():
                card.set("–", "", "muted")
            return
        self.badge.set(decision(job))
        self.reasons.addItems(job["release"]["reasons"] or [tr("none")])
        self.remedies.addItems(job["release"]["remediation"] or [tr("none")])
        self.grid.set_records(job["checks"])
        found = Counter(c["status"] for c in job["checks"])
        kind = scope(job)
        self.cards["scope"].set(tr(kind), tr("strict") if job["verification"] == "strict" else "",
                                "success" if kind == "Full" else "warning")
        self.cards["pass"].set(f"{found['pass']:,}", "", "success")
        self.cards["fail"].set(f"{found['fail']:,}", "", "critical" if found["fail"] else "muted")
        rest = sum(found.values()) - found["pass"] - found["fail"]
        self.cards["skip"].set(f"{rest:,}", "", "warning" if rest else "muted")

    def search(self) -> None:
        self.grid.focus_search()

    def export(self) -> None:
        self.go("reports", "verification")
