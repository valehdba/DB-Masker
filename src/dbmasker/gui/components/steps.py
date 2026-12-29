"""The way from a connection to a verified copy, with the next step marked. A click opens the page of a step."""

from __future__ import annotations

from PySide6.QtWidgets import QHBoxLayout, QWidget

from dbmasker.gui.components.basics import PushButton
from dbmasker.gui.design.tokens import theme
from dbmasker.gui.i18n import tr
from dbmasker.gui.services.jobs import JobController
from dbmasker.gui.services.session import AppState


def steps(state: AppState, jobs: JobController) -> list[tuple[str, str, bool]]:
    """``(title, page, done)``. Later steps count only when the earlier ones are done."""
    result = jobs.result if jobs.result is not None and not jobs.result.dry_run else None
    planned = bool(state.plan.rule_count())
    found = [
        (tr("Connect"), "connections", state.connected),
        (tr("Register"), "connections", state.environment in ("TEST", "UAT", "DEVELOPMENT")),
        (tr("Scan"), "scan", state.scan is not None or bool(state.plan.manifest)),
        (tr("Plan"), "plans", planned and state.readiness().ready),
        (tr("Mask"), "execution", result is not None and all(t.status == "done" for t in result.tables)),
        (tr("Verify"), "verification", result is not None and result.ok),
    ]
    reached, out = True, []
    for title, page, done in found:
        reached = reached and done
        out.append((title, page, reached))
    return out


class StepsBar(QWidget):
    def __init__(self, state: AppState, jobs: JobController, go) -> None:
        super().__init__()
        self.state, self.jobs, self.go = state, jobs, go
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.buttons: list[PushButton] = []
        for number in range(6):
            widget = PushButton("", "", "text")
            widget.setObjectName("step")
            widget.clicked.connect(lambda _=False, n=number: self.go(steps(self.state, self.jobs)[n][1]))
            self.buttons.append(widget)
            row.addWidget(widget, 1)
        for signal in (state.connection_changed, state.scan_changed, state.plan_changed, state.validation_changed,
                       jobs.finished):
            signal.connect(lambda *_: self.refresh())
        theme.changed.connect(self.refresh)
        self.refresh()

    def refresh(self) -> None:
        found = steps(self.state, self.jobs)
        current = next((n for n, (_, _, done) in enumerate(found) if not done), -1)
        for number, (widget, (title, _, done)) in enumerate(zip(self.buttons, found, strict=True)):
            widget.setText(f"{'✓' if done else number + 1}  {title}")
            widget.setAccessibleName(f"{number + 1} {title}: {tr('done') if done else tr('next') if number == current else ''}")
            color = theme.color("success" if done else "accent" if number == current else "muted")
            border = f"2px solid {color}" if number == current else f"1px solid {color}"
            widget.setStyleSheet(f"QPushButton#step {{ color: {color}; border: {border}; border-radius: 6px; "
                                 f"padding: 4px 8px; background: transparent; font-weight: 600; }}")
