"""Shared mapping profiles and the list of approved targets."""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QLineEdit,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from dbmasker import secretstore
from dbmasker.appdirs import sub_dir
from dbmasker.engine import mapping, targets
from dbmasker.errors import SafeError
from dbmasker.gui.common import AppState, Page, ask, show_exception
from dbmasker.gui.components.basics import Panel, button, form_layout, label
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.services.preferences import preferences


@dataclass
class Entry:
    path: str
    profile: mapping.MappingProfile | None
    state: str
    detail: str


def known_profiles() -> list[Entry]:
    paths = [str(p) for p in sorted(sub_dir("mappings").glob("*.json"))]
    paths += [p for p in preferences().recent("mappings") if p not in paths and Path(p).exists()]
    found = []
    for path in paths:
        try:
            profile = mapping.load(path)
        except SafeError as exc:
            found.append(Entry(path, None, "Failed", str(exc)))
            continue
        try:
            mapping.derive(profile)
            found.append(Entry(path, profile, "Ready", ""))
        except (SafeError, OSError) as exc:
            found.append(Entry(path, profile, "Blocked", str(exc)))
    return found


class ProfileDialog(QDialog):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("New mapping profile"))
        self.setMinimumWidth(540)
        layout = QVBoxLayout(self)
        layout.addWidget(label(tr("The methods of the plan in use become the policy. A profile never changes: a new "
                                  "version is a new file. Everyone who holds the key can link pseudonyms."), "hint",
                               wrap=True))
        form = form_layout()
        self.name, self.scope, self.version = QLineEdit(), QLineEdit(), QSpinBox()
        self.version.setRange(1, 9999)
        self.scope.setPlaceholderText(tr("for example the refresh or the tenant"))
        self.key = QLineEdit()
        self.key.setPlaceholderText(tr("empty: a new key in the credential store") + ", env:NAME, file:/path")
        for title, widget in ((tr("Name"), self.name), (tr("Scope"), self.scope), (tr("Version"), self.version),
                              (tr("Key"), self.key)):
            form.addRow(title, widget)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class PoliciesPage(Page):
    def __init__(self, state: AppState) -> None:
        super().__init__(state, tr("Masking Policies"), tr("What several databases share, and which databases may be "
                                                           "masked at all."))
        self.tabs = QTabWidget()
        shared = Panel(tr("Shared mapping profiles"), tr("With a profile, equal values become equal results in every "
                                                         "database that uses it. Without one, each job has a key of its "
                                                         "own. A passphrase alone does not share mappings."))
        for text, slot, icon, style in ((tr("New from plan"), self.create, "plus", "primary"),
                                        (tr("Add file..."), self.add, "folder-open", ""),
                                        (tr("Check"), self.refresh, "refresh-cw", "")):
            shared.tools.addWidget(button(text, slot, style, icon=icon))
        self.profiles = DataGrid([
            Col(tr("Name"), lambda e: e.profile.name if e.profile else Path(e.path).name, 170),
            Col(tr("Scope"), lambda e: e.profile.scope if e.profile else "", 150),
            Col(tr("Version"), lambda e: e.profile.version if e.profile else None, 80, number=True),
            Col(tr("State"), lambda e: e.state, 110, lambda e: tr(e.state), tone=lambda e: tone_of(e.state)),
            Col(tr("Key"), lambda e: e.profile.key_ref if e.profile else "", 220),
            Col(tr("Domains"), lambda e: ", ".join(e.profile.policy) if e.profile else "", 260),
            Col(tr("Detail"), lambda e: e.detail, 300), Col(tr("File"), lambda e: e.path, 300, hidden=True),
        ], "mappings", searchable=False, empty=("key-round", tr("No shared profile"), tr("Jobs use a key of their own.")))
        shared.body.addWidget(self.profiles, 1)
        approved = Panel(tr("Registered databases"), tr("Only databases in this list with the same identity and server "
                                                        "can be masked. Register one on the Connections page."))
        approved.tools.addWidget(button(tr("Remove"), self.revoke, icon="trash-2"))
        self.targets = DataGrid([
            Col(tr("Alias"), lambda t: t.alias, 150), Col(tr("Engine"), lambda t: t.engine, 100),
            Col(tr("Environment"), lambda t: self._stage(t), 140, lambda t: tr(self._stage(t)),
                tone=lambda t: tone_of(self._stage(t))),
            Col(tr("Approved by"), lambda t: t.approved_by, 130), Col(tr("Approved"), lambda t: t.approved_at.replace("T", " "), 150),
            Col(tr("Valid until"), lambda t: t.expires, 110), Col(tr("Servers"), lambda t: len(t.nodes), 80, number=True),
            Col(tr("Isolation confirmed by"), lambda t: t.isolation, 170),
            Col(tr("Accepted checks"), lambda t: ", ".join(f"{k}: {v}" for k, v in t.acknowledged.items()), 260),
        ], "targets", searchable=False, empty=("shield", tr("No database is registered"), tr("Nothing can be masked yet.")))
        approved.body.addWidget(self.targets, 1)
        self.tabs.addTab(shared, tr("Mapping profiles"))
        self.tabs.addTab(approved, tr("Approved targets"))
        self.layout_.addWidget(self.tabs, 1)
        state.connection_changed.connect(self._targets)

    @staticmethod
    def _stage(target: targets.Target) -> str:
        return "PRODUCTION" if target.environment == targets.PRODUCTION else target.stage

    def shown(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        self.profiles.set_records(known_profiles())
        self._targets()

    def _targets(self) -> None:
        try:
            self.targets.set_records(targets.load_targets())
        except SafeError as exc:
            self.targets.set_records([])
            self.state.notify(str(exc), "fail", "policies")

    def create(self) -> None:
        dialog = ProfileDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        name, version = dialog.name.text().strip(), dialog.version.value()
        slug = re.sub(r"[^A-Za-z0-9_-]+", "-", name) or "profile"
        key, made = dialog.key.text().strip(), ""
        path = sub_dir("mappings") / f"{slug}-v{version}.json"
        try:
            if not key:
                made = f"mapping-{slug}-{secrets.token_hex(4)}"
                secretstore.put(made, secrets.token_hex(32))
                key = f"keyring:{made}"
            mapping.create(path, name, dialog.scope.text().strip(), version, key, self.state.plan)
        except (SafeError, OSError) as exc:
            if made:
                secretstore.delete(made)
            show_exception(self, tr("Not created"), exc)
            return
        self.refresh()
        self.state.notify(tr("Mapping profile {x} created", x=os.path.basename(path)), "ok", "policies")

    def add(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Mapping profile"), "", "JSON (*.json)")
        if path:
            try:
                mapping.load(path)
            except SafeError as exc:
                show_exception(self, tr("Open failed"), exc)
                return
            preferences().remember("mappings", path)
            self.refresh()

    def revoke(self) -> None:
        rows = self.targets.selected()
        if not rows:
            return
        text = tr("Remove '{x}' from the list?", x=rows[0].alias)
        if rows[0].environment == targets.PRODUCTION:
            text += " " + tr("It would no longer be protected as production.")
        if ask(self, tr("Remove"), text):
            targets.revoke(rows[0].alias)
            self.state.refresh_environment()
            self._targets()
