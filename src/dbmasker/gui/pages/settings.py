"""Preferences of this user. Everything here is used by the application."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QSpinBox,
    QStackedWidget,
    QWidget,
)

from dbmasker import secretstore
from dbmasker.appdirs import data_dir
from dbmasker.engine.targets import targets_path
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Badge, Panel, button, form_layout, label, scrolled, splitter
from dbmasker.gui.design.tokens import ACCENTS
from dbmasker.gui.i18n import LANGUAGES, tr
from dbmasker.gui.services.jobs import SCAN_MODES
from dbmasker.gui.services.preferences import preferences


class SettingsPage(Page):
    def __init__(self, state: AppState, start_pages: list[tuple[str, str]]) -> None:
        super().__init__(state, tr("Settings"), tr("Saved for this user on this computer. Passwords and keys are never part "
                                                   "of the settings."))
        self.prefs = preferences()
        self.menu, self.stack = QListWidget(), QStackedWidget()
        self.fields: dict[str, QWidget] = {}
        modes = [(k, tr(v[0])) for k, v in SCAN_MODES.items()]
        self._section(tr("General"), [
            ("language", tr("Language"), [("system", tr("System")), *LANGUAGES.items()]),
            ("start_page", tr("First page"), start_pages),
            ("remember_layout", tr("Remember columns and pane sizes"), None)])
        self._section(tr("Appearance"), [
            ("theme", tr("Theme"), [("system", tr("System")), ("light", tr("Light")), ("dark", tr("Dark")),
                                    ("contrast", tr("High contrast"))]),
            ("accent", tr("Accent color"), [(k, tr(k)) for k in ACCENTS]),
            ("compact", tr("Compact tables"), None), ("font_size", tr("Font size"), (11, 18, " px"))])
        self._section(tr("Discovery"), [
            ("scan_mode", tr("Mode"), modes), ("sample", tr("Rows per table"), (20, 100_000, "")),
            ("profile", tr("Profile"), [("", tr("General")), ("az_telecom", tr("Telecom and Azerbaijan"))]),
            ("min_confidence", tr("Confidence from"), [(k, tr(k)) for k in ("Low", "Medium", "High")])],
            tr("Used when the application starts."))
        self._section(tr("Execution"), [
            ("workers", tr("Workers"), (1, 16, "")), ("batch_size", tr("Batch size"), (100, 100_000, "")),
            ("split_rows", tr("Split tables from"), (0, 1_000_000_000, "")),
            ("max_retries", tr("Retries"), (0, 50, "")), ("lock_timeout", tr("Lock timeout"), (1, 3600, " s")),
            ("connect_timeout", tr("Connection timeout"), (2, 300, " s")),
            ("strict_verify", tr("Strict: verify every row"), None)], tr("Used when the application starts."))
        security = self._section(tr("Security"), [
            ("session_timeout", tr("Disconnect after inactivity"), (0, 480, " min"))])
        self.fields["session_timeout"].setSpecialValueText(tr("never"))
        store = Badge("PASS" if secretstore.available() else "WARNING",
                      text=tr("available") if secretstore.available() else tr("not available: jobs need a passphrase"))
        security.addRow(tr("Credential store"), store)
        security.addRow(tr("List of approved targets"), label(str(targets_path()), "muted", wrap=True, selectable=True))
        security.addRow(tr("Data folder"), label(str(data_dir()), "muted", wrap=True, selectable=True))
        self._section("Oracle", [("oracle_client_dir", tr("Instant Client folder"), "folder")],
                      tr("Needed for servers older than 12.1. Restart the application after a change."))
        self._section(tr("Export"), [
            ("export_dir", tr("Folder for reports"), "folder"),
            ("report_format", tr("Report format"), [("html", "HTML"), ("pdf", "PDF"), ("xlsx", "Excel"), ("csv", "CSV"),
                                                    ("json", "JSON")])])
        self.menu.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.menu.setCurrentRow(0)
        self.layout_.addWidget(splitter(self.menu, self.stack, sizes=(200, 900), name="settings"), 1)
        self.actions.addWidget(button(tr("Reset layout"), self._reset, icon="rotate-ccw"))

    def _section(self, title: str, fields: list, hint: str = "") -> QFormLayout:
        panel = Panel(title, hint)
        holder = QWidget()
        form = form_layout()
        holder.setLayout(form)
        for key, text, kind in fields:
            form.addRow("" if kind is None else text, self._field(key, text, kind))
        panel.body.addWidget(scrolled(holder), 1)
        self.menu.addItem(title)
        self.stack.addWidget(panel)
        return form

    def _field(self, key: str, text: str, kind) -> QWidget:
        value, prefs = self.prefs.get(key), self.prefs
        if kind is None:
            box = QCheckBox(text)
            box.setChecked(value)
            box.toggled.connect(lambda on: prefs.set(key, on))
        elif kind == "folder":
            holder = QWidget()
            row = QHBoxLayout(holder)
            row.setContentsMargins(0, 0, 0, 0)
            box = QLineEdit(value)
            box.editingFinished.connect(lambda: prefs.set(key, box.text().strip()))

            def choose() -> None:
                path = QFileDialog.getExistingDirectory(self, text, box.text())
                if path:
                    box.setText(path)
                    prefs.set(key, path)

            row.addWidget(box, 1)
            row.addWidget(button(tr("Choose..."), choose))
            self.fields[key] = box
            return holder
        elif isinstance(kind, tuple):
            box = QSpinBox()
            box.setRange(kind[0], kind[1])
            box.setSuffix(kind[2])
            box.setGroupSeparatorShown(True)
            box.setValue(value)
            box.valueChanged.connect(lambda number: prefs.set(key, number))
        else:
            box = QComboBox()
            for data, title in kind:
                box.addItem(title, data)
            box.setCurrentIndex(max(0, box.findData(value)))
            box.currentIndexChanged.connect(lambda _: prefs.set(key, box.currentData()))
        box.setMaximumWidth(420)
        self.fields[key] = box
        return box

    def _reset(self) -> None:
        self.prefs.reset_layouts()
        self.state.notify(tr("Columns and pane sizes are reset at the next start"), "ok")
