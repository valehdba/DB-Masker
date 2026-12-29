"""Saved connections, engine specific settings, diagnostics and the approval of a target."""

from __future__ import annotations

import datetime as dt
import getpass
import sys

from PySide6.QtCore import QDate
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QMenu,
    QRadioButton,
    QSpinBox,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dbmasker.db.checks import Identity
from dbmasker.db.diagnose import Diagnosis, Step, diagnose
from dbmasker.engine import targets
from dbmasker.errors import SafeError
from dbmasker.gui.common import AppState, Page, ask, show_exception
from dbmasker.gui.components.basics import Badge, Card, Panel, ToolButton, button, label, scrolled, splitter
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.design import icons
from dbmasker.gui.design.tokens import SPACE, tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.services import profiles
from dbmasker.gui.services.preferences import preferences
from dbmasker.models import DEFAULT_PORTS, ENGINES, ConnectionConfig

ENGINE_NOTES = {"postgresql": "PostgreSQL 14 – 18", "oracle": "Oracle 9i – 23ai", "mssql": "SQL Server 2017+",
                "mysql": "MySQL 8 / MariaDB"}
GROUPINGS = ("Folder", "Engine", "Environment", "Server")


class ApprovalDialog(QDialog):
    """Record that the connected database may be masked, or that it is production."""

    def __init__(self, parent: QWidget, identity: Identity) -> None:
        super().__init__(parent)
        self.identity = identity
        self.setWindowTitle(tr("Register this database"))
        self.setMinimumWidth(600)
        layout = QVBoxLayout(self)
        layout.addWidget(label(tr("What the server reports about itself"), "section"))
        who = QFormLayout()
        for key, value in {**identity.fields, **identity.node, "role": identity.role,
                           "fingerprint": identity.fingerprint()[:24]}.items():
            who.addRow(label(str(key), "muted"), label(str(value), wrap=True, selectable=True))
        layout.addLayout(who)
        layout.addWidget(label(tr("Compare these values with the copy you prepared. A name such as 'test' proves "
                                  "nothing: a copy can keep the identity of its original."), "hint", wrap=True))
        self.copy = QRadioButton(tr("Isolated copy: it may be masked"))
        self.production = QRadioButton(tr("Production: it must never be masked"))
        layout.addWidget(self.copy)
        layout.addWidget(self.production)
        self.form = QFormLayout()
        self.alias = QLineEdit()
        self.by = QLineEdit(getpass.getuser())
        self.stage = QComboBox()
        self.stage.addItems(targets.STAGES)
        self.disposable = QCheckBox(tr("Disposable: it can be created again at any time"))
        self.expires = QDateEdit(QDate.currentDate().addDays(30))
        self.expires.setCalendarPopup(True)
        self.isolation = QLineEdit()
        self.isolation.setPlaceholderText(tr("who confirmed that jobs, links and replication cannot reach other systems"))
        self.risks = QLineEdit()
        self.risks.setPlaceholderText("triggers=reason; copies=reason")
        self.confirm = QLineEdit()
        self.confirm.setPlaceholderText(identity.fingerprint()[:12])
        for title, widget in ((tr("Alias"), self.alias), (tr("Approved by"), self.by), (tr("Used for"), self.stage),
                              ("", self.disposable), (tr("Valid until"), self.expires),
                              (tr("Isolation confirmed by"), self.isolation), (tr("Accepted checks"), self.risks),
                              (tr("Type the first 12 characters of the fingerprint"), self.confirm)):
            self.form.addRow(title, widget)
        layout.addLayout(self.form)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        self.ok = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.ok.setText(tr("Register"))
        self.buttons.accepted.connect(self._save)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        for box in (self.alias, self.by, self.confirm):
            box.textChanged.connect(lambda _: self._check())
        self.copy.toggled.connect(lambda _: self._check())
        self.production.toggled.connect(lambda _: self._check())
        self._check()

    def _check(self) -> None:
        copy = self.copy.isChecked()
        for widget in (self.stage, self.disposable, self.expires, self.isolation, self.risks, self.confirm):
            self.form.setRowVisible(widget, copy)
        named = bool(self.alias.text().strip() and self.by.text().strip())
        typed = self.confirm.text().strip().lower()
        self.ok.setEnabled(named and (self.production.isChecked() or copy and len(typed) >= 12
                                      and self.identity.fingerprint().startswith(typed)))

    def _save(self) -> None:
        try:
            if self.production.isChecked():
                targets.register_production(self.identity, self.alias.text().strip(), self.by.text().strip())
            else:
                accepted = {k.strip(): v.strip() for k, _, v in
                            (part.partition("=") for part in self.risks.text().split(";")) if k.strip() and v.strip()}
                targets.approve(
                    self.identity, self.alias.text().strip(),
                    "disposable" if self.disposable.isChecked() else "isolated_clone", self.by.text().strip(),
                    self.confirm.text().strip(), self.isolation.text().strip(), accepted,
                    self.expires.date().toString("yyyy-MM-dd"), self.stage.currentText())
        except (SafeError, OSError) as exc:
            show_exception(self, tr("Not registered"), exc)
            return
        self.accept()


class ConnectionsPage(Page):
    def __init__(self, state: AppState, go) -> None:
        super().__init__(state, tr("Connections"), tr("Work on an isolated copy, never on the live system. Passwords are "
                                                     "used for this session only and are never saved."))
        self.go = go
        self.name = ""
        self.last: Diagnosis | None = None
        left = Panel(tr("Saved connections"))
        self.find = QLineEdit()
        self.find.setPlaceholderText(tr("Search connections"))
        self.find.setClearButtonEnabled(True)
        self.find.textChanged.connect(lambda _: self.refresh())
        self.grouping = QComboBox()
        for text in GROUPINGS:
            self.grouping.addItem(tr("Group by: {x}", x=tr(text)), text)
        self.grouping.currentIndexChanged.connect(lambda _: self.refresh())
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setAccessibleName(tr("Saved connections"))
        self.tree.itemClicked.connect(lambda item, _: self._load(item))
        self.tree.itemActivated.connect(lambda item, _: self._load(item))
        self.tree.setContextMenuPolicy(self.tree.contextMenuPolicy().CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        tools = QHBoxLayout()
        for icon, tip, slot in (("plus", tr("New connection"), self.new), ("save", tr("Save"), self.save),
                                ("copy", tr("Duplicate"), self.duplicate), ("star", tr("Favorite"), self.favorite),
                                ("trash-2", tr("Delete"), self.delete), ("upload", tr("Import"), self.import_),
                                ("download", tr("Export without passwords"), self.export)):
            tools.addWidget(ToolButton(icon, tip, slot))
        tools.addStretch()
        left.body.addLayout(tools)
        left.body.addWidget(self.find)
        left.body.addWidget(self.grouping)
        left.body.addWidget(self.tree, 1)

        middle = Panel(tr("Database engine"))
        self.engine_cards: dict[str, Card] = {}
        cards = QGridLayout()
        cards.setSpacing(SPACE)
        for index, (engine, title) in enumerate(ENGINES.items()):
            card = self.engine_cards[engine] = Card()
            row = QHBoxLayout(card)
            row.setContentsMargins(10, 8, 10, 8)
            picture = label()
            picture.setPixmap(icons.pixmap("database", "#3B82F6", 22, 2.0))
            texts = QVBoxLayout()
            texts.setSpacing(0)
            texts.addWidget(label(title))
            texts.addWidget(label(ENGINE_NOTES[engine], "small"))
            row.addWidget(picture)
            row.addLayout(texts, 1)
            card.setAccessibleName(title)
            card.clicked.connect(lambda e=engine: self.set_engine(e))
            cards.addWidget(card, index // 2, index % 2)
        middle.body.addLayout(cards)
        self.form = QFormLayout()
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        self.host, self.database, self.sid = QLineEdit("localhost"), QLineEdit(), QLineEdit()
        self.port, self.timeout = QSpinBox(), QSpinBox()
        self.port.setRange(1, 65535)
        self.timeout.setRange(2, 300)
        self.timeout.setSuffix(" s")
        self.user, self.password, self.folder = QLineEdit(), QLineEdit(), QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.returnPressed.connect(lambda: self.test(connect=True))
        self.folder.setPlaceholderText(tr("optional, to group the list"))
        self.sysdba = QCheckBox(tr("Connect AS SYSDBA"))
        self.dsn = QLineEdit()
        self.dsn.setPlaceholderText("host:port/service, TNS alias, (DESCRIPTION=...)")
        self.client_dir, self.wallet = QLineEdit(), QLineEdit()
        self.client_dir.setPlaceholderText(tr("Instant Client folder for servers older than 12.1"))
        self.windows_auth = QCheckBox(tr("Windows authentication (current Windows user)"))
        self.windows_auth.toggled.connect(lambda on: (self.user.setEnabled(not on), self.password.setEnabled(not on)))
        self.tls = QComboBox()
        for value, text in (("default", tr("Driver default")), ("require", tr("Require encryption")),
                            ("verify", tr("Encrypt and verify the certificate"))):
            self.tls.addItem(text, value)
        self.ca_file, self.client_cert, self.client_key = QLineEdit(), QLineEdit(), QLineEdit()
        self.titles = {self.database: label(tr("Database"))}
        for title, widget in (
            (tr("Host"), self.host), (tr("Port"), self.port), (self.titles[self.database], self.database),
            ("SID", self.sid), ("TNS / DSN", self.dsn), ("", self.windows_auth), (tr("User"), self.user),
            (tr("Password"), self.password), ("", self.sysdba), (tr("Client directory"), self.client_dir),
            (tr("Wallet directory"), self.wallet), ("TLS", self.tls), (tr("CA certificate"), self.ca_file),
            (tr("Client certificate"), self.client_cert), (tr("Client key"), self.client_key),
            (tr("Timeout"), self.timeout), (tr("Folder"), self.folder),
        ):
            self.form.addRow(title, widget)
        middle.body.addLayout(self.form)
        self.hint = label("", "small", wrap=True)
        middle.body.addWidget(self.hint)
        middle.body.addStretch()
        row = QHBoxLayout()
        self.test_button = button(tr("Test connection"), lambda: self.test(False), icon="activity")
        self.connect_button = button(tr("Connect"), lambda: self.test(True), "primary", icon="plug")
        self.disconnect_button = button(tr("Disconnect"), self.disconnect_)
        for widget in (self.test_button, self.connect_button, self.disconnect_button):
            row.addWidget(widget)
        row.addStretch()
        middle.body.addLayout(row)

        right = Panel(tr("Connection check"))
        top = QHBoxLayout()
        self.badge = Badge("UNKNOWN")
        self.register = button(tr("Register this database..."), self.register_target, icon="shield",
                               tip=tr("Approve an isolated copy for masking, or mark production"))
        top.addWidget(self.badge)
        top.addStretch()
        top.addWidget(self.register)
        right.body.addLayout(top)
        self.message = label("", wrap=True)
        right.body.addWidget(self.message)
        self.steps = DataGrid([
            Col(tr("Result"), lambda s: s.status, 110, lambda s: tr(s.status), tone=lambda s: tone_of(s.status)),
            Col(tr("Check"), lambda s: s.name, 180, lambda s: tr(s.name)), Col(tr("Detail"), lambda s: s.detail, 420),
        ], "diagnosis", searchable=False, empty=("activity", tr("Not checked yet"),
                                                  tr("Test the connection to see what works and what does not.")))
        right.body.addWidget(self.steps, 3)
        right.body.addWidget(label(tr("Detected"), "section"))
        self.facts = DataGrid([Col(tr("Item"), lambda x: x[0], 180), Col(tr("Value"), lambda x: x[1], 400)],
                              "server-facts", searchable=False)
        right.body.addWidget(self.facts, 2)
        self.layout_.addWidget(splitter(left, scrolled(middle), right, sizes=(230, 420, 480), name="connections"), 1)
        state.connection_changed.connect(self._show_state)
        self.set_engine("postgresql")
        self.new()
        self.refresh()
        self._show_state()

    # -- form --------------------------------------------------------------------------
    def set_engine(self, engine: str) -> None:
        old = getattr(self, "engine", "")
        self.engine = engine
        for name, card in self.engine_cards.items():
            card.set_selected(name == engine)
        if old != engine:
            self.port.setValue(DEFAULT_PORTS[engine])
        oracle, pg = engine == "oracle", engine == "postgresql"
        self.titles[self.database].setText(tr("Service name") if oracle else tr("Database"))
        for widget in (self.sid, self.sysdba, self.dsn, self.client_dir, self.wallet):
            self.form.setRowVisible(widget, oracle)
        for widget in (self.client_cert, self.client_key):
            self.form.setRowVisible(widget, pg or engine == "mysql")
        self.form.setRowVisible(self.ca_file, not engine == "mssql")
        self.form.setRowVisible(self.windows_auth, engine == "mssql" and sys.platform == "win32")
        if engine != "mssql":
            self.windows_auth.setChecked(False)
        self.hint.setText({
            "oracle": tr("Oracle 12.1 and later connect directly. 11.2 and older need Oracle Instant Client; 9i and 10g "
                         "need version 11.2 of it."),
            "mssql": tr("For a named instance enter its port. The driver cannot verify the server certificate."),
        }.get(engine, ""))

    def config(self) -> ConnectionConfig:
        oracle = self.engine == "oracle"
        certificates = self.engine in ("postgresql", "mysql")
        return ConnectionConfig(
            engine=self.engine, host=self.host.text().strip(), port=self.port.value(),
            database=self.database.text().strip(), user=self.user.text().strip(), password=self.password.text(),
            sysdba=oracle and self.sysdba.isChecked(), dsn=self.dsn.text().strip() if oracle else "",
            oracle_client_dir=(self.client_dir.text().strip() or preferences().get("oracle_client_dir"))
            if oracle else "", windows_auth=self.windows_auth.isChecked(), tls=self.tls.currentData(),
            ca_file=self.ca_file.text().strip(), connect_timeout=self.timeout.value(),
            sid=self.sid.text().strip() if oracle else "", wallet_dir=self.wallet.text().strip() if oracle else "",
            client_cert=self.client_cert.text().strip() if certificates else "",
            client_key=self.client_key.text().strip() if certificates else "")

    def fill(self, entry: dict) -> None:
        c = profiles.config_of(entry)
        self.set_engine(c.engine)
        self.port.setValue(c.port)
        self.timeout.setValue(c.connect_timeout)
        for widget, value in ((self.host, c.host), (self.database, c.database), (self.sid, c.sid), (self.dsn, c.dsn),
                              (self.user, c.user), (self.client_dir, c.oracle_client_dir), (self.wallet, c.wallet_dir),
                              (self.ca_file, c.ca_file), (self.client_cert, c.client_cert),
                              (self.client_key, c.client_key), (self.folder, entry.get("folder", ""))):
            widget.setText(value)
        self.sysdba.setChecked(c.sysdba)
        self.windows_auth.setChecked(c.windows_auth)
        self.tls.setCurrentIndex(max(0, self.tls.findData(c.tls)))
        self.password.clear()

    # -- list --------------------------------------------------------------------------
    def refresh(self) -> None:
        saved, needle = profiles.load(), self.find.text().strip().casefold()
        grouping = self.grouping.currentData()
        groups: dict[str, list[str]] = {}
        for name, entry in saved.items():
            if needle and needle not in f"{name} {entry.get('host')} {entry.get('database')}".casefold():
                continue
            group = {"Folder": entry.get("folder") or tr("No folder"), "Engine": ENGINES[entry["engine"]],
                     "Environment": entry.get("environment") or "UNKNOWN",
                     "Server": entry.get("host") or entry.get("dsn", "")}[grouping]
            groups.setdefault(tr("Favorites") if entry.get("favorite") else group, []).append(name)
        self.tree.clear()
        for group in sorted(groups, key=lambda g: (g != tr("Favorites"), g.casefold())):
            parent = QTreeWidgetItem([group])
            self.tree.addTopLevelItem(parent)
            for name in sorted(groups[group], key=str.casefold):
                item = QTreeWidgetItem([name])
                item.setData(0, 256, name)
                item.setIcon(0, icons.icon("star" if saved[name].get("favorite") else "database", "accent"))
                item.setToolTip(0, f"{ENGINES[saved[name]['engine']]}  {saved[name].get('host')}\n"
                                   + tr("Last used: {x}", x=saved[name].get("last_used") or tr("never")))
                parent.addChild(item)
                if name == self.name:
                    self.tree.setCurrentItem(item)
            parent.setExpanded(True)

    def _load(self, item: QTreeWidgetItem) -> None:
        name = item.data(0, 256)
        entry = profiles.load().get(name) if name else None
        if entry:
            self.name = name
            self.fill(entry)
            self.password.setFocus()

    def open_profile(self, name: str) -> None:
        entry = profiles.load().get(name)
        if entry:
            self.name = name
            self.fill(entry)
            self.refresh()

    def _menu(self, point) -> None:
        item = self.tree.itemAt(point)
        if item is None or not item.data(0, 256):
            return
        self._load(item)
        menu = QMenu(self)
        for text, slot in ((tr("Connect"), lambda: self.test(True)), (tr("Rename..."), self.rename),
                           (tr("Duplicate"), self.duplicate), (tr("Favorite"), self.favorite),
                           (tr("Delete"), self.delete)):
            menu.addAction(text, slot)
        menu.exec(self.tree.viewport().mapToGlobal(point))

    def new(self) -> None:
        self.name = ""
        self.fill({"engine": self.engine, "connect_timeout": preferences().get("connect_timeout")})
        self.host.setFocus()

    def save(self) -> None:
        name = self.name
        if not name:
            name, ok = QInputDialog.getText(self, tr("Save connection"), tr("Name (the password is not saved):"),
                                            text=self.database.text() or self.host.text())
            name = name.strip()
            if not ok or not name:
                return
            name = profiles.free_name(name, profiles.load())
        self._store(name)
        self.refresh()

    def _store(self, name: str, **extra) -> None:
        saved = profiles.load()
        old = {k: v for k, v in saved.get(name, {}).items() if k in ("favorite", "last_used", "environment")}
        saved[name] = {**self.config().public_dict(), **old, "folder": self.folder.text().strip(), **extra}
        self.name = name
        try:
            profiles.save(saved)
        except (SafeError, OSError) as exc:
            show_exception(self, tr("Not saved"), exc)

    def rename(self) -> None:
        saved = profiles.load()
        if self.name not in saved:
            return
        name, ok = QInputDialog.getText(self, tr("Rename"), tr("Name:"), text=self.name)
        name = name.strip()
        if ok and name and name != self.name:
            saved[profiles.free_name(name, saved)] = saved.pop(self.name)
            profiles.save(saved)
            self.name = name
            self.refresh()

    def duplicate(self) -> None:
        saved = profiles.load()
        if self.name in saved:
            name = profiles.free_name(self.name, saved)
            saved[name] = {**saved[self.name], "favorite": False}
            profiles.save(saved)
            self.name = name
            self.refresh()

    def favorite(self) -> None:
        saved = profiles.load()
        if self.name in saved:
            saved[self.name]["favorite"] = not saved[self.name].get("favorite")
            profiles.save(saved)
            self.refresh()

    def delete(self) -> None:
        saved = profiles.load()
        if self.name in saved and ask(self, tr("Delete connection"),
                                      tr("Delete the saved connection '{x}'? The database is not touched.", x=self.name)):
            saved.pop(self.name)
            profiles.save(saved)
            self.new()
            self.refresh()

    def import_(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Import"), "", "JSON (*.json)")
        if path:
            try:
                count = profiles.import_from(path)
            except (SafeError, OSError) as exc:
                show_exception(self, tr("Import failed"), exc)
                return
            self.state.notify(tr("{n} connections imported", n=count), "ok")
            self.refresh()

    def export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, tr("Export without passwords"), "connections.json", "JSON (*.json)")
        if path:
            try:
                count = profiles.export(path)
            except OSError as exc:
                show_exception(self, tr("Export failed"), exc)
                return
            self.state.notify(tr("{n} connections exported", n=count), "ok")

    def search(self) -> None:
        self.find.setFocus()

    # -- connect -----------------------------------------------------------------------
    def test(self, connect: bool) -> None:
        state = self.state
        if state.busy:
            self.message.setText(tr("Another task is running, please wait."))
            return
        if connect and state.dirty and state.config is not None and state.config.label() != self.config().label():
            if not ask(self, tr("Unsaved plan"), tr("The masking plan has unsaved changes that are lost with another "
                                                    "connection. Continue?")):
                return
        config, name = self.config(), self.name
        self.message.setText(tr("Connecting..."))
        self.steps.set_records([])
        for widget in (self.test_button, self.connect_button):
            widget.setEnabled(False)

        def done(found: Diagnosis) -> None:
            self.last = found
            self.steps.set_records(found.steps)
            self.facts.set_records(list(found.details.items()))
            if not found.ok:
                self.message.setText(tr("The connection failed. See the first failed check."))
                return
            self.message.setText(tr("Connected.") if connect else tr("The connection works."))
            if connect:
                state.set_connection(config, found.info, found.identity, found.environment, found.details)
                state.notify(tr("Connected to {x}", x=config.label()), "ok", "connections")
                if name in profiles.load():
                    self._store(name, last_used=dt.datetime.now().isoformat(timespec="minutes"),
                                environment=found.environment)
                    preferences().remember("connections", name)
                    self.refresh()

        def finished() -> None:
            for widget in (self.test_button, self.connect_button):
                widget.setEnabled(True)

        state.run(lambda _: diagnose(config), done,
                  lambda text: (self.message.setText(text), self.steps.set_records([Step("Connection", "FAILED", text)])),
                  finished=finished)

    def disconnect_(self) -> None:
        if self.state.busy:
            self.message.setText(tr("Another task is running, please wait."))
        elif not self.state.dirty or ask(self, tr("Unsaved plan"), tr("The masking plan has unsaved changes. "
                                                                      "Disconnect and lose them?")):
            self.state.disconnect_database()
            self.message.setText(tr("Disconnected."))

    def _show_state(self) -> None:
        state = self.state
        self.badge.set(state.environment)
        self.disconnect_button.setEnabled(state.connected)
        self.register.setEnabled(state.identity is not None)

    def register_target(self) -> None:
        if self.state.identity is None:
            return
        dialog = ApprovalDialog(self, self.state.identity)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.state.refresh_environment()
            self.state.notify(tr("The database is registered as {x}", x=tr(self.state.environment)), "ok")
