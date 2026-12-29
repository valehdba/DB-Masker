"""Connection form, connection test and saved profiles (passwords are never stored)."""

from __future__ import annotations

import json
import sys

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QSpinBox,
    QWidget,
)

from dbmasker.appdirs import data_dir, write_json_atomic
from dbmasker.db import create_adapter
from dbmasker.gui.common import AppState, Worker, button, page_layout
from dbmasker.models import DEFAULT_PORTS, ENGINES, ConnectionConfig


def _profiles_path():
    return data_dir() / "profiles.json"


def load_profiles() -> dict:
    try:
        return json.loads(_profiles_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


class ConnectPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.state = state
        layout = page_layout(
            self, "Connect to a database",
            "Work on a copy of production (restored backup or clone), never on the live system.",
        )

        profile_row = QHBoxLayout()
        self.profile = QComboBox()
        self.profile.setMinimumWidth(240)
        self.profile.activated.connect(lambda _: self._load_profile())
        profile_row.addWidget(QLabel("Saved profile"))
        profile_row.addWidget(self.profile)
        profile_row.addWidget(button("Save as...", self._save_profile))
        profile_row.addWidget(button("Delete", self._delete_profile))
        profile_row.addStretch()
        layout.addLayout(profile_row)

        box = QGroupBox("Server")
        self.form = QFormLayout(box)
        self.engine = QComboBox()
        for key, label in ENGINES.items():
            self.engine.addItem(label, key)
        self.host = QLineEdit("localhost")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.database = QLineEdit()
        self.user = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password.returnPressed.connect(lambda: self._test(connect=True))
        self.sysdba = QCheckBox("Connect AS SYSDBA (SYS or a user with the SYSDBA privilege)")
        self.dsn = QLineEdit()
        self.dsn.setPlaceholderText("optional: host:port/service or (DESCRIPTION=...), overrides host/port")
        self.client_dir = QLineEdit()
        self.client_dir.setPlaceholderText("Instant Client folder, for servers older than 12.1 (found automatically if next to the app)")
        self.windows_auth = QCheckBox("Windows authentication (current Windows user)")
        self.windows_auth.toggled.connect(self._toggle_auth)
        self.tls = QComboBox()
        self.tls.addItem("Driver default", "default")
        self.tls.addItem("Require encryption", "require")
        self.tls.addItem("Encrypt and verify certificate", "verify")
        self.ca_file = QLineEdit()
        self.ca_file.setPlaceholderText("optional CA certificate file")
        for label, widget in (
            ("Database engine", self.engine), ("Host", self.host), ("Port", self.port),
            ("Database", self.database), ("User", self.user), ("Password", self.password),
            ("", self.sysdba), ("DSN", self.dsn), ("Client directory", self.client_dir),
            ("", self.windows_auth), ("TLS", self.tls), ("CA file", self.ca_file),
        ):
            self.form.addRow(label, widget)
        layout.addWidget(box)

        actions = QHBoxLayout()
        self.test_button = button("Test connection", lambda: self._test(connect=False))
        self.connect_button = button("Connect", lambda: self._test(connect=True), "primary")
        actions.addWidget(self.test_button)
        actions.addWidget(self.connect_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.result = QLabel()
        self.result.setWordWrap(True)
        layout.addWidget(self.result)
        layout.addStretch()

        self.engine.currentIndexChanged.connect(lambda _: self._engine_changed())
        self._engine_changed()
        self._refresh_profiles()

    def _engine_changed(self) -> None:
        engine = self.engine.currentData()
        self.port.setValue(DEFAULT_PORTS[engine])
        oracle = engine == "oracle"
        self.form.labelForField(self.database).setText("Service name" if oracle else "Database")
        self.database.setPlaceholderText(
            {"oracle": "e.g. ORCLPDB1", "postgresql": "e.g. appdb", "mssql": "e.g. AppDb",
             "mysql": "e.g. appdb"}[engine]
        )
        for widget in (self.sysdba, self.dsn, self.client_dir):
            self.form.setRowVisible(widget, oracle)
        self.form.setRowVisible(self.windows_auth, engine == "mssql" and sys.platform == "win32")
        if engine != "mssql":
            self.windows_auth.setChecked(False)

    def _toggle_auth(self, windows: bool) -> None:
        self.user.setEnabled(not windows)
        self.password.setEnabled(not windows)

    def config(self) -> ConnectionConfig:
        engine = self.engine.currentData()
        oracle = engine == "oracle"
        return ConnectionConfig(
            engine=engine, host=self.host.text().strip(), port=self.port.value(),
            database=self.database.text().strip(), user=self.user.text().strip(),
            password=self.password.text(), sysdba=oracle and self.sysdba.isChecked(),
            dsn=self.dsn.text().strip() if oracle else "",
            oracle_client_dir=self.client_dir.text().strip() if oracle else "",
            windows_auth=self.windows_auth.isChecked(), tls=self.tls.currentData(),
            ca_file=self.ca_file.text().strip(),
        )

    def _test(self, connect: bool) -> None:
        if self.state.busy:
            self.result.setText("Another task is running, please wait.")
            return
        config = self.config()
        self.result.setText("Connecting...")
        self.test_button.setEnabled(False)
        self.connect_button.setEnabled(False)

        def task(_: Worker):
            with create_adapter(config) as adapter:
                return adapter.server_info()

        def done(info) -> None:
            lines = [f"✔ {'Connected' if connect else 'Connection test succeeded'}: {info.version}",
                     f"User: {info.user} ({info.privilege_label}), database: {info.database}"]
            if info.is_superuser:
                lines.append("⚠ Privileged account. Prefer a dedicated user that only owns the data to be masked.")
            if not info.can_create_table:
                lines.append("⚠ No CREATE TABLE privilege: progress will be journalled in a local file.")
            lines += info.notes
            self.result.setText("\n".join(lines))
            if connect:
                self.state.set_connection(config, info)

        worker = Worker(task, self)
        worker.succeeded.connect(done)
        worker.failed.connect(lambda message: self.result.setText(f"✖ {message}"))
        worker.finished.connect(lambda: (self.test_button.setEnabled(True), self.connect_button.setEnabled(True)))
        self.state.start(worker)

    # -- profiles ------------------------------------------------------------
    def _refresh_profiles(self, select: str = "") -> None:
        self.profile.clear()
        self.profile.addItem("")
        self.profile.addItems(sorted(load_profiles()))
        self.profile.setCurrentText(select)

    def _save_profile(self) -> None:
        name, ok = QInputDialog.getText(self, "Save profile", "Profile name (the password is not saved):",
                                        text=self.profile.currentText())
        if ok and name.strip():
            profiles = load_profiles()
            profiles[name.strip()] = self.config().public_dict()
            write_json_atomic(_profiles_path(), profiles)
            self._refresh_profiles(name.strip())

    def _delete_profile(self) -> None:
        profiles = load_profiles()
        if profiles.pop(self.profile.currentText(), None) is not None:
            write_json_atomic(_profiles_path(), profiles)
            self._refresh_profiles()

    def _load_profile(self) -> None:
        data = load_profiles().get(self.profile.currentText())
        if not data:
            return
        self.engine.setCurrentIndex(self.engine.findData(data.get("engine", "postgresql")))
        self.port.setValue(data.get("port") or DEFAULT_PORTS[self.engine.currentData()])
        for widget, key in ((self.host, "host"), (self.database, "database"), (self.user, "user"),
                            (self.dsn, "dsn"), (self.client_dir, "oracle_client_dir"),
                            (self.ca_file, "ca_file")):
            widget.setText(data.get(key, ""))
        self.sysdba.setChecked(data.get("sysdba", False))
        self.windows_auth.setChecked(data.get("windows_auth", False))
        self.tls.setCurrentIndex(self.tls.findData(data.get("tls", "default")))
        self.password.clear()
        self.password.setFocus()
