"""Job options, shared by validation and execution so that both speak about the same job."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QCheckBox, QComboBox, QLineEdit, QSpinBox, QWidget

from dbmasker.gui.components.basics import form_layout
from dbmasker.gui.i18n import tr
from dbmasker.gui.pages.policies import known_profiles
from dbmasker.gui.services.preferences import preferences
from dbmasker.gui.services.session import AppState
from dbmasker.models import JobOptions


def _spin(low: int, high: int, value: int, step: int = 1, suffix: str = "") -> QSpinBox:
    box = QSpinBox()
    box.setRange(low, high)
    box.setValue(value)
    box.setSingleStep(step)
    box.setSuffix(suffix)
    box.setGroupSeparatorShown(True)
    return box


class OptionsPanel(QWidget):
    #: Something changed that a validation result depends on.
    changed = Signal()

    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.state = state
        prefs = preferences()
        form = form_layout(stacked=True)
        form.setContentsMargins(0, 0, 0, 0)
        self.setLayout(form)
        self.workers = _spin(1, 16, prefs.get("workers"))
        self.workers.setToolTip(tr("Database sessions used at the same time"))
        self.batch = _spin(100, 100_000, prefs.get("batch_size"), 500)
        self.split = _spin(0, 1_000_000_000, prefs.get("split_rows"), 100_000)
        self.split.setSpecialValueText(tr("never"))
        self.split.setToolTip(tr("Larger tables are divided into key ranges for several workers"))
        self.pause = _spin(0, 60_000, 0, 50, " ms")
        self.lock = _spin(1, 3600, prefs.get("lock_timeout"), 5, " s")
        self.retries = _spin(0, 50, prefs.get("max_retries"))
        self.verify = QCheckBox(tr("Verify a sample afterwards"))
        self.verify.setChecked(True)
        self.strict = QCheckBox(tr("Strict: verify every row"))
        self.strict.setChecked(prefs.get("strict_verify"))
        self.strict.setToolTip(tr("Reads each table twice more. Needed for the release decision."))
        self.verify.toggled.connect(self.strict.setEnabled)
        self.temp_key = QCheckBox(tr("Allow a temporary key column"))
        self.temp_key.setToolTip(tr("For tables without a primary key on MySQL and SQL Server"))
        self.foreign_keys = QCheckBox(tr("Mask foreign keys together"))
        self.foreign_keys.setToolTip(tr("Constraints are suspended during the job and restored afterwards"))
        self.profile = QComboBox()
        self.passphrase = QLineEdit(state.passphrase)
        self.passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.passphrase.setPlaceholderText(tr("only without a credential store"))
        self.passphrase.setToolTip(tr("Protects the recovery key of this job. It is needed to resume. It does not make "
                                      "values equal in other databases: use a mapping profile for that."))
        self.passphrase.textChanged.connect(self._passphrase)
        for title, widget in (
            (tr("Workers"), self.workers), (tr("Batch size"), self.batch), (tr("Split tables from"), self.split),
            (tr("Pause between batches"), self.pause), (tr("Lock timeout"), self.lock), (tr("Retries"), self.retries),
            ("", self.verify), ("", self.strict), ("", self.foreign_keys), ("", self.temp_key),
            (tr("Shared mapping"), self.profile), (tr("Passphrase"), self.passphrase),
        ):
            form.addRow(title, widget)
        for box in (self.verify, self.strict, self.temp_key, self.foreign_keys):
            box.toggled.connect(lambda _: self._touched())
        self.profile.currentIndexChanged.connect(lambda _: self._touched())
        self.refresh()

    def refresh(self) -> None:
        chosen = self.profile.currentData() or ""
        self.profile.blockSignals(True)
        self.profile.clear()
        self.profile.addItem(tr("None: a key for this job only"), "")
        for entry in known_profiles():
            if entry.profile is not None:
                self.profile.addItem(f"{entry.profile.name} v{entry.profile.version} ({entry.profile.scope})", entry.path)
        self.profile.setCurrentIndex(max(0, self.profile.findData(chosen)))
        self.profile.blockSignals(False)
        if (self.profile.currentData() or "") != chosen:
            self._touched()

    def _passphrase(self, text: str) -> None:
        self.state.passphrase = text
        self._touched()

    def _touched(self) -> None:
        """A validation holds for the options it was made with."""
        if self.state.validation is not None:
            self.state.validation = None
            self.state.validation_changed.emit()
        self.changed.emit()

    def options(self, dry_run: bool) -> JobOptions:
        return JobOptions(
            batch_size=self.batch.value(), workers=self.workers.value(), dry_run=dry_run,
            allow_temp_key=self.temp_key.isChecked(), pause_ms=self.pause.value(), lock_timeout_s=self.lock.value(),
            max_retries=self.retries.value(), mask_foreign_keys=self.foreign_keys.isChecked(),
            split_rows=self.split.value(), verify=self.verify.isChecked(),
            strict_verify=self.verify.isChecked() and self.strict.isChecked(),
            mapping_profile=self.profile.currentData() or "")


def needs_person(state: AppState) -> list[str]:
    """Like ``blockers``, without the steps that "Start masking" does by itself: approval and validation."""
    why = blockers(state, validated=False)
    if why and not state.approved and state.trusted and state.plan.rule_count() and state.readiness().ready and \
            state.config is not None and state.environment in ("TEST", "UAT", "DEVELOPMENT"):
        return []
    return why


def blockers(state: AppState, validated: bool = True) -> list[str]:
    """Why masking cannot start now, in the order a person would fix it. Empty: it can."""
    if state.config is None:
        return [tr("Not connected to a database.")]
    if state.environment not in ("TEST", "UAT", "DEVELOPMENT"):
        return [tr("This database is not an approved masking target ({x}). Register an isolated copy on the "
                   "Connections page.", x=tr(state.environment))]
    if not state.plan.rule_count():
        return [tr("The masking plan is empty.")]
    if not state.readiness().ready:
        return [tr("The plan has open points: see Masking Plans.")]
    if not state.approved:
        return [tr("The plan is not approved.")]
    if validated:
        if state.validation is None:
            return [tr("Validate the plan first.")]
        if not state.validation.ready:
            return [tr("The validation found blocking problems.")]
    return []
