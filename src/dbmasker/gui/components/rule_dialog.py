"""Method and parameters for one or many columns."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QLineEdit,
    QPlainTextEdit,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from dbmasker.gui.components.basics import form_layout, label
from dbmasker.gui.i18n import tr
from dbmasker.masking import lists
from dbmasker.masking.methods import METHODS
from dbmasker.models import MaskRule

#: How the methods are grouped on screen. Every method belongs to exactly one group.
GROUPS = (
    ("Pseudonyms", ("format_preserving", "hash", "email", "phone", "msisdn", "check_id", "credit_card", "iban", "tckn")),
    ("Synthetic values", ("first_name", "last_name", "full_name", "city", "address", "company", "custom_list")),
    ("Dates and numbers", ("date_shift", "date_year", "number_noise", "random_number")),
    ("Text and documents", ("text_scrub", "document", "redact")),
    ("Remove", ("nullify", "fixed")),
)


class RuleEditor(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.rule = MaskRule("", "format_preserving")
        self.widgets: dict[str, QWidget] = {}
        self.form = form_layout(stacked=True)
        self.form.setContentsMargins(0, 0, 0, 0)
        self.setLayout(self.form)
        self.method = QComboBox()
        self.method.setAccessibleName(tr("Method"))
        self.help = label("", "hint", wrap=True)
        self.form.addRow(tr("Method"), self.method)
        self.form.addRow(self.help)
        self.method.currentIndexChanged.connect(lambda _: self._rebuild())

    def load(self, rule: MaskRule, kinds: set[str]) -> None:
        self.rule = rule
        self.method.blockSignals(True)
        self.method.clear()
        for group, ids in GROUPS:
            for method in (METHODS[i] for i in ids):
                if not kinds or kinds <= set(method.kinds):
                    self.method.addItem(f"{tr(group)}:  {method.label}", method.id)
        self.method.setCurrentIndex(max(0, self.method.findData(rule.method)))
        self.method.blockSignals(False)
        self._rebuild()

    def _rebuild(self) -> None:
        for widget in self.widgets.values():
            self.form.removeRow(widget)
        self.widgets = {}
        method = METHODS.get(self.method.currentData())
        if method is None:
            return
        self.help.setText(method.help + ("  " + tr("Keeps different values different.") if method.unique_safe else ""))
        current = self.rule.params if method.id == self.rule.method else {}
        for name, default in {**method.params, **({"group": ""} if method.unique_safe else {})}.items():
            value = current.get(name, default)
            title = tr("Mapping domain") if name == "group" else name.replace("_", " ")
            if name == "fields":
                widget: QWidget = QPlainTextEdit("\n".join(f"{f['path']} = {f['method']}" for f in value))
                widget.setPlaceholderText("/customer/email = email\n/customer/@phone = phone")
                widget.setMinimumHeight(140)
            elif name == "list":
                widget = QComboBox()
                widget.addItems([*lists.user_list_names(), *lists.BUILTIN])
                widget.setCurrentText(str(value) or widget.itemText(0))
            elif isinstance(default, bool):
                widget = QCheckBox()
                widget.setChecked(bool(value))
            elif isinstance(default, int):
                widget = QSpinBox()
                widget.setRange(-2_000_000_000, 2_000_000_000)
                widget.setValue(int(value))
            else:
                widget = QLineEdit(str(value))
            if name == "group":
                widget.setPlaceholderText(self.rule.category or tr("the category"))
                widget.setToolTip(tr("Columns of one domain get equal results for equal values"))
            widget.setAccessibleName(title)
            self.widgets[name] = widget
            self.form.addRow(title, widget)

    def _fields(self, text: str) -> list[dict]:
        """``path = method`` lines; category and parameters survive for unchanged lines."""
        known = {f["path"]: f for f in self.rule.params.get("fields", [])}
        fields = []
        for line in filter(str.strip, text.splitlines()):
            path, _, method = (part.strip() for part in line.rpartition("="))
            if not path:  # no "=": the whole line is a path
                path, method = method, "format_preserving"
            old = known.get(path)
            fields.append(old if old and old["method"] == method
                          else {"path": path, "method": method, "params": {}, "category": ""})
        return fields

    def result(self) -> MaskRule:
        params: dict = {}
        for name, widget in self.widgets.items():
            if isinstance(widget, QPlainTextEdit):
                params[name] = self._fields(widget.toPlainText())
            elif isinstance(widget, QComboBox):
                params[name] = widget.currentText()
            elif isinstance(widget, QCheckBox):
                params[name] = widget.isChecked()
            elif isinstance(widget, QSpinBox):
                params[name] = widget.value()
            elif isinstance(widget, QLineEdit) and (name != "group" or widget.text().strip()):
                params[name] = widget.text().strip() if name == "group" else widget.text()
        return replace(self.rule, method=self.method.currentData(), params=params)


class RuleDialog(QDialog):
    def __init__(self, parent: QWidget | None, kinds: set[str], rule: MaskRule) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Masking method"))
        self.setMinimumWidth(500)
        layout = QVBoxLayout(self)
        self.editor = RuleEditor()
        self.editor.load(rule, kinds)
        self.method = self.editor.method
        layout.addWidget(self.editor)
        layout.addStretch()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    @property
    def widgets(self) -> dict[str, QWidget]:
        return self.editor.widgets

    def result_rule(self) -> MaskRule:
        return self.editor.result()
