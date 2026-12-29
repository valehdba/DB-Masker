"""Manage the user's own sample value lists."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QListWidget,
    QPlainTextEdit,
    QWidget,
)

from dbmasker.gui.common import ask, button, page_layout, show_error, show_exception
from dbmasker.gui.i18n import tr
from dbmasker.masking import lists

_PREVIEW = 5000


class ListsPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = page_layout(
            self, tr("Sample Lists"),
            tr("Your own replacement values: one per line, or a column of a CSV file. Choose the method "
               "'My sample list' in the masking plan. Built-in lists are read only."),
        )
        body = QHBoxLayout()
        self.names = QListWidget()
        self.names.setMaximumWidth(240)
        self.names.currentTextChanged.connect(self._show)
        self.editor = QPlainTextEdit()
        body.addWidget(self.names)
        body.addWidget(self.editor, 1)
        layout.addLayout(body, 1)
        row = QHBoxLayout()
        row.addWidget(button(tr("New..."), self._new))
        row.addWidget(button(tr("Import file..."), self._import))
        row.addWidget(button(tr("Delete"), self._delete))
        row.addStretch()
        self.save_button = button(tr("Save changes"), self._save, "primary")
        row.addWidget(self.save_button)
        layout.addLayout(row)
        self._refresh()

    def shown(self) -> None:
        """Nothing to load again."""

    def search(self) -> None:
        self.names.setFocus()

    def export(self) -> None:
        """Lists are plain text files already."""

    def _refresh(self, select: str = "") -> None:
        self.names.clear()
        self.names.addItems([*lists.user_list_names(), *lists.BUILTIN])
        matches = [i for i in range(self.names.count()) if self.names.item(i).text() == select]
        self.names.setCurrentRow(matches[0] if matches else 0)

    def _show(self, name: str) -> None:
        if not name:
            return
        try:
            values = lists.resolve(name)
        except (OSError, ValueError) as exc:
            values = []
            show_exception(self, tr("Cannot read list"), exc)
        editable = name not in lists.BUILTIN and len(values) <= _PREVIEW
        self.editor.setPlainText("\n".join(values[:_PREVIEW]))
        self.editor.setReadOnly(not editable)
        self.save_button.setEnabled(editable)

    def _store(self, name: str, values: list[str]) -> None:
        try:
            self._refresh(lists.save_user_list(name, values))
        except (OSError, ValueError) as exc:
            show_exception(self, tr("Cannot save list"), exc)

    def _new(self) -> None:
        name, ok = QInputDialog.getText(self, tr("New list"), tr("List name:"))
        if ok and name.strip():
            self._store(name, ["value1"])

    def _save(self) -> None:
        values = lists.parse_list(self.editor.toPlainText())
        if not values:
            show_error(self, tr("Empty list"), tr("Add at least one value."))
            return
        self._store(self.names.currentItem().text(), values)

    def _import(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("Import values"), "", "Text or CSV (*.txt *.csv);;All (*)")
        if not path:
            return
        column: str | None = None
        try:
            if path.lower().endswith(".csv"):
                with open(path, encoding="utf-8-sig", errors="replace") as handle:
                    header = handle.readline().strip().split(",")
                if len(header) > 1:
                    column, ok = QInputDialog.getItem(self, tr("CSV column"), tr("Column with the values:"),
                                                      [h.strip('"') for h in header], 0, False)
                    if not ok:
                        return
            values = lists.load_file(path, column)
        except (OSError, ValueError) as exc:
            show_exception(self, tr("Import failed"), exc)
            return
        default = path.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
        name, ok = QInputDialog.getText(self, tr("Import list"), tr("List name:"), text=default)
        if ok and name.strip():
            self._store(name, values)

    def _delete(self) -> None:
        item = self.names.currentItem()
        if item and item.text() not in lists.BUILTIN and ask(self, tr("Delete"), tr("Delete the list '{x}'?",
                                                                                      x=item.text())):
            lists.delete_user_list(item.text())
            self._refresh()
