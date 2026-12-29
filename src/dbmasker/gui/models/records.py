"""Table model for lists of objects, made for 100,000 rows and more."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, QSortFilterProxyModel, Qt

TONE = Qt.ItemDataRole.UserRole + 1  # tone of a state, see design/tokens.py
BAR = Qt.ItemDataRole.UserRole + 2  # 0..1, painted as a bar behind the text
RECORD = Qt.ItemDataRole.UserRole + 3

_LEFT = int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
_RIGHT = int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight)


@dataclass(frozen=True)
class Col:
    title: str
    value: Callable[[Any], Any]
    width: int = 120
    #: text shown instead of the value
    text: Callable[[Any], str] | None = None
    tone: Callable[[Any], str] | None = None
    bar: Callable[[Any], float | None] | None = None
    number: bool = False
    hidden: bool = False


def _order(value: Any) -> tuple:
    """Numbers before texts, empty values last."""
    if value is None or value == "":
        return (2, 0, "")
    if isinstance(value, (int, float)):
        return (0, value, "")
    return (1, 0, str(value).casefold())


class RecordModel(QAbstractTableModel):
    def __init__(self, columns: Sequence[Col], checkable: bool = False) -> None:
        super().__init__()
        self.columns = list(columns)
        self.records: list[Any] = []
        self.checkable = checkable
        self.checked: set[int] = set()  # id() of records

    def set_records(self, records: Sequence[Any], checked: Sequence[Any] = ()) -> None:
        self.beginResetModel()
        self.records = list(records)
        self.checked = {id(r) for r in checked}
        self.endResetModel()

    def touch(self) -> None:
        """Values of the same records have changed."""
        if self.records:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.records) - 1, len(self.columns) - 1))

    def set_checked(self, records: Sequence[Any], value: bool) -> None:
        ids = {id(r) for r in records}
        self.checked = self.checked | ids if value else self.checked - ids
        if self.records:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.records) - 1, 0),
                                  [Qt.ItemDataRole.CheckStateRole])

    def checked_records(self) -> list[Any]:
        return [r for r in self.records if id(r) in self.checked]

    # -- Qt --------------------------------------------------------------------------
    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.records)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role in (Qt.ItemDataRole.DisplayRole,
                                                                 Qt.ItemDataRole.ToolTipRole):
            return self.columns[section].title
        if role == Qt.ItemDataRole.TextAlignmentRole and orientation == Qt.Orientation.Horizontal:
            return _RIGHT if self.columns[section].number else _LEFT
        return None

    def flags(self, index: QModelIndex | QPersistentModelIndex) -> Qt.ItemFlag:
        flags = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
        return flags | Qt.ItemFlag.ItemIsUserCheckable if self.checkable and index.column() == 0 else flags

    def display(self, record: Any, column: int) -> str:
        col = self.columns[column]
        if col.text is not None:
            return col.text(record)
        value = col.value(record)
        if value is None:
            return ""
        return f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else str(value)

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        record, col = self.records[index.row()], self.columns[index.column()]
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole, Qt.ItemDataRole.AccessibleTextRole):
            return self.display(record, index.column())
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return _RIGHT if col.number else _LEFT
        if role == Qt.ItemDataRole.CheckStateRole and self.checkable and index.column() == 0:
            return Qt.CheckState.Checked if id(record) in self.checked else Qt.CheckState.Unchecked
        if role == TONE and col.tone is not None:
            return col.tone(record)
        if role == BAR and col.bar is not None:
            return col.bar(record)
        if role == RECORD:
            return record
        return None

    def setData(self, index: QModelIndex | QPersistentModelIndex, value: Any, role: int = 0) -> bool:
        if role == Qt.ItemDataRole.CheckStateRole and self.checkable and index.column() == 0:
            on = Qt.CheckState(value) == Qt.CheckState.Checked
            self.set_checked([self.records[index.row()]], on)
            return True
        return False

    def sort_by(self, keys: Sequence[tuple[int, Qt.SortOrder]]) -> None:
        """First key first. Python sorts keys it has worked out once, not the view pair by pair."""
        if not keys:
            return
        self.layoutAboutToBeChanged.emit()
        old = self.persistentIndexList()
        records = [self.records[i.row()] for i in old]
        for column, order in reversed(keys):
            value = self.columns[column].value
            self.records.sort(key=lambda r, v=value: _order(v(r)), reverse=order == Qt.SortOrder.DescendingOrder)
        if old:
            where = {id(r): n for n, r in enumerate(self.records)}
            self.changePersistentIndexList(
                old, [self.index(where[id(r)], i.column()) for r, i in zip(records, old, strict=True)])
        self.layoutChanged.emit()


class RecordProxy(QSortFilterProxyModel):
    """Filters by a text over all columns and by a text per column."""

    def __init__(self, model: RecordModel) -> None:
        super().__init__()
        self.model = model
        self.text, self.regex, self.error = "", False, ""
        self.by_column: dict[int, str] = {}
        self.keys: list[tuple[int, Qt.SortOrder]] = []
        self._visible: set[int] | None = None
        model.modelAboutToBeReset.connect(self._forget)
        self.setSourceModel(model)
        model.modelReset.connect(self._reapply)

    def _forget(self) -> None:
        self._visible = None

    def _reapply(self) -> None:
        if self.keys:
            self.model.sort_by(self.keys)
        if self.text or self.by_column:
            self.apply()

    def set_filter(self, text: str, regex: bool = False) -> None:
        self.text, self.regex = text, regex
        self.apply()

    def set_column_filter(self, column: int, text: str) -> None:
        self.by_column.pop(column, None)
        if text:
            self.by_column[column] = text
        self.apply()

    def apply(self) -> None:
        self.error = ""
        match: Callable[[str], Any] | None = None
        if self.text and self.regex:
            try:
                match = re.compile(self.text[:200], re.IGNORECASE).search
            except re.error as exc:
                self.error = str(exc)
        elif self.text:
            words = self.text.casefold().split()

            def match(line: str) -> bool:
                low = line.casefold()
                return all(w in low for w in words)

        show, count = self.model.display, len(self.model.columns)
        rest = [(c, t.casefold()) for c, t in self.by_column.items()]
        if match is None and not rest:
            self._visible = None
        else:
            self._visible = {
                id(r) for r in self.model.records
                if all(t in show(r, c).casefold() for c, t in rest)
                and (match is None or match("\t".join([show(r, c) for c in range(count)])))}
        self.beginFilterChange()
        self.endFilterChange()

    def filterAcceptsRow(self, row: int, parent: QModelIndex | QPersistentModelIndex) -> bool:
        return self._visible is None or id(self.model.records[row]) in self._visible

    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        self.sort_keys([(column, order)] if column >= 0 else [])

    def sort_keys(self, keys: list[tuple[int, Qt.SortOrder]]) -> None:
        self.keys = keys
        self.model.sort_by(keys)

    def visible_records(self) -> list[Any]:
        if self._visible is None:
            return list(self.model.records)
        return [r for r in self.model.records if id(r) in self._visible]
