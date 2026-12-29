"""The data grid: search, column filters, several sort keys, frozen columns, saved layout."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import QModelIndex, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QGuiApplication, QKeySequence, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLineEdit,
    QMenu,
    QStackedLayout,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from dbmasker.gui.components.basics import EmptyState, ToolButton, label
from dbmasker.gui.design import icons
from dbmasker.gui.design.tokens import SPACE, TONES, theme
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import BAR, RECORD, TONE, Col, RecordModel, RecordProxy
from dbmasker.gui.services.preferences import preferences


class CellDelegate(QStyledItemDelegate):
    """Paints states and bars, so that no cell needs a widget of its own."""

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        tone, bar = index.data(TONE), index.data(BAR)
        if tone is None and bar is None:
            return super().paint(painter, option, index)
        self.initStyleOption(option, index)
        text, option.text = option.text, ""
        style = option.widget.style() if option.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, option, painter, option.widget)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        area = QRect(option.rect).adjusted(6, 0, -6, 0)
        if bar is not None:
            painter.setPen(Qt.PenStyle.NoPen)
            line = QRectF(area.left(), area.center().y() - 3, max(10, area.width() - 44), 7)
            painter.setBrush(QColor(theme.color("border")))
            painter.drawRoundedRect(line, 3, 3)
            line.setWidth(max(3.0, line.width() * min(1.0, max(0.0, bar))))
            painter.setBrush(QColor(theme.color(TONES[tone][0] if tone else "accent")))
            painter.drawRoundedRect(line, 3, 3)
            painter.setPen(QColor(theme.color("text")))
            painter.drawText(area, int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight), text)
        elif text:
            token, name = TONES[tone]
            ratio = painter.device().devicePixelRatioF()
            painter.drawPixmap(area.left(), area.center().y() - 6, icons.pixmap(name, token, 14, ratio))
            painter.setPen(QColor(theme.color(token)))
            area.adjust(20, 0, 0, 0)
            painter.drawText(area, int(Qt.AlignmentFlag.AlignVCenter),
                             option.fontMetrics.elidedText(text, Qt.TextElideMode.ElideRight, area.width()))
        painter.restore()


class GridView(QTableView):
    """A table whose first columns can stay in place."""

    def __init__(self) -> None:
        super().__init__()
        self.frozen_count = 0
        self.frozen: QTableView | None = None
        self._prepare(self)

    @staticmethod
    def _prepare(view: QTableView) -> None:
        view.setItemDelegate(CellDelegate(view))
        view.setAlternatingRowColors(True)
        view.setShowGrid(False)
        view.setWordWrap(False)
        view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        view.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        view.verticalHeader().setVisible(False)
        view.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        view.verticalHeader().setDefaultSectionSize(theme.metrics.row)

    def freeze(self, count: int) -> None:
        """``count`` visual columns from the left."""
        self.frozen_count = count
        if self.frozen is not None:
            self.frozen.deleteLater()
            self.frozen = None
        if not count:
            return
        over = self.frozen = QTableView(self)
        self._prepare(over)
        over.setModel(self.model())
        over.setSelectionModel(self.selectionModel())
        over.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        over.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        over.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        over.setStyleSheet(f"QTableView {{ border: none; border-right: 2px solid {theme.color('accent')};"
                           " border-radius: 0; }")
        self.verticalScrollBar().valueChanged.connect(over.verticalScrollBar().setValue)
        over.verticalScrollBar().valueChanged.connect(self.verticalScrollBar().setValue)
        self.horizontalHeader().sectionResized.connect(self.place_frozen)
        self.place_frozen()
        over.show()

    def place_frozen(self, *_: int) -> None:
        over, header = self.frozen, self.horizontalHeader()
        if over is None:
            return
        width = 0
        for logical in range(header.count()):
            visual = header.visualIndex(logical)
            hidden = self.isColumnHidden(logical) or visual >= self.frozen_count
            over.setColumnHidden(logical, hidden)
            if not hidden:
                over.setColumnWidth(logical, self.columnWidth(logical))
                width += self.columnWidth(logical)
            now = over.horizontalHeader().visualIndex(logical)
            over.horizontalHeader().moveSection(now, visual)
        over.horizontalHeader().setFixedHeight(header.height())
        frame = self.frameWidth()
        over.setGeometry(frame, frame, width + 2, self.viewport().height() + header.height())

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.place_frozen()


class DataGrid(QWidget):
    """``RecordModel`` in a view with everything around it. ``name`` keys the saved layout."""

    picked = Signal(object)  # the current record, or None
    opened = Signal(object)  # double click or Enter

    def __init__(self, columns: Sequence[Col], name: str, checkable: bool = False, searchable: bool = True,
                 empty: tuple[str, str, str] | None = None) -> None:
        super().__init__()
        self.name = name
        ticks = [Col("", lambda r: id(r) in self.model.checked, 36, lambda r: "")] if checkable else []
        self.model = RecordModel([*ticks, *columns], checkable)
        self.proxy = RecordProxy(self.model)
        self.view = GridView()
        self.view.setModel(self.proxy)
        self.menu: Callable[[QMenu, list[Any]], None] | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.bar = QHBoxLayout()
        self.bar.setSpacing(6)
        self.box = QLineEdit()
        self.box.setPlaceholderText(tr("Search this table (Ctrl+F)"))
        self.box.setAccessibleName(tr("Search this table (Ctrl+F)"))
        self.box.setClearButtonEnabled(True)
        self.box.setMinimumWidth(110)
        self.regex = ToolButton("regex", tr("Regular expression"), checkable=True)
        self.clear = ToolButton("funnel-x", tr("Clear filters"), self.clear_filters)
        self.choose = ToolButton("columns-3", tr("Columns"), self._choose_columns)
        self.count = label("", "small")
        self.holder = QWidget()
        self.holder.setLayout(self.bar)
        self.bar.setContentsMargins(0, 0, 6, 0)
        for widget in (self.box, self.regex, self.clear, self.choose, self.count):
            self.bar.addWidget(widget, 1 if widget is self.box else 0)
        layout.addWidget(self.holder)
        self.holder.setVisible(searchable)
        self.stack = QStackedLayout()
        self.stack.addWidget(self.view)
        if empty:
            self.stack.addWidget(EmptyState(*empty))
        layout.addLayout(self.stack, 1)

        self._wait = QTimer(self)
        self._wait.setSingleShot(True)
        self._wait.setInterval(200)
        self._wait.timeout.connect(self._search)
        self.box.textChanged.connect(lambda _: self._wait.start())
        self.regex.toggled.connect(lambda _: self._search())
        header = self.view.horizontalHeader()
        header.setSectionsMovable(True)
        header.setSectionsClickable(True)
        header.setSortIndicatorShown(False)
        header.setHighlightSections(False)
        header.setStretchLastSection(True)
        header.setMinimumSectionSize(40)
        header.sectionClicked.connect(self._sort)
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(
            lambda p: self.header_menu(header.logicalIndexAt(p)).exec(header.mapToGlobal(p)))
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._context)
        self.view.doubleClicked.connect(lambda i: self.opened.emit(i.data(RECORD)))
        self.view.selectionModel().currentRowChanged.connect(lambda i, _: self.picked.emit(i.data(RECORD)))
        copy = QAction(tr("Copy"), self.view)
        copy.setShortcut(QKeySequence.StandardKey.Copy)
        copy.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        copy.triggered.connect(lambda _=False: self.copy())
        self.view.addAction(copy)
        self._saver = QTimer(self)
        self._saver.setSingleShot(True)
        self._saver.setInterval(500)
        self._saver.timeout.connect(lambda: preferences().save_layout(f"grid-{self.name}", header.saveState()))
        self.reset_layout()
        saved = preferences().layout(f"grid-{name}")
        if saved:
            header.restoreState(saved)
        header.sectionResized.connect(lambda *_: self._saver.start())
        header.sectionMoved.connect(lambda *_: self._saver.start())
        theme.changed.connect(self._restyle)
        self.model.dataChanged.connect(lambda *_: self.view.viewport().update())
        self._counted()

    # -- content -----------------------------------------------------------------------
    def set_records(self, records: Sequence[Any], checked: Sequence[Any] = ()) -> None:
        self.model.set_records(records, checked)
        self._counted()

    def selected(self) -> list[Any]:
        rows = self.view.selectionModel().selectedRows()
        return [i.data(RECORD) for i in rows]

    def chosen(self) -> list[Any]:
        """Ticked records, or the selected ones when nothing is ticked."""
        return self.model.checked_records() or self.selected()

    def visible(self) -> list[Any]:
        return self.proxy.visible_records()

    def focus_search(self) -> None:
        self.box.setFocus()
        self.box.selectAll()

    def rows_as_text(self, records: Sequence[Any]) -> list[list[str]]:
        return [[self.model.display(r, c) for c in range(len(self.model.columns))] for r in records]

    def headers(self) -> list[str]:
        return [c.title for c in self.model.columns]

    def copy(self) -> None:
        lines = ["\t".join(row) for row in self.rows_as_text(self.selected())]
        QGuiApplication.clipboard().setText("\n".join(lines))

    # -- filter and sort ---------------------------------------------------------------
    def _search(self) -> None:
        self.proxy.set_filter(self.box.text().strip(), self.regex.isChecked())
        self.box.setProperty("invalid", bool(self.proxy.error))
        self.box.setToolTip(self.proxy.error)
        self.box.style().unpolish(self.box)
        self.box.style().polish(self.box)
        self._counted()

    def set_search(self, text: str) -> None:
        self.box.setText(text)
        self._wait.stop()
        self._search()

    def filter_column(self, column: int, text: str) -> None:
        self.proxy.set_column_filter(column, text)
        self._counted()

    def clear_filters(self) -> None:
        self.proxy.by_column.clear()
        self.set_search("")

    def _counted(self) -> None:
        total, shown = len(self.model.records), self.proxy.rowCount()
        self.count.setText(f"{shown:,} / {total:,}" if shown != total else f"{total:,}")
        self.clear.setEnabled(bool(self.proxy.by_column or self.proxy.text))
        if self.stack.count() > 1:
            self.stack.setCurrentIndex(0 if total else 1)

    def _sort(self, column: int) -> None:
        """A click sorts by one column; Shift adds up to three keys."""
        old = dict(self.proxy.keys)
        up, down = Qt.SortOrder.AscendingOrder, Qt.SortOrder.DescendingOrder
        order = down if old.get(column) == up else up
        if QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier:
            keys = [(c, order if c == column else o) for c, o in self.proxy.keys]
            keys = (keys if column in old else [*keys, (column, order)])[-3:]
        else:
            keys = [(column, order)]
        self.view.horizontalHeader().setSortIndicatorShown(True)
        self.view.horizontalHeader().setSortIndicator(keys[0][0], keys[0][1])
        self.proxy.sort_keys(keys)

    # -- columns -----------------------------------------------------------------------
    def header_menu(self, column: int) -> QMenu:
        menu, header = QMenu(self), self.view.horizontalHeader()
        if column >= 0:
            menu.addAction(tr("Filter this column..."), lambda: self._ask_filter(column))
            menu.addAction(tr("Hide this column"), lambda: self.view.setColumnHidden(column, True))
            menu.addAction(tr("Freeze up to this column"),
                           lambda: self.view.freeze(header.visualIndex(column) + 1))
        if self.view.frozen_count:
            menu.addAction(tr("Unfreeze columns"), lambda: self.view.freeze(0))
        menu.addAction(tr("Reset layout"), self.reset_layout)
        menu.addSeparator()
        for index, col in enumerate(self.model.columns):
            if not col.title:
                continue
            action = menu.addAction(col.title)
            action.setCheckable(True)
            action.setChecked(not self.view.isColumnHidden(index))
            action.toggled.connect(lambda on, i=index: (self.view.setColumnHidden(i, not on), self._saver.start()))
        return menu

    def _choose_columns(self) -> None:
        self.header_menu(-1).exec(self.choose.mapToGlobal(self.choose.rect().bottomLeft()))

    def _ask_filter(self, column: int) -> None:
        text, ok = QInputDialog.getText(self, self.model.columns[column].title, tr("Contains:"),
                                        text=self.proxy.by_column.get(column, ""))
        if ok:
            self.filter_column(column, text.strip())

    def reset_layout(self) -> None:
        header = self.view.horizontalHeader()
        self.view.freeze(0)
        for index, col in enumerate(self.model.columns):
            header.moveSection(header.visualIndex(index), index)
            self.view.setColumnWidth(index, col.width)
            self.view.setColumnHidden(index, col.hidden)

    def _context(self, point) -> None:
        records = self.selected()
        menu = QMenu(self)
        if self.menu is not None and records:
            self.menu(menu, records)
            menu.addSeparator()
        if records:
            menu.addAction(tr("Copy"), self.copy)
            menu.exec(self.view.viewport().mapToGlobal(point))

    def _restyle(self) -> None:
        self.view.verticalHeader().setDefaultSectionSize(theme.metrics.row)
        if self.view.frozen_count:
            self.view.freeze(self.view.frozen_count)

    def sizeHint(self) -> QSize:
        return QSize(500, 240)


def framed(grid: QWidget) -> QWidget:
    """A grid with the usual margins, for use inside a tab."""
    holder = QWidget()
    layout = QVBoxLayout(holder)
    layout.setContentsMargins(0, SPACE, 0, 0)
    layout.addWidget(grid)
    return holder
