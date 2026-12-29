"""Browse schemas and tables. Only metadata is read, and only for what is opened."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractItemModel, QModelIndex, QPersistentModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QMenu,
    QTabWidget,
    QTreeView,
)

from dbmasker.db import create_adapter
from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Panel, button, label, splitter
from dbmasker.gui.components.grid import DataGrid, framed
from dbmasker.gui.design import icons
from dbmasker.gui.design.tokens import tone_of
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.gui.pages.preview import PREVIEW_LIMIT, TablePreviewDialog
from dbmasker.masking.methods import suggest_rule
from dbmasker.models import MaskRule, Table
from dbmasker.reports import category_label

ICONS = {"schema": "folder-tree", "group": "layers", "table": "table", "view": "eye", "column": "columns-3"}


class Node:
    __slots__ = ("kind", "text", "data", "parent", "children", "note", "load")

    def __init__(self, kind: str, text: str, data: Any = None, parent: Node | None = None, note: str = "",
                 load: bool = False) -> None:
        self.kind, self.text, self.data, self.parent, self.note, self.load = kind, text, data, parent, note, load
        self.children: list[Node] = []
        if parent is not None:
            parent.children.append(self)

    def row(self) -> int:
        return self.parent.children.index(self) if self.parent else 0


class TreeModel(QAbstractItemModel):
    """Children of a table are created when it is opened for the first time."""

    def __init__(self) -> None:
        super().__init__()
        self.root = Node("root", "")

    def set_root(self, root: Node) -> None:
        self.beginResetModel()
        self.root = root
        self.endResetModel()

    def node(self, index: QModelIndex | QPersistentModelIndex) -> Node:
        return index.internalPointer() if index.isValid() else self.root

    def index(self, row: int, column: int, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> QModelIndex:
        node = self.node(parent)
        return self.createIndex(row, column, node.children[row]) if 0 <= row < len(node.children) else QModelIndex()

    def parent(self, index: QModelIndex | QPersistentModelIndex = QModelIndex()) -> QModelIndex:  # type: ignore[override]
        up = self.node(index).parent if index.isValid() else None
        return QModelIndex() if up is None or up is self.root else self.createIndex(up.row(), 0, up)

    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:
        return len(self.node(parent).children)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:
        return 2

    def hasChildren(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> bool:
        node = self.node(parent)
        return bool(node.children) or node.load

    def canFetchMore(self, parent: QModelIndex | QPersistentModelIndex) -> bool:
        return self.node(parent).load

    def fetchMore(self, parent: QModelIndex | QPersistentModelIndex) -> None:
        node = self.node(parent)
        table: Table = node.data
        node.load = False
        primary = {c for k in table.unique_keys if k.primary for c in k.columns}
        foreign = {c for k in table.foreign_keys for c in k.columns}
        self.beginInsertRows(QModelIndex(parent), 0, max(0, len(table.columns) - 1))
        for column in table.columns:
            marks = [m for m, on in (("PK", column.name in primary), ("FK", column.name in foreign),
                                     ("NOT NULL", not column.nullable)) if on]
            Node("column", column.name, (table, column), node, " ".join([column.data_type, *marks]))
        self.endInsertRows()

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role == Qt.ItemDataRole.DisplayRole:
            return (tr("Object"), tr("Details"))[section]
        return None

    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        node = self.node(index)
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return node.note if index.column() else node.text
        if role == Qt.ItemDataRole.DecorationRole and index.column() == 0:
            return icons.icon(ICONS.get(node.kind, "table"), "muted" if node.kind == "column" else "accent")
        return None


def size_text(size: int | None) -> str:
    if size is None:
        return tr("unknown")
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:,.0f} {unit}"
        value /= 1024
    return f"{value:,.1f} TB"


class ExplorerPage(Page):
    def __init__(self, state: AppState, go) -> None:
        super().__init__(state, tr("Database Explorer"), tr("Structure and statistics. Rows are read only when you ask "
                                                            "for a preview."))
        self.go = go
        self.facts: dict[tuple[str, str], tuple[int | None, str]] = {}
        self.table: Table | None = None
        self.refresh_button = button(tr("Refresh"), self.reload, icon="refresh-cw")
        self.scan_button = button(tr("Scan selected"), self.scan_selected, icon="scan-search")
        self.add_button = button(tr("Add columns to plan"), self.add_selected, "primary", icon="plus")
        for widget in (self.refresh_button, self.scan_button, self.add_button):
            self.actions.addWidget(widget)
        left = Panel()
        row = QHBoxLayout()
        self.find = QLineEdit()
        self.find.setPlaceholderText(tr("Search tables"))
        self.find.setClearButtonEnabled(True)
        self.schema = QComboBox()
        self.schema.setMinimumWidth(120)
        row.addWidget(self.find, 1)
        row.addWidget(self.schema)
        left.body.addLayout(row)
        self.model = TreeModel()
        self.proxy = QSortFilterProxyModel()
        self.proxy.setSourceModel(self.model)
        self.proxy.setRecursiveFilteringEnabled(True)
        self.proxy.setAutoAcceptChildRows(True)
        self.proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.find.textChanged.connect(self.proxy.setFilterFixedString)
        self.tree = QTreeView()
        self.tree.setModel(self.proxy)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setUniformRowHeights(True)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.setColumnWidth(0, 215)
        self.tree.selectionModel().currentChanged.connect(lambda i, _: self._show(i))
        self.schema.currentIndexChanged.connect(lambda _: self._build())
        left.body.addWidget(self.tree, 1)
        self.status = label("", "small")
        left.body.addWidget(self.status)

        right = Panel()
        self.title = label(tr("Select a table"), "section", selectable=True)
        self.meta = label("", "muted", wrap=True)
        right.body.addWidget(self.title)
        right.body.addWidget(self.meta)
        self.tabs = QTabWidget()
        self.columns = DataGrid([
            Col(tr("Column"), lambda r: r["name"], 170), Col(tr("Type"), lambda r: r["type"], 140),
            Col(tr("Keys"), lambda r: r["keys"], 90), Col(tr("Nullable"), lambda r: r["null"], 80),
            Col(tr("Finding"), lambda r: r["finding"], 180, tone=lambda r: r["tone"]),
            Col(tr("Scan status"), lambda r: r["scan"], 130, lambda r: tr(r["scan"]), tone=lambda r: tone_of(r["scan"])),
            Col(tr("Comment"), lambda r: r["comment"], 200),
        ], "explorer-columns")
        self.objects = DataGrid([Col(tr("Kind"), lambda x: x[0], 130), Col(tr("Object"), lambda x: x[1], 520)],
                                "explorer-objects", searchable=False)
        self.tabs.addTab(framed(self.columns), tr("Columns"))
        self.tabs.addTab(framed(self.objects), tr("Keys, indexes, partitions, triggers"))
        right.body.addWidget(self.tabs, 1)
        self.layout_.addWidget(splitter(left, right, sizes=(420, 720), name="explorer"), 1)
        self.views: list[tuple[str, str, str]] = []
        state.connection_changed.connect(self.clear)
        state.scan_changed.connect(self._build)
        self.clear()

    def shown(self) -> None:
        if self.state.connected and not self.loaded and not self.state.busy:
            self.reload()

    def search(self) -> None:
        self.find.setFocus()

    def clear(self) -> None:
        self.loaded, self.views, self.facts, self.table = False, [], {}, None
        self.model.set_root(Node("root", ""))
        self.columns.set_records([])
        self.objects.set_records([])
        self.title.setText(tr("Select a table"))
        self.meta.setText("")
        self.status.setText("" if self.state.connected else tr("Connect to a database first."))
        for widget in (self.refresh_button, self.scan_button, self.add_button):
            widget.setEnabled(self.state.connected)

    def reload(self) -> None:
        state, config = self.state, self.state.config
        if config is None or state.busy:
            return
        self.status.setText(tr("Reading metadata..."))

        def task(_):
            with create_adapter(config) as adapter:
                tables = adapter.list_tables()
                facts, views = {}, []
                try:
                    facts = adapter.table_facts()
                    views = adapter.views()
                finally:
                    adapter.rollback()
                return tables, facts, views

        def done(value) -> None:
            tables, self.facts, self.views = value
            state.tables = {(t.schema, t.name): t for t in tables}
            state.tables_changed.emit()
            self.loaded = True
            names = sorted({t.schema for t in tables})
            self.schema.blockSignals(True)
            self.schema.clear()
            self.schema.addItem(tr("All schemas"), "")
            for name in names:
                self.schema.addItem(name, name)
            self.schema.blockSignals(False)
            self._build()
            self.status.setText(tr("{t} tables, {v} views", t=f"{len(tables):,}", v=len(self.views)))

        state.run(task, done, self.status.setText)

    def _build(self) -> None:
        if not self.loaded:
            return
        only, root = self.schema.currentData(), Node("root", "")
        found: dict[tuple[str, str], int] = {}
        for f in self.state.scan.findings if self.state.scan else ():
            found[(f.schema, f.table)] = found.get((f.schema, f.table), 0) + 1
        schemas: dict[str, tuple[Node, dict[str, Node]]] = {}

        def group(schema: str, name: str) -> Node:
            if schema not in schemas:
                schemas[schema] = (Node("schema", schema, None, root), {})
            node, groups = schemas[schema]
            if name not in groups:
                groups[name] = Node("group", name, None, node)
            return groups[name]

        for (schema, name), table in sorted(self.state.tables.items()):
            if not only or schema == only:
                count = found.get((schema, name), 0)
                note = tr("~{n} rows", n=f"{table.row_estimate:,}") + (
                    "  •  " + tr("{n} sensitive", n=count) if count else "")
                Node("table", name, table, group(schema, tr("Tables")), note, load=True)
        for schema, name, kind in self.views:
            if not only or schema == only:
                Node("view", name, (schema, name), group(schema, tr("Views") if kind == "view"
                                                         else tr("Materialized views")))
        self.model.set_root(root)
        self.tree.expandToDepth(1 if len(self.state.tables) <= 300 else 0)

    def _node(self, index: QModelIndex) -> Node:
        return self.model.node(self.proxy.mapToSource(index))

    def _show(self, index: QModelIndex) -> None:
        node = self._node(index)
        table = node.data[0] if node.kind == "column" else node.data if node.kind == "table" else None
        if table is None or table is self.table:
            return
        self.table = table
        self.title.setText(table.full_name)
        size, seen = self.facts.get((table.schema, table.name), (None, ""))
        state = self.state
        findings = {f.column: f for f in state.scan.findings
                    if (f.schema, f.table) == (table.schema, table.name)} if state.scan else {}
        entry = next((t for t in state.scan.manifest.tables if (t.schema, t.table) == (table.schema, table.name)),
                     None) if state.scan else None
        states = {c.name: c.status for c in entry.columns} if entry else {}
        self.meta.setText("   ".join([
            tr("Rows: ~{n} (estimate)", n=f"{table.row_estimate:,}"), tr("Size: {x}", x=size_text(size)),
            tr("Columns: {n}", n=len(table.columns)), tr("Sensitive: {n}", n=len(findings)),
            tr("Statistics: {x}", x=seen or tr("unknown")),
            tr("Last scan: {x}", x=tr(entry.status) if entry else tr("not scanned"))]))
        primary = {c for k in table.unique_keys if k.primary for c in k.columns}
        foreign = {c for k in table.foreign_keys for c in k.columns}
        self.columns.set_records([{
            "name": c.name, "type": c.data_type, "comment": c.comment, "null": tr("yes") if c.nullable else tr("no"),
            "keys": " ".join(m for m, on in (("PK", c.name in primary), ("FK", c.name in foreign)) if on),
            "finding": category_label(findings[c.name].category) if c.name in findings else "",
            "tone": {"critical": "critical", "high": "high", "normal": "medium"}.get(
                findings[c.name].sensitivity, "low") if c.name in findings else "idle",
            "scan": states.get(c.name, "")} for c in table.columns])
        rows = [(tr("Primary key") if k.primary else tr("Unique key"), f"{k.name}: {', '.join(k.columns)}")
                for k in table.unique_keys]
        rows += [(tr("Foreign key"), f"{k.name}: {', '.join(k.columns)} → {k.ref_schema}.{k.ref_table}"
                                     f" ({', '.join(k.ref_columns)})") for k in table.foreign_keys]
        self.objects.set_records(rows)
        self._details(table, rows)

    def _details(self, table: Table, rows: list) -> None:
        config = self.state.config
        if config is None or self.state.busy:
            return

        def task(_):
            with create_adapter(config) as adapter:
                return adapter.table_objects(table)

        def done(found: dict[str, list[str]]) -> None:
            if self.table is table:
                kinds = {"indexes": tr("Index"), "partitions": tr("Partition"), "triggers": tr("Trigger")}
                self.objects.set_records([*rows, *((kinds[k], x) for k, items in found.items() for x in items)])

        self.state.run(task, done, lambda text: self.objects.set_records([*rows, (tr("Not readable"), text)]))

    # -- actions -----------------------------------------------------------------------
    def selection(self) -> list[Node]:
        return [self._node(i) for i in self.tree.selectionModel().selectedRows(0)]

    def scan_selected(self) -> None:
        names = {f"{t.schema}.{t.name}" for n in self.selection()
                 for t in ([n.data] if n.kind == "table" else [n.data[0]] if n.kind == "column" else [])}
        schemas = [n.text for n in self.selection() if n.kind == "schema"]
        names |= {t.full_name for t in self.state.tables.values() if t.schema in schemas}
        if names:
            self.go("scan", sorted(names))
        else:
            self.status.setText(tr("Select tables, columns or a schema first."))

    def add_selected(self) -> None:
        known = {(f.schema, f.table, f.column): f for f in self.state.scan.findings} if self.state.scan else {}
        items = []
        for node in self.selection():
            if node.kind == "column" and not node.data[1].generated:
                table, column = node.data
                finding = known.get((table.schema, table.name, column.name))
                rule = suggest_rule(column, finding.category, finding.params) if finding and finding.category else (
                    MaskRule(column.name, "format_preserving" if column.kind in ("string", "int", "decimal")
                             else "nullify", {}, "custom"))
                items.append((table.schema, table.name, rule))
        if items:
            self.state.add_rules(items)
            self.state.notify(tr("{n} columns added to the plan", n=len(items)), "ok", "plans")
        else:
            self.status.setText(tr("Open a table and select columns first."))

    def _menu(self, point) -> None:
        nodes = self.selection()
        if not nodes:
            return
        menu, node = QMenu(self), nodes[0]
        if node.kind == "table":
            menu.addAction(tr("Preview data (first {n} rows)", n=PREVIEW_LIMIT),
                           lambda: TablePreviewDialog(self, self.state, node.data).open())
        menu.addAction(tr("Scan selected"), self.scan_selected)
        menu.addAction(tr("Add columns to plan"), self.add_selected)
        menu.addAction(tr("Copy name"), lambda: QGuiApplication.clipboard().setText("\n".join(
            n.data.full_name if n.kind == "table" else f"{n.data[0].full_name}.{n.text}" if n.kind == "column"
            else n.text for n in nodes)))
        menu.exec(self.tree.viewport().mapToGlobal(point))
