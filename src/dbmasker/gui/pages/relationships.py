"""Tables and how their columns belong together. A suggestion is never applied without a click."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QImage, QPainter, QPainterPath, QPen
from PySide6.QtSvg import QSvgGenerator
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLineEdit,
)

from dbmasker.gui.common import AppState, Page
from dbmasker.gui.components.basics import Panel, ToolButton, button, label, splitter
from dbmasker.gui.components.grid import DataGrid
from dbmasker.gui.design.tokens import theme
from dbmasker.gui.i18n import tr
from dbmasker.gui.models.records import Col
from dbmasker.masking.methods import METHODS
from dbmasker.models import MaskRule
from dbmasker.reports import category_label

MAX_TABLES = 150
Node = tuple[str, str]
STYLES = {"fk": ("accent", Qt.PenStyle.SolidLine), "suggested": ("warning", Qt.PenStyle.DashLine),
          "approved": ("success", Qt.PenStyle.SolidLine)}


@dataclass(frozen=True)
class Link:
    kind: str  # fk | suggested | approved
    child: Node
    child_columns: tuple[str, ...]
    parent: Node
    parent_columns: tuple[str, ...]
    domain: str = ""

    @property
    def text(self) -> str:
        return (f"{'.'.join(self.child)}.{', '.join(self.child_columns)} → "
                f"{'.'.join(self.parent)}.{', '.join(self.parent_columns)}")


def find_links(state: AppState) -> list[Link]:
    links = [Link("fk", (t.schema, t.name), tuple(k.columns), (k.ref_schema, k.ref_table), tuple(k.ref_columns))
             for t in state.tables.values() for k in t.foreign_keys]
    joined = {(link.child, c) for link in links for c in link.child_columns}
    joined |= {(link.parent, c) for link in links for c in link.parent_columns}
    planned = state.planned()
    domains: dict[str, list[tuple[Node, str]]] = {}
    for (schema, table, column), rule in planned.items():
        group = str(rule.params.get("group") or "")
        if group:
            domains.setdefault(group, []).append(((schema, table), column))
    approved = set()
    for domain, members in domains.items():
        first, *rest = sorted(members)
        for node, column in rest:
            links.append(Link("approved", node, (column,), first[0], (first[1],), domain))
        approved |= {(n, c) for n, c in members}
    # same category in several tables without a foreign key: worth a look, no more
    by_category: dict[str, list[tuple[Node, str]]] = {}
    for f in state.scan.findings if state.scan else ():
        item = ((f.schema, f.table), f.column)
        if f.category in ("phone", "customer_key", "imsi", "iccid", "national_id", "email", "imei", "eid", "iban",
                          "credit_card", "bank_account") and item not in approved and item not in joined:
            by_category.setdefault(f.category, []).append(item)
    for category, members in by_category.items():
        first, *rest = sorted(members)
        links += [Link("suggested", n, (c,), first[0], (first[1],), category) for n, c in rest if n != first[0]]
    return links


class TableItem(QGraphicsItem):
    WIDTH = 210

    def __init__(self, node: Node, columns: list[str], sensitive: int) -> None:
        super().__init__()
        self.node, self.columns, self.sensitive = node, columns[:6], sensitive
        self.edges: list[EdgeItem] = []
        self.lit = False
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges)
        self.setToolTip(".".join(node))

    def boundingRect(self) -> QRectF:
        return QRectF(0, 0, self.WIDTH, 34 + 18 * len(self.columns))

    def paint(self, painter: QPainter, option, widget=None) -> None:
        c = theme.colors
        area = self.boundingRect().adjusted(1, 1, -1, -1)
        strong = self.isSelected() or self.lit
        painter.setPen(QPen(QColor(c.accent if strong else c.border), 2 if strong else 1))
        painter.setBrush(QColor(c.surface))
        painter.drawRoundedRect(area, 6, 6)
        painter.setPen(QColor(c.text))
        metrics = painter.fontMetrics()
        room = self.WIDTH - (54 if self.sensitive else 20)
        painter.drawText(QRectF(10, 5, room, 22), Qt.AlignmentFlag.AlignVCenter,
                         metrics.elidedText(".".join(self.node), Qt.TextElideMode.ElideMiddle, room))
        if self.sensitive:
            painter.setPen(QColor(c.warning))
            painter.drawText(QRectF(self.WIDTH - 46, 5, 36, 22), int(Qt.AlignmentFlag.AlignVCenter
                                                                     | Qt.AlignmentFlag.AlignRight), str(self.sensitive))
        painter.setPen(QColor(c.muted))
        for number, column in enumerate(self.columns):
            painter.drawText(QRectF(10, 29 + 18 * number, self.WIDTH - 20, 18), Qt.AlignmentFlag.AlignVCenter,
                             metrics.elidedText(column, Qt.TextElideMode.ElideRight, self.WIDTH - 20))

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for edge in self.edges:
                edge.place()
        return super().itemChange(change, value)


class EdgeItem(QGraphicsPathItem):
    def __init__(self, link: Link, child: TableItem, parent: TableItem) -> None:
        super().__init__()
        self.link, self.child_item, self.parent_item = link, child, parent
        self.setZValue(-1)
        self.setToolTip(link.text)
        child.edges.append(self)
        parent.edges.append(self)
        self.repaint_pen()
        self.place()

    def repaint_pen(self, strong: bool = False) -> None:
        token, style = STYLES[self.link.kind]
        self.setPen(QPen(QColor(theme.color(token)), 3 if strong else 1.6, style))

    def place(self) -> None:
        a, b = self.child_item.sceneBoundingRect(), self.parent_item.sceneBoundingRect()
        right = a.center().x() < b.center().x()
        start = QPointF(a.right() if right else a.left(), a.center().y())
        end = QPointF(b.left() if right else b.right(), b.center().y())
        if abs(a.center().x() - b.center().x()) < TableItem.WIDTH / 2:  # same column: go around
            start, end = QPointF(a.right(), a.center().y()), QPointF(b.right(), b.center().y())
            path = QPainterPath(start)
            path.cubicTo(start + QPointF(60, 0), end + QPointF(60, 0), end)
        else:
            bend = QPointF((end.x() - start.x()) / 2, 0)
            path = QPainterPath(start)
            path.cubicTo(start + bend, end - bend, end)
        self.setPath(path)


class DiagramView(QGraphicsView):
    def __init__(self) -> None:
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)

    def wheelEvent(self, event) -> None:
        self.zoom(1.15 if event.angleDelta().y() > 0 else 1 / 1.15)

    def zoom(self, factor: float) -> None:
        if 0.08 < self.transform().m11() * factor < 6:
            self.scale(factor, factor)

    def fit(self) -> None:
        area = self.scene().itemsBoundingRect().adjusted(-30, -30, 30, 30)
        self.setSceneRect(area)
        self.fitInView(area, Qt.AspectRatioMode.KeepAspectRatio)
        if self.transform().m11() > 1.2:
            self.resetTransform()


class RelationshipsPage(Page):
    def __init__(self, state: AppState) -> None:
        super().__init__(state, tr("Relationships"), tr("Foreign keys are masked together when the job allows it. Other "
                                                        "columns that belong together need one mapping domain."))
        self.links: list[Link] = []
        self.items: dict[Node, TableItem] = {}
        self.stale = True
        self.view = DiagramView()
        diagram = Panel()
        bar = QHBoxLayout()
        self.find = QLineEdit()
        self.find.setPlaceholderText(tr("Find a table"))
        self.find.setClearButtonEnabled(True)
        self.find.textChanged.connect(self._find)
        self.show_suggested = QCheckBox(tr("Suggestions"))
        self.show_suggested.setChecked(True)
        self.show_suggested.toggled.connect(lambda _: self.refresh())
        bar.addWidget(self.find, 1)
        bar.addWidget(self.show_suggested)
        for icon, tip, slot in (("zoom-in", tr("Zoom in"), lambda: self.view.zoom(1.25)),
                                ("zoom-out", tr("Zoom out"), lambda: self.view.zoom(0.8)),
                                ("maximize", tr("Fit to window"), self.view.fit),
                                ("image", tr("Export as PNG or SVG"), self.export)):
            bar.addWidget(ToolButton(icon, tip, slot))
        diagram.body.addLayout(bar)
        diagram.body.addWidget(self.view, 1)
        self.note = label("", "small", wrap=True)
        diagram.body.addWidget(self.note)
        side = Panel(tr("Links"))
        self.grid = DataGrid([
            Col(tr("Kind"), lambda x: x.kind, 120, lambda x: {
                "fk": tr("Foreign key"), "suggested": tr("Suggested"), "approved": tr("Approved")}[x.kind],
                tone=lambda x: {"fk": "low", "suggested": "warn", "approved": "ok"}[x.kind]),
            Col(tr("Domain"), lambda x: x.domain, 120, lambda x: category_label(x.domain)),
            Col(tr("Columns"), lambda x: x.text, 420),
        ], "links", empty=("workflow", tr("No links known"), tr("Open the explorer or scan the database first.")))
        self.grid.picked.connect(self._highlight)
        side.body.addWidget(self.grid, 1)
        self.approve_button = button(tr("Approve as one mapping domain"), self.approve, "primary", icon="link")
        self.remove_button = button(tr("Remove approval"), self.remove, icon="x")
        side.body.addWidget(self.approve_button)
        side.body.addWidget(self.remove_button)
        self.layout_.addWidget(splitter(diagram, side, sizes=(780, 400), name="relations"), 1)
        for signal in (state.tables_changed, state.scan_changed, state.plan_changed):
            signal.connect(self._outdated)
        theme.changed.connect(self._outdated)
        self._highlight(None)

    def _outdated(self) -> None:
        self.stale = True
        if self.isVisible():
            self.refresh()

    def shown(self) -> None:
        if self.stale:
            self.refresh()

    def search(self) -> None:
        self.find.setFocus()

    def refresh(self) -> None:
        self.stale = False
        self.links = [x for x in find_links(self.state) if x.kind != "suggested" or self.show_suggested.isChecked()]
        self.grid.set_records(self.links)
        scene = self.view.scene()
        scene.clear()
        self.items = {}
        nodes = sorted({n for x in self.links for n in (x.child, x.parent)})
        shown = set(nodes[:MAX_TABLES])
        self.note.setText(tr("Showing {n} of {t} linked tables.", n=len(shown), t=len(nodes)) + "  " + tr(
            "Solid blue: foreign key. Dashed: suggestion. Green: approved domain."))
        sensitive: dict[Node, int] = {}
        for f in self.state.scan.findings if self.state.scan else ():
            sensitive[(f.schema, f.table)] = sensitive.get((f.schema, f.table), 0) + 1
        columns: dict[Node, list[str]] = {}
        for x in self.links:
            for node, names in ((x.child, x.child_columns), (x.parent, x.parent_columns)):
                columns.setdefault(node, []).extend(c for c in names if c not in columns.get(node, []))
        for node, place in _layout(shown, self.links, {n: 34 + 18 * min(6, len(c)) for n, c in columns.items()}).items():
            item = self.items[node] = TableItem(node, columns.get(node, []), sensitive.get(node, 0))
            item.setPos(place)
            scene.addItem(item)
        for x in self.links:
            if x.child in self.items and x.parent in self.items and x.child != x.parent:
                scene.addItem(EdgeItem(x, self.items[x.child], self.items[x.parent]))
        self.view.fit()

    def _find(self, text: str) -> None:
        needle = text.strip().casefold()
        for node, item in self.items.items():
            item.lit = bool(needle) and needle in ".".join(node).casefold()
            item.update()
        hit = next((i for i in self.items.values() if i.lit), None)
        if hit is not None:
            self.view.centerOn(hit)

    def _highlight(self, link: Link | None) -> None:
        self.approve_button.setEnabled(link is not None and link.kind == "suggested")
        self.remove_button.setEnabled(link is not None and link.kind == "approved")
        for item in self.items.values():
            item.lit = link is not None and item.node in (link.child, link.parent)
            item.update()
            for edge in item.edges:
                edge.repaint_pen(edge.link is link)
        if link is not None and link.child in self.items:
            self.view.centerOn(self.items[link.child])

    def _members(self, link: Link) -> list[tuple[Node, str]]:
        return [(link.child, link.child_columns[0]), (link.parent, link.parent_columns[0])]

    def approve(self) -> None:
        links = [x for x in self.grid.selected() if x.kind == "suggested"]
        planned, items = self.state.planned(), []
        for link in links:
            found = [planned.get((*node, column)) for node, column in self._members(link)]
            if None in found:
                self.state.notify(tr("Add both columns to the plan first"), "warn", "plans")
                continue
            parent = found[1]
            if not METHODS[parent.method].unique_safe:
                self.state.notify(tr("The method of the first column does not keep values distinct"), "warn", "plans")
                continue
            for (node, column), rule in zip(self._members(link), found, strict=True):
                items.append((*node, MaskRule(column, parent.method, {**parent.params, "group": link.domain},
                                              rule.category)))
        if items:
            self.state.add_rules(items)

    def remove(self) -> None:
        planned, items = self.state.planned(), []
        for link in [x for x in self.grid.selected() if x.kind == "approved"]:
            rule = planned.get((*link.child, link.child_columns[0]))
            if rule is not None:
                params = {k: v for k, v in rule.params.items() if k != "group"}
                items.append((*link.child, MaskRule(rule.column, rule.method, params, rule.category)))
        if items:
            self.state.add_rules(items)

    def export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, tr("Export"), "relationships.png", "PNG (*.png);;SVG (*.svg)")
        if path and not self.save_image(path):
            self.state.notify(tr("Export failed"), "fail")

    def save_image(self, path: str) -> bool:
        area = self.view.scene().itemsBoundingRect().adjusted(-20, -20, 20, 20)
        if path.lower().endswith(".svg"):
            target = QSvgGenerator()
            target.setFileName(path)
            target.setSize(area.size().toSize())
            target.setViewBox(QRectF(0, 0, area.width(), area.height()))
        else:
            scale = min(2.0, 8000 / max(area.width(), area.height(), 1))
            target = QImage((area.size() * scale).toSize(), QImage.Format.Format_ARGB32)
            target.fill(QColor(theme.color("background")))
        painter = QPainter(target)
        if not painter.isActive():
            return False
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.view.scene().render(painter, source=area)
        painter.end()
        return target.save(path) if isinstance(target, QImage) else True


def _layout(nodes: set[Node], links: list[Link], heights: dict[Node, int]) -> dict[Node, QPointF]:
    """Parents left of their children, long columns broken into several."""
    parents = {n: {x.parent for x in links if x.child == n and x.parent in nodes and x.parent != n} for n in nodes}
    level: dict[Node, int] = {}

    def depth(node: Node, path: frozenset[Node]) -> int:
        if node not in level:
            level[node] = 1 + max((depth(p, path | {node}) for p in parents[node] if p not in path), default=-1)
        return level[node]

    for node in sorted(nodes):
        depth(node, frozenset({node}))
    places: dict[Node, QPointF] = {}
    x = 0.0
    for number in sorted(set(level.values())):
        y = 0.0
        for node in sorted(n for n in nodes if level[n] == number):
            if y > 900:
                x, y = x + TableItem.WIDTH + 40, 0.0
            places[node] = QPointF(x, y)
            y += heights.get(node, 40) + 24
        x += TableItem.WIDTH + 110
    return places

