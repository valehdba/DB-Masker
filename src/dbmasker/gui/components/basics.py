"""Small building blocks used by every page."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from dbmasker.gui.design import icons
from dbmasker.gui.design.tokens import SPACE, TONES, theme, tone_of
from dbmasker.gui.i18n import tr


def label(text: str = "", name: str = "", wrap: bool = False, selectable: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)  # names and messages come from servers: never markup
    widget.setObjectName(name)
    widget.setWordWrap(wrap)
    if selectable:
        widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return widget


class PushButton(QPushButton):
    """A method of the widget is disconnected with it; a plain function would outlive the button."""

    def __init__(self, text: str, icon: str, token: str) -> None:
        super().__init__(f" {text}" if icon else text)
        self.icon_name, self.token = icon, token
        if icon:
            self.repaint_icon()
            theme.changed.connect(self.repaint_icon)
            self.setIconSize(QSize(16, 16))

    def repaint_icon(self) -> None:
        self.setIcon(icons.icon(self.icon_name, self.token))


def button(text: str, slot: Callable | None = None, style: str = "", tip: str = "", icon: str = "") -> QPushButton:
    widget = PushButton(text, icon, "on_accent" if style in ("primary", "danger") else "text")
    widget.setAccessibleName(text)
    if slot is not None:
        widget.clicked.connect(lambda _=False: slot())
    widget.setObjectName(style)
    widget.setToolTip(tip)
    return widget


def form_layout(stacked: bool = False) -> QFormLayout:
    """``stacked`` puts the labels above their fields, for narrow panes."""
    form = QFormLayout()
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    form.setVerticalSpacing(SPACE - 2 if stacked else SPACE)
    if stacked:
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
    return form


class ToolButton(QToolButton):
    """An icon with a tooltip that is also its accessible name."""

    def __init__(self, icon: str, tip: str, slot: Callable | None = None, checkable: bool = False) -> None:
        super().__init__()
        self.name = icon
        self.setObjectName("tool")
        self.setToolTip(tip)
        self.setAccessibleName(tip)
        self.setCheckable(checkable)
        self.setIconSize(QSize(18, 18))
        if slot is not None:
            self.clicked.connect(lambda _=False: slot())
        theme.changed.connect(self.repaint_icon)
        self.repaint_icon()

    def set_icon(self, name: str) -> None:
        self.name = name
        self.repaint_icon()

    def repaint_icon(self) -> None:
        self.setIcon(icons.icon(self.name))


class Panel(QFrame):
    """A titled surface. ``body`` takes the content, ``tools`` the actions."""

    def __init__(self, title: str = "", hint: str = "") -> None:
        super().__init__()
        self.setObjectName("panel")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(SPACE * 2, SPACE + 4, SPACE * 2, SPACE + 4)
        self.body.setSpacing(SPACE)
        self.tools = QHBoxLayout()
        self.title = label(title, "section")
        if title:
            self.tools.addWidget(self.title)
            self.tools.addStretch()
            self.body.addLayout(self.tools)
        if hint:
            self.body.addWidget(label(hint, "small", wrap=True))


class Card(QFrame):
    """Clickable with mouse and keyboard."""

    clicked = Signal()

    def __init__(self, clickable: bool = True) -> None:
        super().__init__()
        self.setObjectName("card")
        self.setProperty("clickable", clickable)
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Space):
            self.clicked.emit()
        else:
            super().keyPressEvent(event)

    def set_selected(self, value: bool) -> None:
        self.setProperty("selected", value)
        self.style().unpolish(self)
        self.style().polish(self)


class KpiCard(Card):
    def __init__(self, title: str, icon: str) -> None:
        super().__init__()
        self.icon_name, self.tone = icon, "accent"
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(2)
        top = QHBoxLayout()
        self.caption = label(title, "small")
        self.picture = QLabel()
        top.addWidget(self.caption, 1)
        top.addWidget(self.picture)
        self.value = label("–", "kpi")
        self.note = label("", "small")
        layout.addLayout(top)
        layout.addWidget(self.value)
        layout.addWidget(self.note)
        self.setMinimumWidth(130)
        self.setAccessibleName(title)
        theme.changed.connect(self._paint)
        self._paint()

    def set(self, value: str, note: str = "", tone: str = "accent") -> None:
        self.value.setText(value)
        self.note.setText(note)
        self.note.setToolTip(note)
        self.setAccessibleDescription(f"{value} {note}")
        self.tone = tone
        self._paint()

    def _paint(self) -> None:
        self.picture.setPixmap(icons.pixmap(self.icon_name, self.tone, 18, 2.0))


class Badge(QWidget):
    """Icon, color and text for a state. The text alone is enough to read it."""

    def __init__(self, state: str = "", tone: str = "", text: str = "") -> None:
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 3, 10, 3)
        row.setSpacing(5)
        self.picture, self.text = QLabel(), label()
        row.addWidget(self.picture)
        row.addWidget(self.text)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.setObjectName("badge")
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        theme.changed.connect(self._paint)
        self.set(state, tone, text)

    def set(self, state: str, tone: str = "", text: str = "") -> None:
        self.state, self.tone = state, tone or tone_of(state)
        self.text.setText(text or tr(state))
        self.setAccessibleName(text or state)
        self._paint()

    def _paint(self) -> None:
        token, name = TONES[self.tone]
        color = theme.color(token)
        self.picture.setPixmap(icons.pixmap(name, color, 14, 2.0))
        self.setStyleSheet(f"QWidget#badge {{ border: 1px solid {color}; border-radius: 6px; }}")
        self.text.setStyleSheet(f"color: {color}; font-weight: 600; font-size: 12px;")


class EmptyState(QWidget):
    def __init__(self, icon: str, title: str, text: str, action: QPushButton | None = None) -> None:
        super().__init__()
        self.icon_name = icon
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.picture = QLabel()
        self.picture.setAlignment(Qt.AlignmentFlag.AlignCenter)
        heading, body = label(title, "section"), label(text, "muted", wrap=True)
        for widget in (heading, body):
            widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
        body.setMinimumWidth(320)
        layout.addWidget(self.picture)
        layout.addWidget(heading)
        layout.addWidget(body)
        if action is not None:
            layout.addWidget(action, 0, Qt.AlignmentFlag.AlignCenter)
        theme.changed.connect(self._paint)
        self._paint()

    def _paint(self) -> None:
        self.picture.setPixmap(icons.pixmap(self.icon_name, "muted", 36, 2.0))


def splitter(*widgets: QWidget, sizes: tuple[int, ...] = (), vertical: bool = False, name: str = "") -> QSplitter:
    """Resizable panes; the sizes come back at the next start."""
    from dbmasker.gui.services.preferences import preferences

    pane = QSplitter(Qt.Orientation.Vertical if vertical else Qt.Orientation.Horizontal)
    pane.setHandleWidth(SPACE)
    for widget in widgets:
        pane.addWidget(widget)
    pane.setChildrenCollapsible(False)
    if sizes:
        pane.setSizes(list(sizes))
        for index, size in enumerate(sizes):
            pane.setStretchFactor(index, 1 if size == max(sizes) else 0)
    if name:
        saved = preferences().layout(f"split-{name}")
        if saved:
            pane.restoreState(saved)
        pane.splitterMoved.connect(lambda *_: preferences().save_layout(f"split-{name}", pane.saveState()))
    return pane


class ColumnArea(QScrollArea):
    """Scrolls up and down only: it is never narrower than its content."""

    def __init__(self) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

    def minimumSizeHint(self) -> QSize:
        inner = self.widget().minimumSizeHint().width() if self.widget() else 0
        return QSize(inner + self.verticalScrollBar().sizeHint().width() + 2, 60)


def scrolled(content: QWidget | QLayout) -> QScrollArea:
    """Small screens scroll instead of cutting controls off."""
    area = ColumnArea()
    if isinstance(content, QLayout):
        holder = QWidget()
        holder.setLayout(content)
        content = holder
    for combo in content.findChildren(QComboBox):  # a long entry must not widen the pane
        narrow(combo)
    area.setWidget(content)
    return area


def narrow(combo: QComboBox) -> QComboBox:
    combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    combo.setMinimumContentsLength(10)
    return combo


def clear_layout(layout: QLayout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().hide()
            item.widget().deleteLater()
        elif item.layout():
            clear_layout(item.layout())
