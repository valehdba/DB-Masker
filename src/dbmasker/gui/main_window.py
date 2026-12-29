"""The window around the pages: navigation, tool bar, status bar, command palette."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QStackedWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from dbmasker import __version__
from dbmasker.gui.common import AppState, ask
from dbmasker.gui.components.basics import Badge, ToolButton, label, scrolled
from dbmasker.gui.components.options import OptionsPanel
from dbmasker.gui.design import icons
from dbmasker.gui.design.tokens import ACCENTS, theme
from dbmasker.gui.i18n import LANGUAGES, install, tr
from dbmasker.gui.pages.about import AboutPage
from dbmasker.gui.pages.connections import ConnectionsPage
from dbmasker.gui.pages.dashboard import DashboardPage
from dbmasker.gui.pages.execution import ExecutionPage
from dbmasker.gui.pages.explorer import ExplorerPage
from dbmasker.gui.pages.jobs import ActiveJobsPage, HistoryPage
from dbmasker.gui.pages.lists import ListsPage
from dbmasker.gui.pages.logs import LogsPage
from dbmasker.gui.pages.plan import PlanPage
from dbmasker.gui.pages.policies import PoliciesPage
from dbmasker.gui.pages.relationships import RelationshipsPage
from dbmasker.gui.pages.reports import ReportsPage
from dbmasker.gui.pages.rules import RulesPage
from dbmasker.gui.pages.scan import ScanPage, duration
from dbmasker.gui.pages.settings import SettingsPage
from dbmasker.gui.pages.validation import ValidationPage
from dbmasker.gui.pages.verification import VerificationPage
from dbmasker.gui.services import profiles
from dbmasker.gui.services.jobs import JobController, ScanController
from dbmasker.gui.services.preferences import preferences
from dbmasker.gui.services.session import Notice
from dbmasker.gui.theme import apply_theme
from dbmasker.models import ENGINES

WIDE, NARROW = 226, 58


def navigation() -> list[tuple[str, list[tuple[str, str, str]]]]:
    """Group -> (page id, title, icon). Every entry is a working page."""
    return [
        (tr("OVERVIEW"), [("dashboard", tr("Dashboard"), "layout-dashboard")]),
        (tr("DISCOVERY"), [("connections", tr("Connections"), "plug"),
                           ("explorer", tr("Database Explorer"), "folder-tree"),
                           ("scan", tr("Sensitive Data Scan"), "scan-search"),
                           ("rules", tr("Classification Rules"), "tags"),
                           ("relationships", tr("Relationships"), "workflow")]),
        (tr("MASKING"), [("plans", tr("Masking Plans"), "clipboard-list"), ("policies", tr("Masking Policies"), "key-round"),
                         ("validation", tr("Preview & Validation"), "shield-check"),
                         ("execution", tr("Execution Center"), "play")]),
        (tr("MONITORING"), [("active", tr("Active Jobs"), "activity"), ("history", tr("Job History"), "history"),
                            ("verification", tr("Verification"), "badge-check"), ("reports", tr("Reports"), "file-text")]),
        (tr("ADMINISTRATION"), [("lists", tr("Sample Lists"), "list"), ("settings", tr("Settings"), "settings"),
                                ("logs", tr("Application Logs"), "scroll-text"), ("about", tr("About"), "info")]),
    ]


class Sidebar(QFrame):
    chosen = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("sidebar")
        self.buttons: dict[str, tuple[QToolButton, str, str]] = {}
        self.groups: list[tuple[QToolButton, list[QToolButton]]] = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(8, 8, 8, 8)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        for title, entries in navigation():
            head = QToolButton()
            head.setObjectName("group")
            head.setText(title)
            head.setCheckable(True)
            head.setChecked(True)
            head.setToolTip(tr("Show or hide this group"))
            head.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            layout.addWidget(head)
            members = []
            for page, text, icon in entries:
                item = QToolButton()
                item.setObjectName("nav")
                item.setCheckable(True)
                item.setIconSize(QSize(18, 18))
                item.setAccessibleName(text)
                item.setSizePolicy(item.sizePolicy().Policy.Expanding, item.sizePolicy().Policy.Fixed)
                item.clicked.connect(lambda _=False, p=page: self.chosen.emit(p))
                layout.addWidget(item)
                members.append(item)
                self.buttons[page] = (item, text, icon)
            head.toggled.connect(lambda on, m=members: [x.setVisible(on) for x in m])
            self.groups.append((head, members))
        layout.addStretch()
        area = scrolled(content)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(area, 1)
        self.fold = ToolButton("chevron-left", tr("Collapse navigation"), self.toggle)
        outer.addWidget(self.fold)
        theme.changed.connect(self.paint_icons)
        self.collapsed = preferences().get("sidebar_collapsed")
        self._arrange()

    def paint_icons(self) -> None:
        for item, _, icon in self.buttons.values():
            item.setIcon(icons.icon(icon, "accent" if item.isChecked() else "muted"))

    def toggle(self) -> None:
        self.collapsed = not self.collapsed
        preferences().set("sidebar_collapsed", self.collapsed)
        self._arrange()

    def _arrange(self) -> None:
        longest = max(self.fontMetrics().horizontalAdvance(text) for _, text, _ in self.buttons.values())
        self.setFixedWidth(NARROW if self.collapsed else min(max(WIDE, longest + 92), 300))
        self.fold.set_icon("chevron-right" if self.collapsed else "chevron-left")
        tip = tr("Expand navigation") if self.collapsed else tr("Collapse navigation")
        self.fold.setToolTip(tip)
        self.fold.setAccessibleName(tip)
        for head, members in self.groups:
            head.setVisible(not self.collapsed)
            for item in members:
                item.setVisible(self.collapsed or head.isChecked())
        for item, text, _ in self.buttons.values():
            item.setText("" if self.collapsed else "  " + text.replace("&", "&&"))
            item.setToolTip(text if self.collapsed else "")
            item.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly if self.collapsed
                                    else Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.paint_icons()

    def select(self, page: str) -> None:
        for name, (item, _, _) in self.buttons.items():
            item.setChecked(name == page)
        self.paint_icons()


class SearchBox(QLineEdit):
    """Looks like a field and opens the palette."""

    opened = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event) -> None:
        self.opened.emit()

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Space):
            self.opened.emit()
        else:
            super().keyPressEvent(event)


class InputWatcher(QObject):
    def __init__(self, seen: Callable[[], None], parent: QObject) -> None:
        super().__init__(parent)
        self.seen = seen

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if event.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress, QEvent.Type.Wheel):
            self.seen()
        return False


class PaletteBox(QLineEdit):
    """Arrow keys and Enter belong to the list below."""

    moved = Signal(int)
    entered = Signal()

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key.Key_Down, Qt.Key.Key_Up):
            self.moved.emit(1 if event.key() == Qt.Key.Key_Down else -1)
        elif event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.entered.emit()
        else:
            super().keyPressEvent(event)


class Palette(QDialog):
    """Ctrl+K: pages, commands, tables, columns, saved connections and plans."""

    LIMIT = 60

    def __init__(self, window: MainWindow) -> None:
        super().__init__(window)
        self.setWindowTitle(tr("Search and commands"))
        self.resize(640, 440)
        layout = QVBoxLayout(self)
        self.box = PaletteBox()
        self.box.setPlaceholderText(tr("Page, command, table, column, connection or plan"))
        self.box.textChanged.connect(lambda _: self._fill())
        self.box.moved.connect(self._move)
        self.box.entered.connect(self._run)
        self.list = QListWidget()
        self.list.itemActivated.connect(lambda _: self._run())
        self.list.itemClicked.connect(lambda _: self._run())
        layout.addWidget(self.box)
        layout.addWidget(self.list, 1)
        self.entries = window.commands()
        self._fill()

    def _move(self, step: int) -> None:
        self.list.setCurrentRow(max(0, min(self.list.count() - 1, self.list.currentRow() + step)))

    def _fill(self) -> None:
        words = self.box.text().casefold().split()
        self.list.clear()
        for kind, text, icon, call in self.entries:
            if all(w in f"{kind} {text}".casefold() for w in words):
                item = QListWidgetItem(icons.icon(icon, "muted"), f"{text}    {kind}")
                item.setData(Qt.ItemDataRole.UserRole, call)
                self.list.addItem(item)
                if self.list.count() >= self.LIMIT:
                    break
        self.list.setCurrentRow(0)

    def _run(self) -> None:
        item = self.list.currentItem()
        if item is not None:
            call = item.data(Qt.ItemDataRole.UserRole)
            self.accept()
            call()


class MainWindow(QMainWindow):
    def __init__(self, state: AppState | None = None, scans: ScanController | None = None,
                 jobs: JobController | None = None) -> None:
        super().__init__()
        self.setWindowTitle(f"DB Masker {__version__}")
        self.setWindowIcon(icons.app_icon())
        self.setMinimumSize(960, 600)
        self.resize(1440, 900)
        self.prefs = preferences()
        self.state = state or AppState()
        self.scans = scans or ScanController(self.state)
        self.jobs = jobs or JobController(self.state)
        self.keep_state = False  # True while the window is rebuilt for another language
        self._apply_theme()
        self._build_pages()

        self.sidebar = Sidebar()
        self.sidebar.chosen.connect(self.go)
        central, column = QWidget(), QVBoxLayout()
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        central.setLayout(column)
        column.addWidget(self._top_bar())
        row = QHBoxLayout()
        row.setSpacing(0)
        row.addWidget(self.sidebar)
        row.addWidget(self.stack, 1)
        column.addLayout(row, 1)
        self.setCentralWidget(central)
        self._status_bar()
        self._shortcuts()
        self.state.connection_changed.connect(self._connection)
        self.state.notified.connect(self._notified)
        self.state.busy_changed.connect(lambda _: self._activity())
        self.state.speed_changed.connect(self._speed)
        self.state.plan_changed.connect(self._title)
        self.prefs.changed.connect(self._preference)
        self.idle = QTimer(self)
        self.idle.setSingleShot(True)
        self.idle.timeout.connect(self._idle)
        self.watcher: InputWatcher | None = None
        self._watch()
        geometry = self.prefs.layout("window")
        if geometry:
            self.restoreGeometry(geometry)
        self._connection()
        start = self.prefs.get("start_page")
        self.go(start if start in self.pages else "dashboard")
        self.sidebar.buttons[start if start in self.pages else "dashboard"][0].setFocus()

    # -- construction ------------------------------------------------------------------
    def _build_pages(self) -> None:
        state, jobs = self.state, self.jobs
        self.options = OptionsPanel(state)
        connections = ConnectionsPage(state, self.go)
        self.validation_page = ValidationPage(state, jobs, self.options, self.go)
        self.execution_page = ExecutionPage(state, jobs, self.options, self.go)
        starts = [(p, t) for _, entries in navigation() for p, t, _ in entries if p not in ("about", "settings")]
        self.pages: dict[str, QWidget] = {
            "dashboard": DashboardPage(state, jobs, self.go), "connections": connections,
            "explorer": ExplorerPage(state, self.go), "scan": ScanPage(state, self.go, self.scans),
            "rules": RulesPage(state), "relationships": RelationshipsPage(state),
            "plans": PlanPage(state, jobs, self.go), "policies": PoliciesPage(state),
            "validation": self.validation_page, "execution": self.execution_page,
            "active": ActiveJobsPage(state, jobs, self.go), "history": HistoryPage(state, self.go),
            "verification": VerificationPage(state, self.go), "reports": ReportsPage(state, connections),
            "lists": ListsPage(), "settings": SettingsPage(state, starts), "logs": LogsPage(state),
            "about": AboutPage(state),
        }
        self.stack = QStackedWidget()
        for page in self.pages.values():
            self.stack.addWidget(page)

    def _top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("topbar")
        bar.setFixedHeight(54)
        row = QHBoxLayout(bar)
        row.setContentsMargins(12, 0, 12, 0)
        row.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(icons.app_icon().pixmap(28, 28))
        row.addWidget(logo)
        row.addWidget(label("DB Masker", "brand"))
        self.search_box = SearchBox()
        self.search_box.setPlaceholderText(tr("Search or run a command (Ctrl+K)"))
        self.search_box.setAccessibleName(tr("Search and commands"))
        self.search_box.opened.connect(self.palette_dialog)
        self.search_box.setMaximumWidth(360)
        row.addSpacing(16)
        row.addWidget(self.search_box, 2)
        row.addStretch(1)
        self.where = label("", "muted")
        self.where.setMinimumWidth(60)
        row.addWidget(self.where)
        self.environment = Badge("UNKNOWN")
        self.environment.setToolTip(tr("From the server's own identity and the list of registered databases, never from a "
                                       "name"))
        row.addWidget(self.environment)
        self.bell = ToolButton("bell", tr("Notifications"), self._show_notices)
        self.theme_button = ToolButton("sun", tr("Theme"), self._theme_menu)
        self.language_button = ToolButton("globe", tr("Language"), self._language_menu)
        for widget in (self.bell, self.language_button, self.theme_button, ToolButton("settings", tr("Settings (Ctrl+,)"),
                                                                lambda: self.go("settings"))):
            row.addWidget(widget)
        return bar

    def _status_bar(self) -> None:
        bar = self.statusBar()
        bar.setSizeGripEnabled(True)
        self.status = {key: label("") for key in ("connection", "user", "version", "job", "speed", "duration", "message")}
        for key in ("connection", "user", "version"):
            bar.addWidget(self.status[key])
        bar.addWidget(self.status["message"], 1)
        for key in ("job", "speed", "duration"):
            bar.addPermanentWidget(self.status[key])
        bar.addPermanentWidget(label(f"v{__version__}"))

    def _shortcuts(self) -> None:
        def key(sequence: str, slot: Callable) -> None:
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.activated.connect(slot)

        plan = self.pages["plans"]
        for sequence, slot in (
            ("Ctrl+K", self.palette_dialog), ("Ctrl+N", lambda: (self.go("connections"), self.pages["connections"].new())),
            ("Ctrl+O", lambda: (self.go("plans"), plan.open())), ("Ctrl+S", plan.save), ("Ctrl+Shift+S", plan.save_as),
            ("Ctrl+F", lambda: self.current().search()), ("Ctrl+E", lambda: self.current().export()),
            ("Ctrl+Z", self.state.undo), ("Ctrl+Y", self.state.redo), ("F5", self._refresh),
            ("F11", lambda: self.showNormal() if self.isFullScreen() else self.showFullScreen()),
            ("Esc", lambda: self.showNormal() if self.isFullScreen() else None), ("Ctrl+,", lambda: self.go("settings")),
        ):
            key(sequence, slot)
        # the five steps of the workflow keep their keys
        for number, page in enumerate(("connections", "scan", "plans", "execution", "lists"), 1):
            key(f"Ctrl+{number}", lambda p=page: self.go(p))

    # -- navigation --------------------------------------------------------------------
    def current(self) -> QWidget:
        return self.stack.currentWidget()

    def go(self, page: str, detail: object = None) -> None:
        widget = self.pages[page]
        self.stack.setCurrentWidget(widget)
        self.sidebar.select(page)
        if self.focusWidget() in [b for b, *_ in self.sidebar.buttons.values()]:
            self.sidebar.buttons[page][0].setFocus()
        if page in ("validation", "execution"):  # both show the same options
            areas = [self.validation_page.holder, self.execution_page.holder]
            here = areas[page == "execution"]
            if here.widget() is not self.options:
                for area in areas:  # an area deletes or keeps a pointer to its widget unless it is taken away
                    if area.widget() is self.options:
                        area.takeWidget()
                here.setWidget(self.options)
                here.updateGeometry()  # the pane follows the width of its new content
                self.options.show()
        widget.shown()
        if page == "scan" and isinstance(detail, list):
            widget.set_tables(detail)
        elif page == "verification" and detail:
            widget.open_job(str(detail))
        elif page == "reports" and detail:
            widget.open_kind(str(detail))

    def _refresh(self) -> None:
        page = self.current()
        reload = getattr(page, "reload", None)
        (reload or page.shown)()

    def commands(self) -> list[tuple[str, str, str, Callable]]:
        state, found = self.state, []
        for _, entries in navigation():
            found += [(tr("Page"), text, icon, lambda p=page: self.go(p)) for page, text, icon in entries]
        plan = self.pages["plans"]
        command = tr("Command")
        found += [
            (command, tr("Start scan"), "scan-search", lambda: (self.go("scan"), self.pages["scan"].start())),
            (command, tr("Validate"), "shield-check", lambda: (self.go("validation"), self.validation_page.validate())),
            (command, tr("Open plan..."), "folder-open", lambda: (self.go("plans"), plan.open())),
            (command, tr("Save plan"), "save", plan.save),
            (command, tr("Disconnect"), "plug", lambda: self.pages["connections"].disconnect_()),
            (command, tr("Switch between light and dark"), "moon",
             lambda: self.prefs.set("theme", "light" if theme.dark else "dark")),
        ]
        found += [(tr("Language"), name, "globe", lambda v=code: self.prefs.set("language", v))
                  for code, name in LANGUAGES.items()]
        found += [(tr("Connection"), name, "database", lambda n=name: (self.go("connections"),
                                                                       self.pages["connections"].open_profile(n)))
                  for name in profiles.load()]
        found += [(tr("Plan"), path, "clipboard-list", lambda p=path: (self.go("plans"), plan.open(p)))
                  for path in self.prefs.recent("plans") if Path(path).exists()]
        for (schema, name), table in state.tables.items():
            full = f"{schema}.{name}"
            found.append((tr("Table"), full, "table", lambda n=name: (self.go("explorer"),
                                                                      self.pages["explorer"].find.setText(n))))
            found += [(tr("Column"), f"{full}.{c.name}", "columns-3", lambda n=c.name: (
                self.go("explorer"), self.pages["explorer"].find.setText(n))) for c in table.columns]
        return found

    def palette_dialog(self) -> None:
        Palette(self).exec()

    # -- state -------------------------------------------------------------------------
    def _connection(self) -> None:
        state = self.state
        if state.config is None or state.info is None:
            self.where.setText(tr("Not connected"))
            self.environment.set("UNKNOWN")
            for key in ("connection", "user", "version"):
                self.status[key].setText("")
            self.status["connection"].setText(tr("Not connected"))
        else:
            c, info = state.config, state.info
            place = c.dsn or f"{c.host}/{c.database or c.sid}"
            text = f"{ENGINES[c.engine]}  {place}"
            self.where.setText(self.where.fontMetrics().elidedText(text, Qt.TextElideMode.ElideMiddle, 320))
            self.where.setToolTip(text)
            self.environment.set(state.environment)
            self.status["connection"].setText(f"{place}")
            self.status["user"].setText(f"{info.user} ({info.privilege_label})")
            short = info.version.split(" on ")[0].splitlines()[0][:60] if info.version else ""
            self.status["version"].setText(short)
        self._title()

    def _title(self) -> None:
        plan = self.state.plan_path or ""
        name = f"  {Path(plan).name}{' *' if self.state.dirty else ''}" if plan or self.state.dirty else ""
        self.setWindowTitle(f"DB Masker {__version__}{name}")

    def _activity(self) -> None:
        state = self.state
        self.status["job"].setText(tr("Working: {x}", x=state.active_job or tr("database task")) if state.busy
                                   else tr("No active job"))
        if not state.busy and state.last_duration:
            self.status["duration"].setText(tr("Last: {x}", x=duration(state.last_duration)
                                               if state.last_duration >= 1 else "<0:01"))

    def _speed(self, totals: dict) -> None:
        text = ""
        if totals:
            text = f"{min(0.99, totals['share']):.0%}  ·  " + tr("{n} rows/s", n=f"{totals['speed']:,.0f}")
            if totals["remaining"] is not None:
                text += "  ·  " + tr("about {x} left", x=duration(totals["remaining"]))
        self.status["speed"].setText(text)

    def _notified(self, notice: Notice) -> None:
        self.status["message"].setText(notice.text)
        self.bell.setToolTip(tr("Notifications") + f" ({len(self.state.notices)})")
        self.bell.setChecked(True)
        if self.jobs.running or notice.level != "info":
            QApplication.alert(self)

    def _show_notices(self) -> None:
        menu = QMenu(self)
        names = {"ok": ("circle-check", "success"), "warn": ("triangle-alert", "warning"),
                 "fail": ("circle-x", "critical"), "info": ("info", "info")}
        for notice in self.state.notices[:15]:
            icon, token = names[notice.level]
            text = notice.text if len(notice.text) < 110 else notice.text[:109] + "…"
            action = menu.addAction(icons.icon(icon, token), f"{notice.when}  {text.replace('&', '&&')}")
            action.triggered.connect(lambda _=False, p=notice.page: p in self.pages and self.go(p))
        if not self.state.notices:
            menu.addAction(tr("No notifications")).setEnabled(False)
        menu.exec(self.bell.mapToGlobal(self.bell.rect().bottomLeft()))

    # -- preferences -------------------------------------------------------------------
    def _apply_theme(self) -> None:
        p = self.prefs
        apply_theme(QApplication.instance(), p.get("theme"), p.get("compact"), p.get("font_size"),
                    ACCENTS.get(p.get("accent"), ""))

    def _theme_menu(self) -> None:
        menu = QMenu(self)
        for value, text, icon in (("system", tr("System"), "monitor"), ("light", tr("Light"), "sun"),
                                  ("dark", tr("Dark"), "moon"), ("contrast", tr("High contrast"), "eye")):
            action = menu.addAction(icons.icon(icon), text)
            action.setCheckable(True)
            action.setChecked(self.prefs.get("theme") == value)
            action.triggered.connect(lambda _=False, v=value: self.prefs.set("theme", v))
        menu.exec(self.theme_button.mapToGlobal(self.theme_button.rect().bottomLeft()))

    def _languages(self) -> QMenu:
        """Every language under its own name, so that it is found from any other one."""
        menu = QMenu(self)
        for value, text in (("system", tr("System")), *LANGUAGES.items()):
            action = menu.addAction(text)
            action.setCheckable(True)
            action.setChecked(self.prefs.get("language") == value)
            action.triggered.connect(lambda _=False, v=value: self.prefs.set("language", v))
        return menu

    def _language_menu(self) -> None:
        self._languages().exec(self.language_button.mapToGlobal(self.language_button.rect().bottomLeft()))

    def _preference(self, key: str) -> None:
        if key in ("theme", "compact", "font_size", "accent"):
            self._apply_theme()
        elif key == "language":
            QTimer.singleShot(0, self._rebuild)
        elif key == "session_timeout":
            self._watch()

    def _rebuild(self) -> None:
        """A new window in the chosen language. Connection, scan, plan and running work stay."""
        install(self.prefs.get("language"))
        fresh = MainWindow(self.state, self.scans, self.jobs)
        fresh.setGeometry(self.geometry())
        fresh.go(next(name for name, page in self.pages.items() if page is self.current()))
        QApplication.instance().setProperty("main_window", fresh)
        fresh.show()
        self.keep_state = True
        self.close()
        self.deleteLater()

    # -- inactivity and end ------------------------------------------------------------
    def _watch(self) -> None:
        """Input is observed only when a time limit is set."""
        app = QApplication.instance()
        if self.watcher is not None:
            app.removeEventFilter(self.watcher)
            self.watcher = None
        self.idle.stop()
        if self.prefs.get("session_timeout"):
            self.watcher = InputWatcher(self._touch, self)
            app.installEventFilter(self.watcher)
            self._touch()

    def _touch(self) -> None:
        self.idle.start(self.prefs.get("session_timeout") * 60_000)

    def _idle(self) -> None:
        """Forget the password, but never at the price of unsaved work or a running job."""
        if self.state.busy or self.state.dirty:
            self._touch()
        elif self.state.connected:
            self.state.passphrase = ""
            self.state.disconnect_database()
            self.state.notify(tr("Disconnected after a time without activity"), "warn", "connections")

    def _unwatch(self) -> None:
        self.idle.stop()
        if self.watcher is not None:
            QApplication.instance().removeEventFilter(self.watcher)
            self.watcher = None

    def closeEvent(self, event) -> None:
        self.prefs.save_layout("window", self.saveGeometry())
        if self.keep_state:
            self._unwatch()
            event.accept()
            return
        text = tr("A task is running. Stop after the current batch and close? A masking job can be resumed "
                  "later.") if self.state.busy else tr("The masking plan has unsaved changes. Close and lose them?")
        if (self.state.busy or self.state.dirty) and not ask(self, tr("Close DB Masker"), text):
            event.ignore()
            return
        self._unwatch()
        self.setEnabled(False)
        QApplication.processEvents()
        self.state.shutdown()
        event.accept()
