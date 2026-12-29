"""One style sheet, made from the tokens."""

from __future__ import annotations

from dbmasker.appdirs import sub_dir
from dbmasker.gui.design.icons import FOLDER
from dbmasker.gui.design.tokens import MONO_FONTS, RADIUS, Theme


def colored(name: str, color: str) -> str:
    """A style sheet can only name files, so the few icons it needs are written out in the color."""
    path = sub_dir("cache") / f"{name}-{color.lstrip('#')}.svg"
    if not path.exists():
        path.write_text((FOLDER / f"{name}.svg").read_text(encoding="utf-8").replace("currentColor", color),
                        encoding="utf-8")
    return path.as_posix()


def style_sheet(theme: Theme) -> str:
    c, m, f = theme.colors, theme.metrics, theme.font_size
    down, up = colored("chevron-down", c.text), colored("chevron-up", c.text)
    tick = colored("check", c.on_accent)
    control, r = m.control - 12, RADIUS - 2
    return f"""
* {{ font-size: {f}px; }}
QWidget {{ color: {c.text}; }}
QMainWindow, QDialog, QWidget#page, QWidget#workspace, QStackedWidget {{ background: {c.background}; }}
QToolTip {{ background: {c.surface}; color: {c.text}; border: 1px solid {c.border}; padding: 4px; }}
QFrame#panel, QFrame#card {{ background: {c.panel}; border: 1px solid {c.border}; border-radius: {RADIUS}px; }}
QFrame#card[clickable="true"]:hover, QFrame#card[selected="true"] {{ border-color: {c.accent}; }}
QFrame#card[selected="true"] {{ background: {c.selection}; }}
QFrame#card:focus {{ border: 2px solid {c.accent}; }}
QFrame#sidebar {{ background: {c.sidebar}; border: none; border-right: 1px solid {c.border}; }}
QFrame#topbar {{ background: {c.sidebar}; border: none; border-bottom: 1px solid {c.border}; }}
QFrame#line {{ background: {c.border}; max-height: 1px; border: none; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: 23px; font-weight: 600; }}
QLabel#section {{ font-size: 16px; font-weight: 600; }}
QLabel#hint, QLabel#muted {{ color: {c.muted}; }}
QLabel#small {{ color: {c.muted}; font-size: 12px; }}
QLabel#kpi {{ font-size: 26px; font-weight: 600; }}
QLabel#brand {{ font-size: 15px; font-weight: 700; }}
QToolButton#nav {{ border: 1px solid transparent; border-radius: {r}px; padding: 4px 9px; text-align: left; background: transparent; }}
QToolButton#nav:hover {{ background: {c.surface}; }}
QToolButton#nav:checked {{ background: {c.selection}; font-weight: 600; }}
QToolButton#nav:focus {{ border: 1px solid {c.accent}; }}
QToolButton#group {{ border: none; color: {c.muted}; font-size: 11px; font-weight: 600; padding: 7px 10px 2px 10px;
    text-align: left; background: transparent; }}
QToolButton#tool {{ border: 1px solid transparent; border-radius: {r}px; padding: 6px; background: transparent; }}
QToolButton#tool:hover, QToolButton#tool:checked {{ background: {c.surface}; border-color: {c.border}; }}
QToolButton#tool:focus {{ border-color: {c.accent}; }}
QToolButton::menu-indicator {{ image: none; }}
QPushButton {{ min-height: {control}px; padding: 4px 14px; border: 1px solid {c.border}; border-radius: {r}px;
    background: {c.surface}; }}
QPushButton:hover {{ border-color: {c.accent}; }}
QPushButton:focus {{ border: 1px solid {c.accent}; }}
QPushButton:pressed {{ background: {c.selection}; }}
QPushButton:disabled {{ color: {c.muted}; background: {c.background}; }}
QPushButton#primary {{ background: {c.accent}; color: {c.on_accent}; border-color: {c.accent}; font-weight: 600; }}
QPushButton#primary:disabled, QPushButton#danger:disabled {{ background: {c.surface}; color: {c.muted};
    border-color: {c.border}; }}
QPushButton#danger {{ background: {'#B91C1C' if c.on_accent == '#FFFFFF' else c.critical}; color: {c.on_accent};
    border-color: {c.critical}; font-weight: 600; }}
QLineEdit, QComboBox, QAbstractSpinBox, QPlainTextEdit, QTextBrowser, QListWidget, QTreeView, QDateEdit {{
    background: {c.surface}; border: 1px solid {c.border}; border-radius: {r}px;
    selection-background-color: {c.accent}; selection-color: {c.on_accent}; }}
QLineEdit, QComboBox, QAbstractSpinBox {{ min-height: {control}px; padding: 4px 8px; }}
QLineEdit:focus, QComboBox:focus, QAbstractSpinBox:focus, QPlainTextEdit:focus, QTreeView:focus,
QListWidget:focus {{ border-color: {c.accent}; }}
QLineEdit:disabled, QComboBox:disabled, QAbstractSpinBox:disabled {{ color: {c.muted}; background: {c.background}; }}
QLineEdit[invalid="true"] {{ border-color: {c.critical}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox::down-arrow {{ image: url("{down}"); width: 14px; height: 14px; }}
QAbstractSpinBox::up-button, QAbstractSpinBox::down-button {{ subcontrol-origin: border; width: 22px; border: none;
    background: transparent; }}
QAbstractSpinBox::up-button {{ subcontrol-position: top right; margin-top: 4px; }}
QAbstractSpinBox::down-button {{ subcontrol-position: bottom right; margin-bottom: 4px; }}
QAbstractSpinBox::up-arrow {{ image: url("{up}"); width: 12px; height: 12px; }}
QAbstractSpinBox::down-arrow, QDateEdit::down-arrow {{ image: url("{down}"); width: 12px; height: 12px; }}
QCheckBox::indicator, QListWidget::indicator, QTableView::indicator, QMenu::indicator {{ width: 15px; height: 15px;
    border: 1px solid {c.muted}; border-radius: 4px; background: {c.background}; }}
QRadioButton::indicator {{ width: 14px; height: 14px; border: 1px solid {c.muted}; border-radius: 8px;
    background: {c.background}; }}
QRadioButton::indicator:checked {{ border: 4px solid {c.accent}; width: 8px; height: 8px; }}
QCheckBox::indicator:checked, QListWidget::indicator:checked, QTableView::indicator:checked,
QMenu::indicator:checked {{ background: {c.accent}; border-color: {c.accent}; image: url("{tick}"); }}
QCheckBox::indicator:disabled {{ border-color: {c.border}; }}
QMenu::indicator {{ margin-left: 6px; }}
QAbstractScrollArea::corner {{ background: transparent; border: none; }}
QTabWidget QStackedWidget, QTabWidget QStackedWidget > QWidget {{ background: transparent; }}
QComboBox QAbstractItemView, QMenu {{ background: {c.panel}; border: 1px solid {c.border}; padding: 4px;
    selection-background-color: {c.selection}; selection-color: {c.text}; }}
QMenu::item {{ padding: 6px 24px 6px 12px; border-radius: 4px; }}
QMenu::item:selected {{ background: {c.selection}; }}
QMenu::item:disabled {{ color: {c.muted}; }}
QMenu::separator {{ height: 1px; background: {c.border}; margin: 4px 8px; }}
QPlainTextEdit#code, QTextBrowser#code {{ font-family: {', '.join(f'"{x}"' for x in MONO_FONTS)}; }}
QTableView::item {{ padding: 0 6px; }}
QTableView {{ background: {c.panel}; alternate-background-color: {c.surface}; border: 1px solid {c.border};
    border-radius: {r}px; gridline-color: {c.border}; selection-background-color: {c.selection};
    selection-color: {c.text}; }}
QTreeView::item, QListWidget::item {{ min-height: {m.row - 8}px; padding: 2px; }}
QTreeView::item:selected, QListWidget::item:selected {{ background: {c.selection}; color: {c.text}; }}
QHeaderView {{ background: {c.surface}; border: none; }}
QHeaderView::section {{ background: {c.surface}; color: {c.muted}; font-weight: 600; font-size: 12px; padding: 6px 8px;
    border: none; border-right: 1px solid {c.border}; border-bottom: 1px solid {c.border}; }}
QTableCornerButton::section {{ background: {c.surface}; border: none; }}
QTabWidget::pane {{ border: none; top: 4px; }}
QTabBar::tab {{ padding: 8px 14px; border: none; border-bottom: 2px solid transparent; color: {c.muted}; }}
QTabBar::tab:selected {{ color: {c.text}; border-bottom-color: {c.accent}; font-weight: 600; }}
QTabBar::tab:hover {{ color: {c.text}; }}
QTabBar::tab:focus {{ background: {c.surface}; }}
QProgressBar {{ border: none; border-radius: 4px; background: {c.surface}; text-align: center; min-height: 8px;
    max-height: 16px; font-size: 11px; }}
QProgressBar::chunk {{ background: {c.accent}; border-radius: 4px; }}
QCheckBox, QRadioButton {{ spacing: 8px; background: transparent; }}
QCheckBox:focus {{ color: {c.accent}; }}
QCheckBox:disabled {{ color: {c.muted}; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ width: 11px; background: transparent; margin: 0; }}
QScrollBar:horizontal {{ height: 11px; background: transparent; margin: 0; }}
QScrollBar::handle {{ background: {c.border}; border-radius: 4px; margin: 2px; }}
QScrollBar::handle:vertical {{ min-height: 28px; }}
QScrollBar::handle:horizontal {{ min-width: 28px; }}
QScrollBar::handle:hover {{ background: {c.muted}; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: none; border: none;
    width: 0; height: 0; }}
QSplitter::handle {{ background: transparent; }}
QSplitter::handle:hover {{ background: {c.accent}; }}
QStatusBar {{ background: {c.sidebar}; border-top: 1px solid {c.border}; }}
QStatusBar QLabel {{ color: {c.muted}; font-size: 12px; padding: 0 6px; }}
QStatusBar::item {{ border: none; }}
QGraphicsView {{ background: {c.panel}; border: 1px solid {c.border}; border-radius: {r}px; }}
QMenuBar {{ background: {c.sidebar}; }}
QMenuBar::item:selected {{ background: {c.selection}; }}
"""
