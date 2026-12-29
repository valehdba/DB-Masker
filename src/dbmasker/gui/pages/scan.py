"""Sensitive data discovery."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QProgressBar,
    QSpinBox,
    QTableView,
    QTextBrowser,
    QWidget,
)

from dbmasker.db import create_adapter
from dbmasker.detect.rules import BY_ID
from dbmasker.detect.scanner import ScanResult, scan
from dbmasker.gui.common import AppState, Worker, button, page_layout, show_error
from dbmasker.gui.pages.preview import PREVIEW_LIMIT, TablePreviewDialog
from dbmasker.masking.methods import METHODS, suggest_rule
from dbmasker.models import Finding
from dbmasker.report import export_findings

_HEADERS = ["Schema", "Table", "Column", "Type", "Category", "Confidence", "Rows", "Suggested masking"]
_CONFIDENCE_COLORS = {"High": "#d92d20", "Medium": "#dc6803", "Low": "#667085"}


class FindingsModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self.findings: list[Finding] = []
        self.checked: list[bool] = []

    def reset(self, findings: list[Finding]) -> None:
        self.beginResetModel()
        self.findings = findings
        self.checked = [f.confidence != "Low" for f in findings]
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.findings)

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(_HEADERS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return _HEADERS[section]
        return None

    def flags(self, index):
        flags = Qt.ItemIsEnabled | Qt.ItemIsSelectable
        return flags | Qt.ItemIsUserCheckable if index.column() == 0 else flags

    def data(self, index, role=Qt.DisplayRole):
        finding = self.findings[index.row()]
        column = index.column()
        if role == Qt.CheckStateRole and column == 0:
            return Qt.Checked if self.checked[index.row()] else Qt.Unchecked
        if role == Qt.ForegroundRole and column == 5:
            return QColor(_CONFIDENCE_COLORS[finding.confidence])
        if role in (Qt.DisplayRole, Qt.UserRole):
            if column == 6:
                if role == Qt.UserRole:
                    return finding.row_estimate
                return f"{finding.row_estimate:,}" if finding.row_estimate else "n/a"
            if column == 5 and role == Qt.UserRole:
                return finding.score
            return [finding.schema, finding.table, finding.column, finding.data_type,
                    BY_ID[finding.category].label, finding.confidence, None,
                    METHODS[finding.method].label][column]
        return None

    def setData(self, index, value, role=Qt.EditRole) -> bool:
        if role == Qt.CheckStateRole and index.column() == 0:
            self.checked[index.row()] = Qt.CheckState(value) == Qt.Checked
            self.dataChanged.emit(index, index, [role])
            return True
        return False

    def set_checked(self, rows: list[int], value: bool) -> None:
        for row in rows:
            self.checked[row] = value
        if rows:
            self.dataChanged.emit(self.index(min(rows), 0), self.index(max(rows), 0), [Qt.CheckStateRole])


class FindingsFilter(QSortFilterProxyModel):
    """Free text and confidence level filters combined."""

    level = ""

    def set_level(self, level: str) -> None:
        self.level = level
        self.invalidate()

    def filterAcceptsRow(self, row, parent) -> bool:
        if self.level and self.sourceModel().findings[row].confidence != self.level:
            return False
        return super().filterAcceptsRow(row, parent)


class ScanPage(QWidget):
    def __init__(self, state: AppState, go_to_plan) -> None:
        super().__init__()
        self.state = state
        self.go_to_plan = go_to_plan
        self.worker: Worker | None = None
        layout = page_layout(
            self, "Find sensitive data",
            "Column names (English, Azerbaijani, Turkish, Russian) and sampled values are analysed. "
            "Nothing is written to the database. Review the results: no scanner finds everything.",
        )

        top = QHBoxLayout()
        self.schemas = QLineEdit()
        self.schemas.setPlaceholderText("Schemas, comma separated (empty = all user schemas)")
        self.sample = QSpinBox()
        self.sample.setRange(10, 10_000)
        self.sample.setValue(200)
        self.sample.setSuffix(" rows/table")
        self.scan_button = button("Scan  (F5)", self.start_scan, "primary")
        self.cancel_button = button("Cancel", self._cancel)
        self.cancel_button.setEnabled(False)
        for widget in (self.schemas, self.sample, self.scan_button, self.cancel_button):
            top.addWidget(widget, 1 if widget is self.schemas else 0)
        layout.addLayout(top)
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        filters = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter by schema, table, column or category...")
        self.filter.setClearButtonEnabled(True)
        self.confidence = QComboBox()
        self.confidence.addItems(["All confidence levels", "High", "Medium", "Low"])
        filters.addWidget(self.filter, 1)
        filters.addWidget(self.confidence)
        filters.addWidget(button("Check shown", lambda: self._check_shown(True)))
        filters.addWidget(button("Uncheck shown", lambda: self._check_shown(False)))
        layout.addLayout(filters)

        self.model = FindingsModel()
        self.proxy = FindingsFilter()
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.UserRole)
        self.proxy.setFilterKeyColumn(-1)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.filter.textChanged.connect(lambda _: self._apply_filter())
        self.confidence.currentTextChanged.connect(lambda _: self._apply_filter())
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(5, Qt.DescendingOrder)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setAlternatingRowColors(True)
        self.view.verticalHeader().setVisible(False)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.view.selectionModel().currentRowChanged.connect(self._show_advice)
        self.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._context_menu)
        self.view.setToolTip("Right-click a row to preview the table data")
        layout.addWidget(self.view, 1)

        self.advice = QTextBrowser()
        self.advice.setMaximumHeight(90)
        self.advice.setPlaceholderText("Select a finding to see the evidence and masking advice.")
        layout.addWidget(self.advice)

        bottom = QHBoxLayout()
        self.summary = QLabel()
        bottom.addWidget(self.summary, 1)
        bottom.addWidget(button("Export report...", self._export))
        bottom.addWidget(button("Add checked to masking plan →", self._add_to_plan, "primary"))
        layout.addLayout(bottom)

    def _context_menu(self, position) -> None:
        index = self.view.indexAt(position)
        if index.isValid():
            finding = self.model.findings[self.proxy.mapToSource(index).row()]
            self.table_menu(finding.schema, finding.table).exec(self.view.viewport().mapToGlobal(position))

    def table_menu(self, schema: str, table: str) -> QMenu:
        menu = QMenu(self)
        action = menu.addAction(f"Preview data of {schema}.{table} (first {PREVIEW_LIMIT} rows)")
        action.setEnabled(self.state.config is not None and (schema, table) in self.state.tables)
        action.triggered.connect(lambda _=False: self.preview_table(schema, table))
        return menu

    def preview_table(self, schema: str, table: str) -> TablePreviewDialog:
        dialog = TablePreviewDialog(self, self.state, self.state.tables[(schema, table)])
        dialog.setAttribute(Qt.WA_DeleteOnClose)
        dialog.open()
        return dialog

    def _apply_filter(self) -> None:
        level = self.confidence.currentText()
        self.proxy.set_level(level if level in _CONFIDENCE_COLORS else "")
        self.proxy.setFilterFixedString(self.filter.text())

    def _visible_rows(self) -> list[int]:
        return [self.proxy.mapToSource(self.proxy.index(r, 0)).row() for r in range(self.proxy.rowCount())]

    def _check_shown(self, value: bool) -> None:
        self.model.set_checked(self._visible_rows(), value)

    def start_scan(self) -> None:
        if self.state.config is None:
            show_error(self, "Not connected", "Connect to a database first.")
            return
        if self.state.busy:
            return
        config = self.state.config
        schemas = [s.strip() for s in self.schemas.text().split(",") if s.strip()] or None
        sample = self.sample.value()

        def task(worker: Worker) -> ScanResult:
            with create_adapter(config) as adapter:
                return scan(adapter, schemas, sample,
                            progress=lambda i, n, t: worker.progress.emit((i, n, t)), cancel=worker.cancel)

        self.worker = Worker(task, self)
        self.worker.progress.connect(self._on_progress)
        self.worker.succeeded.connect(self._on_result)
        self.worker.failed.connect(lambda message: show_error(self, "Scan failed", message))
        self.worker.finished.connect(self._on_finished)
        self.scan_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.progress.setRange(0, 0)
        self.progress.setVisible(True)
        self.summary.setText("Reading the catalog...")
        self.state.start(self.worker)

    def _cancel(self) -> None:
        if self.worker:
            self.worker.cancel.set()

    def _on_progress(self, value) -> None:
        index, total, table = value
        self.progress.setRange(0, max(total, 1))
        self.progress.setValue(index)
        self.summary.setText(f"Scanning {table}" if table else "")

    def _on_finished(self) -> None:
        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.progress.setVisible(False)

    def _on_result(self, result: ScanResult) -> None:
        self.state.tables = {(t.schema, t.name): t for t in result.tables}
        self.state.tables_changed.emit()
        self.model.reset(result.findings)
        self.view.resizeColumnsToContents()
        text = f"{len(result.findings)} sensitive columns in {result.scanned_tables} tables"
        if result.cancelled:
            text += " (scan cancelled, results are partial)"
        if result.errors:
            text += f", {len(result.errors)} tables could not be read"
            self.advice.setPlainText("Unreadable tables:\n" + "\n".join(result.errors[:50]))
        self.summary.setText(text)

    def clear(self) -> None:
        if not self.state.tables:
            self.model.reset([])
            self.advice.clear()
            self.summary.clear()

    def _show_advice(self, current, _previous) -> None:
        if not current.isValid():
            return
        f = self.model.findings[self.proxy.mapToSource(current).row()]
        self.advice.setPlainText(
            f"{f.schema}.{f.table}.{f.column}: {BY_ID[f.category].label} ({f.confidence})\n"
            f"Evidence: {f.evidence}\nAdvice: {f.advice}"
        )

    def _add_to_plan(self) -> None:
        added = 0
        for finding, checked in zip(self.model.findings, self.model.checked, strict=True):
            table = self.state.tables.get((finding.schema, finding.table))
            column = table.column(finding.column) if table else None
            if checked and column:
                self.state.plan.add(finding.schema, finding.table, suggest_rule(column, finding.category, finding.params))
                added += 1
        if not added:
            show_error(self, "Nothing selected", "Run a scan and check at least one column.")
            return
        self.state.plan_changed.emit()
        self.go_to_plan()

    def _export(self) -> None:
        if not self.model.findings:
            show_error(self, "Nothing to export", "Run a scan first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", "sensitive-data-report.html",
                                              "HTML (*.html);;CSV (*.csv);;JSON (*.json)")
        if path:
            try:
                export_findings(self.model.findings, path, self.state.config.label() if self.state.config else "")
            except OSError as exc:
                show_error(self, "Export failed", str(exc))
