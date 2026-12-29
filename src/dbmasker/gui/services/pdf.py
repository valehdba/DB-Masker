"""PDF from the HTML of a report. Runs in the interface thread: Qt lays the text out."""

from __future__ import annotations

from PySide6.QtCore import QMarginsF
from PySide6.QtGui import QFont, QPageLayout, QPageSize, QPdfWriter, QTextDocument

from dbmasker.reports import Report, to_html


def write_pdf(report: Report, path: str) -> None:
    writer = QPdfWriter(path)
    writer.setTitle(report.title)
    writer.setCreator("DB Masker")
    writer.setPageLayout(QPageLayout(QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Landscape,
                                     QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter))
    writer.setResolution(120)
    document = QTextDocument()
    document.setDefaultFont(QFont("Segoe UI", 8))
    document.documentLayout().setPaintDevice(writer)
    document.setPageSize(writer.pageLayout().paintRectPixels(writer.resolution()).size())
    document.setHtml(to_html(report))
    document.print_(writer)
    if writer.pageLayout().pageSize().isValid() is False:
        raise OSError("the PDF could not be written")
