"""Desktop entry point."""

from __future__ import annotations

import logging
import sys
import traceback

from PySide6.QtWidgets import QApplication

from dbmasker.gui.common import show_error
from dbmasker.gui.main_window import MainWindow
from dbmasker.logging_setup import setup_logging


def main() -> int:
    setup_logging()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("DB Masker")
    window = MainWindow()

    def report(kind, value, trace) -> None:
        # an unexpected error is logged and shown; the application keeps running
        logging.getLogger("dbmasker").error("unhandled:\n%s", "".join(traceback.format_exception(kind, value, trace)))
        show_error(window, "Unexpected error", f"{kind.__name__}: {value}")

    sys.excepthook = report
    window.show()
    if "--smoke-test" in sys.argv:  # used by the build pipeline to prove the bundle starts
        app.processEvents()
        window.close()
        return 0
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
