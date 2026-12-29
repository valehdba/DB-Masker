"""Desktop entry point."""

from __future__ import annotations

import logging
import sys

from PySide6.QtWidgets import QApplication

from dbmasker import __version__
from dbmasker.errors import safe_error
from dbmasker.gui.common import show_error
from dbmasker.gui.design.icons import app_icon
from dbmasker.gui.i18n import install, tr
from dbmasker.gui.main_window import MainWindow
from dbmasker.gui.services.preferences import preferences
from dbmasker.logging_setup import setup_logging


def main() -> int:
    setup_logging()
    if sys.platform == "win32":  # the task bar groups by this name, not by python.exe
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("IKTEX.DBMasker")
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("DB Masker")
    app.setOrganizationName("IKTEX")
    app.setWindowIcon(app_icon())
    install(preferences().get("language"))
    logging.getLogger("dbmasker").info("DB Masker %s started", __version__)
    window = MainWindow()
    app.setProperty("main_window", window)

    def report(kind, value, trace) -> None:
        # an unexpected error is logged and shown; the application keeps running
        logging.getLogger("dbmasker").error("unhandled", exc_info=(kind, value, trace))
        show_error(None, tr("Unexpected error"), safe_error(value))

    sys.excepthook = report
    window.show()
    if "--smoke-test" in sys.argv:  # used by the build pipeline to prove the bundle starts
        for page in window.pages:
            window.go(page)
            app.processEvents()
        window.close()
        return 0
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
