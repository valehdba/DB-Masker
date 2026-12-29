"""Screenshots of the real application working on a synthetic database.

    DBMASKER_TEST_PASSWORD=... python tools/screenshots.py HOST:PORT docs/screenshots [WIDTHxHEIGHT [LANGUAGE]]

Creates and drops a database ``dbm_demo_<process id>`` on that PostgreSQL test server.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["DBMASKER_HOME"] = tempfile.mkdtemp(prefix="dbmasker-shots-")

import demo_data  # noqa: E402
import gui_driver as driver  # noqa: E402
import support  # noqa: E402

PAGES = ("dashboard", "connections", "explorer", "scan", "rules", "relationships", "plans", "policies", "validation",
         "execution", "active", "history", "verification", "reports", "lists", "settings", "logs", "about")
NAME = f"dbm_demo_{os.getpid()}"


def main() -> None:
    server, _, port = sys.argv[1].partition(":")
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    width, _, height = (sys.argv[3] if len(sys.argv) > 3 else "1440x900").partition("x")
    user, password = os.environ.get("DBMASKER_TEST_USER", "postgres"), os.environ["DBMASKER_TEST_PASSWORD"]
    support.use_memory_keyring()

    from dbmasker.gui.i18n import install
    from dbmasker.gui.main_window import MainWindow
    from dbmasker.gui.services import profiles
    from dbmasker.logging_setup import setup_logging
    from dbmasker.models import ConnectionConfig

    setup_logging()
    demo_data.create(server, int(port), NAME, user, password)
    try:
        app = driver.application()
        install(sys.argv[4] if len(sys.argv) > 4 else "en")
        window = MainWindow()
        window.resize(int(width), int(height))
        window.show()
        config = ConnectionConfig("postgresql", server, int(port), NAME, user, password)
        profiles.save({
            "CRM test copy": {**config.public_dict(), "folder": "Synthetic", "favorite": True},
            "Billing UAT": {**config.public_dict(), "database": "billing_uat", "folder": "Synthetic"},
            "Charging 11g": {"engine": "oracle", "host": "oracle-test.example", "port": 1521, "database": "CHGTEST",
                             "user": "masker", "folder": "Synthetic"}})
        window.pages["connections"].open_profile("CRM test copy")
        window.pages["connections"].password.setText(password)
        window.pages["connections"].test(connect=True)
        driver.settle(window.state)
        driver.approve_database(window)
        window.pages["connections"].test(connect=True)
        driver.settle(window.state)
        window.go("explorer")
        driver.settle(window.state)
        driver.scan(window)
        driver.plan_everything(window)
        assert window.state.seal_plan()
        window.state.plan_changed.emit()
        driver.validate(window)
        window.go("execution")
        window.execution_page.dry_run()
        driver.settle(window.state)
        window.jobs.start(window.state.copy_plan(), window.options.options(False))
        driver.settle(window.state)
        assert window.jobs.result is not None and window.jobs.result.release.ready, window.jobs.message
        driver.validate(window)
        for theme in ("dark", "light"):
            window.prefs.set("theme", theme)
            for page in PAGES:
                window.go(page)
                driver.settle(window.state)
                prepare(window, page)
                for _ in range(5):
                    app.processEvents()
                driver.settle(window.state)
                window.grab().save(str(out / f"{page}-{theme}.png"))
        window.state._saved = window.state._snapshot()
        window.close()
    finally:
        demo_data.drop(server, int(port), NAME, user, password)


def prepare(window, page: str) -> None:
    """Show each page as it looks in use."""
    widget = window.pages[page]
    if page == "explorer":
        for row in range(widget.proxy.rowCount()):
            widget.tree.expandRecursively(widget.proxy.index(row, 0), 1)
        parent = widget.proxy.index(0, 0)
        while widget.proxy.rowCount(parent) and widget.proxy.data(parent) != "customers":
            parent = next((i for r in range(widget.proxy.rowCount(parent))
                           if (i := widget.proxy.index(r, 0, parent)).data() in ("Tables", "customers")),
                          widget.proxy.index(1, 0) if parent.data() == "billing" else widget.proxy.index(0, 0, parent))
        widget.tree.setCurrentIndex(parent)
    elif page in ("scan", "plans", "history", "active"):
        widget.grid.view.selectRow(0)


if __name__ == "__main__":
    main()
