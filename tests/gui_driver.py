"""Drives the real window through the real workflow, for the tests and for the screenshots."""

from __future__ import annotations

import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication

from dbmasker.engine import targets
from dbmasker.gui.i18n import install
from dbmasker.models import ConnectionConfig


def application() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
        app.setApplicationName("DB Masker")
        install("en")
    return app


def dispose(window) -> None:
    """Really delete a closed window: a style change would restyle it with every later test."""
    window.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    application().processEvents()


def wait(condition, seconds: float = 60, what: str = "") -> None:
    app, end = application(), time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            raise AssertionError(f"timeout: {what}")
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()


def settle(state) -> None:
    wait(lambda: not state.busy, what="background work")


def connect(window, config: ConnectionConfig) -> None:
    window.go("connections")
    page = window.pages["connections"]
    page.fill(config.public_dict())
    page.password.setText(config.password)
    page.test(connect=True)
    wait(lambda: window.state.connected or page.last is not None, what="connection")
    settle(window.state)


def approve_database(window, alias: str = "demo-copy") -> None:
    who = window.state.identity
    targets.approve(who, alias, "disposable", "synthetic operator", who.fingerprint()[:12],
                    isolation="local test container", stage="TEST",
                    acknowledged={"outbound": "local", "triggers": "none", "copies": "reviewed"})
    window.state.refresh_environment()


def scan(window, profile: str = "az_telecom") -> None:
    window.go("scan")
    page = window.pages["scan"]
    page.profile.setCurrentIndex(page.profile.findData(profile))
    page.start()
    settle(window.state)
    assert window.state.scan is not None, window.state.notices[0].text


def plan_everything(window) -> None:
    """What a reviewer does: clear findings are masked, internal keys are excluded with a reason."""
    page, state = window.pages["scan"], window.state
    page.add_to_plan([f for f in state.scan.findings if f.action == "mask"])
    for text in list(state.readiness().decisions):
        name = text.split(":")[0].split(".")
        state.exclude([tuple(name[:3])], "internal key, reviewed")
    window.go("plans")


def validate(window) -> None:
    window.go("validation")
    window.validation_page.validate()
    settle(window.state)
    assert window.state.validation is not None, window.state.notices[0].text
