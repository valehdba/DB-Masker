"""Work outside of the interface thread. Errors become a signal, never a crash and never raw driver text."""

from __future__ import annotations

import logging
import threading
import traceback
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QThread, QTimer, Signal

from dbmasker.errors import safe_error

log = logging.getLogger("dbmasker.gui")
FLUSH_MS = 120


class Worker(QThread):
    succeeded = Signal(object)
    failed = Signal(str)
    #: Newest value of each key since the last flush: thousands of reports become a few repaints.
    progress = Signal(object)

    def __init__(self, fn: Callable[[Worker], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.fn = fn
        self.cancel = threading.Event()
        self._latest: dict[Any, Any] = {}
        self._lock = threading.Lock()
        self._timer = QTimer(self)
        self._timer.setInterval(FLUSH_MS)
        self._timer.timeout.connect(self.flush)
        self.started.connect(self._timer.start)
        self.finished.connect(self._timer.stop)

    def report(self, key: Any, value: Any) -> None:
        """Called from any thread."""
        with self._lock:
            self._latest[key] = value

    def flush(self) -> None:
        with self._lock:
            latest, self._latest = self._latest, {}
        if latest:
            self.progress.emit(latest)

    def run(self) -> None:
        try:
            result = self.fn(self)
        except BaseException as exc:
            where = " < ".join(f"{f.name}:{f.lineno}" for f in reversed(traceback.extract_tb(exc.__traceback__)[-5:]))
            log.error("background task failed: %s at %s", safe_error(exc), where)
            self.failed.emit(safe_error(exc))
        else:
            self.succeeded.emit(result)
