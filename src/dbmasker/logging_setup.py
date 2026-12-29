"""Rotating file log. Data values and passwords are never logged."""

from __future__ import annotations

import logging
import traceback
from logging.handlers import RotatingFileHandler

from dbmasker.appdirs import sub_dir
from dbmasker.errors import safe_error


def _without_messages(record: logging.LogRecord) -> bool:
    """Exception texts may quote values: keep the type and the place, drop the message."""
    if record.exc_info and record.exc_info[1] is not None:
        exc = record.exc_info[1]
        frames = traceback.extract_tb(record.exc_info[2])
        where = " < ".join(f"{f.name}:{f.lineno}" for f in reversed(frames[-6:]))
        record.msg, record.args = f"{record.getMessage()} [{safe_error(exc)}; {where}]", ()
        record.exc_info = record.exc_text = None
    return True


def setup_logging() -> None:
    root = logging.getLogger("dbmasker")
    if root.handlers:
        return
    handler = RotatingFileHandler(
        sub_dir("logs") / "dbmasker.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8"
    )
    handler.addFilter(_without_messages)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.INFO)
