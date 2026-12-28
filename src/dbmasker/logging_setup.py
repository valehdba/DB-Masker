"""Rotating file log. Data values and passwords are never logged."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from dbmasker.appdirs import sub_dir


def setup_logging() -> None:
    root = logging.getLogger("dbmasker")
    if root.handlers:
        return
    handler = RotatingFileHandler(
        sub_dir("logs") / "dbmasker.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.INFO)
