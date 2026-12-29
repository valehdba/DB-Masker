"""Helper processes for the masking arithmetic.

Python threads share one CPU core. For large tables that core, not the database,
is the limit, so the pure computation is handed to other processes. They never
see a connection: reading, writing and checkpoints stay in the main process.
"""

from __future__ import annotations

import logging
import multiprocessing
import os
import pickle
import signal
import threading
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

from dbmasker.masking.methods import Masker

log = logging.getLogger("dbmasker.helpers")

_maskers: dict[str, list[Masker]] = {}


def transform(maskers: list[Masker], rows: list[tuple]) -> list[tuple]:
    return [tuple(m(v) for m, v in zip(maskers, row, strict=True)) for row in rows]


def _exit_with_parent() -> None:
    parent = multiprocessing.parent_process()
    if parent is not None:
        parent.join()
        os._exit(1)


def _start(maskers: dict[str, list[Masker]]) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C is handled by the main process
    threading.Thread(target=_exit_with_parent, daemon=True).start()
    _maskers.update(maskers)


def _work(table: str, rows: list[tuple]) -> list[tuple]:
    return transform(_maskers[table], rows)


class Helpers:
    """``mask()`` gives the same result with or without helper processes."""

    def __init__(self, maskers: dict[str, list[Masker]], processes: int) -> None:
        self._maskers = maskers
        self._processes = max(1, min(processes, (os.cpu_count() or 2) - 1))
        self._pool: ProcessPoolExecutor | None = None
        self._lock = threading.Lock()
        self._usable = True

    def start(self) -> None:
        with self._lock:
            if self._pool is None and self._usable:
                self._pool = ProcessPoolExecutor(
                    self._processes, multiprocessing.get_context("spawn"), _start, (self._maskers,))

    def mask(self, table: str, maskers: list[Masker], rows: list[tuple]) -> list[tuple]:
        pool = self._pool
        if pool is not None and self._usable and table in self._maskers:
            try:
                return pool.submit(_work, table, rows).result()
            except (BrokenProcessPool, OSError, RuntimeError, pickle.PicklingError) as exc:
                # masking is a pure function: doing the batch again here is safe
                self._usable = False
                log.warning("helper processes stopped (%s): continuing in one process", type(exc).__name__)
        return transform(maskers, rows)

    def close(self) -> None:
        with self._lock:
            pool, self._pool, self._usable = self._pool, None, False
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
