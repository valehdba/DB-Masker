"""Cut a large table into key ranges that several workers can mask at the same time."""

from __future__ import annotations

from collections.abc import Callable

from dbmasker.db.base import Adapter
from dbmasker.models import Table

RANGES_PER_WORKER = 8  # more ranges than workers: a slow one does not hold up the end
MAX_RANGES = 256
_SUFFIX = "::range-"
_CLAIM = "::claim"


def range_name(table_name: str, index: int) -> str:
    return f"{table_name}{_SUFFIX}{index:04d}"


def table_of(checkpoint_name: str) -> str:
    return checkpoint_name.split(_SUFFIX)[0].removesuffix(_CLAIM)


def claim_name(table_name: str) -> str:
    """Marks a table as taken by a job, before its first batch."""
    return table_name + _CLAIM


def find_bounds(
    adapter: Adapter, table: Table, keys: list[str], workers: int, split_rows: int,
    stop: Callable[[], None],
) -> list[tuple]:
    """Keys that end each range, or an empty list when the table is too small to split.

    The key index is walked instead of interpolating between its ends: ranges
    hold equal numbers of rows whatever the key type, gaps or stale statistics.
    """
    step = max(split_rows // 4, table.row_estimate // (workers * RANGES_PER_WORKER), 1)
    bounds: list[tuple] = []
    while True:
        stop()
        bound = adapter.key_after(table, keys, bounds[-1] if bounds else None, step - 1)
        if bound is None:
            break
        bounds.append(bound)
        if len(bounds) >= MAX_RANGES:  # the estimate was far too low: use wider ranges
            bounds = bounds[1::2]
            step *= 2
    adapter.rollback()
    return bounds if len(bounds) * step >= split_rows else []
