"""Finished scans and jobs, for the dashboard, the job history and reports. Holds no data values."""

from __future__ import annotations

import datetime as dt
import json
import logging
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from dbmasker.appdirs import sub_dir, write_json_atomic
from dbmasker.errors import safe_error

log = logging.getLogger("dbmasker.history")
LIMIT = 500  # newest entries that are read


def job_data(result, source: str = "") -> dict:
    data = asdict(result)
    for table in data["tables"]:
        table.pop("preview")  # may hold real values
    return {**data, "exit_code": result.exit_code, "source": source, "status": job_status(result)}


def job_status(result) -> str:
    states = {t.status for t in result.tables}
    if result.constraint_error:
        return "Recovery Required"
    if states - {"done", "preview"}:
        rows = sum(t.rows for t in result.tables)
        if "failed" not in states:
            return "Interrupted"
        return "Partially Completed" if rows else "Failed"
    return "Completed" if result.verified else "Verification Failed"


def scan_data(result, source: str, seconds: float) -> dict:
    manifest, findings = result.manifest, result.findings
    return {
        "scan_id": manifest.scan_id, "started": manifest.created, "seconds": round(seconds, 1), "source": source,
        "status": "Cancelled" if result.cancelled else "Incomplete" if manifest.problems or result.errors
        else "Completed",
        "tables": len(manifest.tables), "columns": sum(len(t.columns) for t in manifest.tables),
        "failed": [{"object": f"{t.schema}.{t.table}", "status": t.status, "reason": t.detail}
                   for t in manifest.tables if t.status in ("failed", "denied", "rows hidden", "missing")],
        "by_category": dict(Counter(f.category for f in findings)),
        "by_schema": dict(Counter(f.schema for f in findings)),
        "by_risk": dict(Counter(f.sensitivity for f in findings)),
        "by_status": manifest.totals(), "findings": [asdict(f) for f in findings], "manifest": manifest.to_dict(),
    }


def _save(kind: str, name: str, data: dict) -> None:
    """History must never make a finished job fail."""
    try:
        write_json_atomic(sub_dir("history") / f"{kind}-{Path(name).name}.json", data)
    except (OSError, TypeError, ValueError) as exc:
        log.warning("could not write the history entry: %s", safe_error(exc))


def record_job(result, source: str) -> None:
    log.info("job %s on %s: %s%s, %d row(s)", result.job_id, source, job_status(result),
             " (dry run)" if result.dry_run else "", sum(t.rows for t in result.tables))
    if not result.dry_run:
        _save("job", result.job_id, job_data(result, source))


def record_scan(result, source: str, seconds: float) -> None:
    data = scan_data(result, source, seconds)
    log.info("scan of %s: %s, %d finding(s), %.1f s", source, data["status"], len(result.findings), seconds)
    _save("scan", f"{dt.datetime.now():%Y%m%d-%H%M%S}-{result.manifest.scan_id[:6]}", data)


def entries(kind: str, limit: int = LIMIT) -> list[dict]:
    """Newest first. Damaged files are left out."""
    found = []
    for path in sorted(sub_dir("history").glob(f"{kind}-*.json"), reverse=True)[:limit]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            found.append(data)
    return found
