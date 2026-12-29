"""Audit reports. They describe columns and methods and never contain data values."""

from __future__ import annotations

import csv
import datetime as dt
import html
import json
from dataclasses import asdict
from pathlib import Path

from dbmasker.detect.coverage import Manifest, Readiness
from dbmasker.detect.rules import BY_ID
from dbmasker.models import Finding

_STYLE = (
    "body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#1c2733}"
    "table{border-collapse:collapse;width:100%;margin:12px 0}"
    "td,th{border:1px solid #d5dbe3;padding:6px 10px;text-align:left;font-size:13px}"
    "th{background:#eef2f7}.High{color:#b42318;font-weight:600}.Medium{color:#b54708}"
)


def _table(headers: list[str], rows: list[list[str]], classes: int | None = None) -> str:
    out = ["<table><tr>", *[f"<th>{html.escape(h)}</th>" for h in headers], "</tr>"]
    for row in rows:
        out.append("<tr>")
        for i, cell in enumerate(row):
            text = html.escape(str(cell))
            css = f' class="{text}"' if i == classes else ""
            out.append(f"<td{css}>{text}</td>")
        out.append("</tr>")
    return "".join(out) + "</table>"


def _list(lines: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{html.escape(x)}</li>" for x in lines) + "</ul>"


def _page(title: str, body: str) -> str:
    stamp = dt.datetime.now().isoformat(sep=" ", timespec="seconds")
    return (
        f"<!DOCTYPE html><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>{_STYLE}</style><h1>{html.escape(title)}</h1><p>Generated {stamp}</p>{body}"
    )


def _csv_safe(value: object) -> str:
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


FINDING_HEADERS = ["Schema", "Table", "Column", "Type", "Category", "Confidence", "Sensitivity", "Action",
                   "Evidence", "Rows", "Suggested method", "Advice"]
COVERAGE_HEADERS = ["Schema", "Table", "Column", "Type", "Status", "Values examined", "Rows (estimate)", "Detail"]


def scan_status(manifest: Manifest, readiness: Readiness) -> str:
    """One line that never lets an incomplete scan look like a clean one."""
    counts = ", ".join(f"{n} {status}" for status, n in sorted(manifest.totals().items())) or "no tables"
    if manifest.cancelled:
        verdict = "CANCELLED"
    elif readiness.coverage:
        verdict = "INCOMPLETE"
    elif readiness.decisions:
        verdict = "COMPLETE, REVIEW NEEDED"
    else:
        verdict = "COMPLETE"
    return f"{verdict}: {counts}"


def coverage_rows(manifest: Manifest) -> list[list]:
    rows: list[list] = []
    for t in manifest.tables:
        rows.append([t.schema, t.table, "", "", t.status, t.rows_examined, t.row_estimate,
                     "; ".join(x for x in (t.method, t.detail) if x)])
        rows += [[t.schema, t.table, c.name, c.data_type, c.status, c.values, "", c.detail] for c in t.columns]
    return rows


def _finding_row(f: Finding) -> list:
    return [f.schema, f.table, f.column, f.data_type, (BY_ID[f.category].label if f.category in BY_ID else f.category), f.confidence, f.sensitivity,
            f.action, f.evidence,
            f.row_estimate, f.method, f.advice]


def export_findings(findings: list[Finding], path: str | Path, source: str = "",
                    manifest: Manifest | None = None, readiness: Readiness | None = None) -> None:
    """Without a manifest the report says that coverage is unknown."""
    readiness = readiness or Readiness()
    status = scan_status(manifest, readiness) if manifest else "UNKNOWN: no coverage was recorded"
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        path.write_text(json.dumps({
            "status": status, "source": source, "findings": [asdict(f) for f in findings],
            "readiness": asdict(readiness), "coverage": manifest.to_dict() if manifest else None,
        }, indent=2), encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(FINDING_HEADERS)
            writer.writerows([[_csv_safe(x) for x in _finding_row(f)] for f in findings])
        # the findings alone cannot show what was not looked at
        with path.with_name(f"{path.stem}.coverage.csv").open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(COVERAGE_HEADERS)
            writer.writerow(["*", "*", "", "", status, "", "", "; ".join(readiness.coverage)])
            writer.writerows([[_csv_safe(x) for x in row] for row in (coverage_rows(manifest) if manifest else [])])
    else:
        body = f"<p>Source: {html.escape(source)}</p><h2>{html.escape(status)}</h2>"
        body += f"<p>{len(findings)} sensitive columns found.</p>"
        for title, lines in (("Not examined", readiness.coverage), ("Needs a decision", readiness.decisions),
                             ("Open for release", readiness.unresolved),
                             ("Below the chosen confidence", readiness.below_threshold)):
            if lines:
                body += f"<h3>{title}</h3>{_list(lines)}"
        body += _table(FINDING_HEADERS, [_finding_row(f) for f in findings], classes=5)
        if manifest:
            body += "<h2>Coverage</h2>" + _table(COVERAGE_HEADERS, coverage_rows(manifest))
        path.write_text(_page("Sensitive data discovery report", body), encoding="utf-8")


def export_job(result, path: str | Path, source: str = "") -> None:
    path = Path(path)
    data = asdict(result)
    for table in data["tables"]:
        table.pop("preview")  # may hold real values
    data["exit_code"] = result.exit_code
    if path.suffix.lower() == ".json":
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return
    body = f"<p>Source: {html.escape(source)}<br>Job: {html.escape(result.job_id)}<br>"
    body += f"Mode: {'dry run' if result.dry_run else 'masked'}<br>{result.started} to {result.finished}</p>"
    release = result.release
    body += f"<h2>{'Ready for release' if release.ready else 'NOT ready for release'}</h2>"
    body += _list(release.reasons) if release.reasons else ""
    if release.remediation:
        body += f"<h3>What to do</h3>{_list(release.remediation)}"
    body += _list(release.notes)
    body += "<h2>Scope and policy</h2>" + _table(["Item", "Value"], [
        [k.replace("_", " "), v if isinstance(v, (str, int)) else json.dumps(v)] for k, v in result.context.items()])
    body += _table(
        ["Table", "Status", "Rows", "Seconds", "Columns and methods", "Strategy", "Error"],
        [[t["table"], t["status"], t["rows"], t["seconds"],
          ", ".join(f"{c}: {m}" for c, m in t["methods"].items()), t["strategy"], t["error"]]
         for t in data["tables"]],
    )
    if result.issues:
        body += "<h2>Preflight</h2>" + _table(["Level", "Table", "Message"],
                                              [[i.level, i.table, i.message] for i in result.issues])
    if result.constraint_error:
        body += (f"<h2 class='High'>Foreign keys were not restored</h2><p>{html.escape(result.constraint_error)}"
                 f"<br>Restore script: {html.escape(result.restore_script)}</p>")
    if not result.dry_run:
        verdict = "not run" if result.verification == "not run" else "passed" if result.verified else "FAILED"
        body += f"<h2>Verification ({result.verification}): {verdict}</h2>"
    if result.checks:
        body += _table(
            ["Result", "Table", "Column", "Check", "Detail"],
            [[c.status, c.table, c.column, c.name, c.detail] for c in result.checks],
        )
    body += "<h2>Before you share the masked database</h2><ul>"
    body += "".join(f"<li>{html.escape(a)}</li>" for a in result.advice) + "</ul>"
    path.write_text(_page("Data masking run report", body), encoding="utf-8")
