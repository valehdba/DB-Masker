"""Audit reports. They describe columns and methods and never contain data values."""

from __future__ import annotations

import csv
import datetime as dt
import html
import json
from dataclasses import asdict
from pathlib import Path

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


def _page(title: str, body: str) -> str:
    stamp = dt.datetime.now().isoformat(sep=" ", timespec="seconds")
    return (
        f"<!DOCTYPE html><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>{_STYLE}</style><h1>{html.escape(title)}</h1><p>Generated {stamp}</p>{body}"
    )


def _csv_safe(value: object) -> str:
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


FINDING_HEADERS = ["Schema", "Table", "Column", "Type", "Category", "Confidence", "Evidence", "Rows",
                   "Suggested method", "Advice"]


def _finding_row(f: Finding) -> list:
    return [f.schema, f.table, f.column, f.data_type, BY_ID[f.category].label, f.confidence, f.evidence,
            f.row_estimate, f.method, f.advice]


def export_findings(findings: list[Finding], path: str | Path, source: str = "") -> None:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        path.write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(FINDING_HEADERS)
            writer.writerows([[_csv_safe(x) for x in _finding_row(f)] for f in findings])
    else:
        body = f"<p>Source: {html.escape(source)}</p><p>{len(findings)} sensitive columns found.</p>"
        body += _table(FINDING_HEADERS, [_finding_row(f) for f in findings], classes=5)
        path.write_text(_page("Sensitive data discovery report", body), encoding="utf-8")


def export_job(result, path: str | Path, source: str = "") -> None:
    path = Path(path)
    data = asdict(result)
    for table in data["tables"]:
        table.pop("preview")  # holds real values
    if path.suffix.lower() == ".json":
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return
    body = f"<p>Source: {html.escape(source)}<br>Job: {html.escape(result.job_id)}<br>"
    body += f"Mode: {'dry run' if result.dry_run else 'masked'}<br>{result.started} to {result.finished}</p>"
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
    if result.checks:
        verdict = "passed" if result.verified else "FAILED"
        body += f"<h2>Verification {verdict}</h2>" + _table(
            ["Result", "Table", "Column", "Check", "Detail"],
            [[c.status, c.table, c.column, c.name, c.detail] for c in result.checks],
        )
    body += "<h2>Before you share the masked database</h2><ul>"
    body += "".join(f"<li>{html.escape(a)}</li>" for a in result.advice) + "</ul>"
    path.write_text(_page("Data masking run report", body), encoding="utf-8")
