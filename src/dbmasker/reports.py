"""Reports about discovery, plans and jobs. They hold names, counts and states, never data values."""

from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
import re
import zipfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from dbmasker import __version__
from dbmasker.detect.coverage import Manifest, assess
from dbmasker.detect.rules import BY_ID
from dbmasker.engine.release import OUTSIDE, PSEUDONYMS
from dbmasker.models import MaskPlan
from dbmasker.report import coverage_rows

RISK = {"critical": "CRITICAL", "high": "HIGH", "normal": "MEDIUM", "low": "LOW"}


@dataclass
class Section:
    title: str
    headers: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    text: list[str] = field(default_factory=list)


@dataclass
class Report:
    title: str
    source: str
    sections: list[Section] = field(default_factory=list)
    created: str = field(default_factory=lambda: dt.datetime.now().isoformat(timespec="seconds"))


@dataclass
class Facts:
    """What is known. Missing parts are named in the report, not invented."""

    source: str = ""
    scan: dict = field(default_factory=dict)  # engine.history.scan_data
    job: dict = field(default_factory=dict)  # engine.history.job_data
    plan: MaskPlan | None = None
    server: dict[str, str] = field(default_factory=dict)
    steps: list[tuple[str, str, str]] = field(default_factory=list)  # connection diagnostics


def category_label(category: str) -> str:
    return BY_ID[category].label if category in BY_ID else category


def _missing(what: str) -> Section:
    return Section("Not available", text=[f"No {what} is available for this report."])


def _findings(facts: Facts) -> Section:
    return Section("Sensitive columns", ["Schema", "Table", "Column", "Type", "Category", "Risk", "Confidence",
                                         "Evidence", "Rows (estimate)", "Suggested method"],
                   [[f["schema"], f["table"], f["column"], f["data_type"], category_label(f["category"]),
                     RISK.get(f["sensitivity"], "UNKNOWN"), f"{f['score']:.0%}", f["evidence"], f["row_estimate"],
                     f["method"]] for f in facts.scan["findings"]])


def _inventory(facts: Facts) -> list[Section]:
    return [_findings(facts)] if facts.scan else [_missing("scan")]


def _risk(facts: Facts) -> list[Section]:
    if not facts.scan:
        return [_missing("scan")]
    by_risk = facts.scan["by_risk"]
    tables: dict[str, Counter] = {}
    for f in facts.scan["findings"]:
        tables.setdefault(f"{f['schema']}.{f['table']}", Counter())[f["sensitivity"]] += 1
    order = sorted(tables.items(), key=lambda x: (-x[1]["critical"], -x[1]["high"], x[0]))
    return [Section("Columns by risk", ["Risk", "Columns"], [[v, by_risk.get(k, 0)] for k, v in RISK.items()]),
            Section("Tables by risk", ["Table", *RISK.values()], [[t, *(c[k] for k in RISK)] for t, c in order])]


def _coverage(facts: Facts) -> list[Section]:
    if not facts.scan:
        return [_missing("scan")]
    manifest = Manifest.from_dict(facts.scan["manifest"])
    return [
        Section("Scope", text=[f"Status: {facts.scan['status']}", f"Mode: {manifest.mode}, sample {manifest.sample}",
                               f"Schemas: {', '.join(manifest.schemas) or 'all visible'}",
                               "A sampled column without a finding is not proven to be free of sensitive data."]),
        Section("Tables by state", ["State", "Tables"], [list(x) for x in sorted(manifest.totals().items())]),
        Section("Coverage", ["Schema", "Table", "Column", "Type", "Status", "Values examined", "Rows (estimate)",
                             "Detail"], coverage_rows(manifest))]


def _plan(facts: Facts) -> list[Section]:
    plan = facts.plan
    if plan is None or not plan.rule_count():
        return [_missing("masking plan")]
    ready = assess(plan)
    return [
        Section("State", text=["Ready to be validated" if ready.ready else "Not ready", *ready.coverage,
                               *ready.decisions]),
        Section("Rules", ["Schema", "Table", "Column", "Category", "Method", "Parameters"],
                [[t.schema, t.table, r.column, category_label(r.category), r.method,
                  ", ".join(f"{k}={len(v) if isinstance(v, list) else v}" for k, v in r.params.items())]
                 for t in plan.tables for r in t.rules])]


def _execution(facts: Facts) -> list[Section]:
    job = facts.job
    if not job:
        return [_missing("job")]
    return [
        Section("Job", text=[f"Job {job['job_id']}: {job['status']}", f"Started {job['started']}, "
                             f"finished {job['finished']}", f"Database: {job.get('source', '')}"]),
        Section("Context", ["Item", "Value"], [[k.replace("_", " "), _plain(v)]
                                               for k, v in (job.get("context") or {}).items()]),
        Section("Tables", ["Table", "Status", "Rows", "Seconds", "Strategy", "Error"],
                [[t["table"], t["status"], t["rows"], t["seconds"], t["strategy"], t["error"]] for t in job["tables"]]),
        Section("Messages", ["Level", "Table", "Message"],
                [[i["level"], i["table"], i["message"]] for i in job.get("issues", [])])]


def _verification(facts: Facts) -> list[Section]:
    job = facts.job
    if not job:
        return [_missing("job")]
    release = job.get("release") or {}
    return [
        Section("Release decision", text=[
            "READY FOR APPROVED USE" if release.get("ready") else "NOT READY", f"Verification: {job['verification']}",
            *release.get("reasons", []), *release.get("remediation", []), PSEUDONYMS, OUTSIDE]),
        Section("Checks", ["Result", "Table", "Column", "Check", "Detail"],
                [[c["status"].upper(), c["table"], c["column"], c["name"], c["detail"]] for c in job["checks"]])]


def _failed(facts: Facts) -> list[Section]:
    found = []
    if facts.scan:
        found.append(Section("Not scanned", ["Object", "Status", "Reason"],
                             [[x["object"], x["status"], x["reason"]] for x in facts.scan["failed"]]))
    if facts.job:
        found.append(Section("Not masked", ["Table", "Status", "Error"],
                             [[t["table"], t["status"], t["error"]] for t in facts.job["tables"]
                              if t["status"] not in ("done", "preview")]))
    return found or [_missing("scan or job")]


def _exceptions(facts: Facts) -> list[Section]:
    found = []
    if facts.plan is not None:
        found.append(Section("Excluded from masking", ["Schema", "Table", "Column", "Reason"],
                             [[e["schema"], e["table"], e.get("column") or "(whole table)", e.get("reason", "")]
                              for e in facts.plan.exclusions]))
        ready = assess(facts.plan)
        found.append(Section("Open decisions", text=[*ready.decisions, *ready.unresolved] or ["None"]))
    accepted = (facts.job.get("context") or {}).get("accepted_risks") or []
    found.append(Section("Risks accepted in the target approval", text=accepted or ["None recorded"]))
    return found


def _compatibility(facts: Facts) -> list[Section]:
    if not facts.server and not facts.steps:
        return [_missing("connection")]
    return [Section("Server", ["Item", "Value"], [[k, v] for k, v in facts.server.items()]),
            Section("Diagnostics", ["Check", "Result", "Detail"], [list(s) for s in facts.steps])]


def _summary(facts: Facts) -> list[Section]:
    scan, job, plan = facts.scan, facts.job, facts.plan
    rows: list[list[Any]] = [["Database", facts.source or "not connected"]]
    if scan:
        rows += [["Scan status", scan["status"]], ["Tables scanned", scan["tables"]],
                 ["Columns seen", scan["columns"]], ["Sensitive columns", len(scan["findings"])],
                 ["Critical columns", scan["by_risk"].get("critical", 0)], ["Failed objects", len(scan["failed"])]]
    else:
        rows.append(["Scan status", "no scan"])
    rows.append(["Planned columns", plan.rule_count() if plan else 0])
    if job:
        rows += [["Last job", f"{job['job_id']}: {job['status']}"], ["Rows masked", sum(t["rows"] for t in job["tables"])],
                 ["Verification", job["verification"]],
                 ["Ready for approved use", "yes" if (job.get("release") or {}).get("ready") else "no"]]
    else:
        rows.append(["Last job", "none"])
    found = [Section("Key figures", ["Item", "Value"], rows)]
    if scan:
        found.append(Section("Categories", ["Category", "Columns"],
                             [[category_label(k), v] for k, v in Counter(scan["by_category"]).most_common()]))
    found.append(Section("Limits", text=[PSEUDONYMS, OUTSIDE]))
    return found


KINDS: dict[str, tuple[str, Callable[[Facts], list[Section]]]] = {
    "summary": ("Executive summary", _summary), "inventory": ("Sensitive data inventory", _inventory),
    "risk": ("Risk assessment", _risk), "coverage": ("Scan coverage", _coverage), "plan": ("Masking plan", _plan),
    "execution": ("Execution", _execution), "verification": ("Verification", _verification),
    "failed": ("Failed objects", _failed), "exceptions": ("Exceptions", _exceptions),
    "compatibility": ("Compatibility", _compatibility),
}


def build(kind: str, facts: Facts) -> Report:
    title, make = KINDS[kind]
    return Report(title, facts.source, make(facts))


def _plain(value: Any) -> str:
    if isinstance(value, dict):
        return ", ".join(f"{k}: {v}" for k, v in value.items())
    return ", ".join(map(_plain, value)) if isinstance(value, list) else str(value)


def _safe(value: Any) -> Any:
    """Spreadsheets run texts that start like a formula. Numbers stay numbers."""
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") else text


# -- formats -------------------------------------------------------------------------
def to_html(report: Report) -> str:
    """Simple markup: it is also what the PDF is made from."""
    esc = html.escape
    parts = [f"<h1>{esc(report.title)}</h1><p>{esc(report.source)}<br>{report.created}, DB Masker {__version__}</p>"]
    for s in report.sections:
        parts.append(f"<h2>{esc(s.title)}</h2>")
        parts += [f"<p>{esc(t)}</p>" for t in s.text]
        if s.headers:
            head = "".join(f'<th align="left">{esc(h)}</th>' for h in s.headers)
            body = "".join("<tr>" + "".join(f"<td>{esc(str(x))}</td>" for x in row) + "</tr>" for row in s.rows)
            parts.append(f'<table border="1" cellspacing="0" cellpadding="4" width="100%"><tr>{head}</tr>{body}</table>'
                         if s.rows else "<p>None.</p>")
    style = ("body{font-family:'Segoe UI',Arial,sans-serif;font-size:10pt;margin:24px;color:#0F172A}"
             "table{border-collapse:collapse;border-color:#DCE3EC}th{background:#F1F5F9}h2{margin-top:20px}"
             "td{overflow-wrap:anywhere}")
    return (f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>{esc(report.title)}</title>'
            f"<style>{style}</style></head><body>{''.join(parts)}</body></html>")


def to_json(report: Report) -> str:
    return json.dumps({"title": report.title, "source": report.source, "created": report.created,
                       "tool": __version__, "sections": [vars(s) for s in report.sections]}, indent=2, default=str)


def to_csv(report: Report) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerows([[_safe(report.title)], [_safe(report.source)], [report.created]])
    for s in report.sections:
        writer.writerows([[], [_safe(s.title)], *([_safe(t)] for t in s.text)])
        if s.headers:
            writer.writerows([s.headers, *([_safe(x) for x in row] for row in s.rows)])
    return out.getvalue()


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_NS = "http://schemas.openxmlformats.org"


def _cell(value: Any, style: int = 0) -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"<c><v>{value}</v></c>"
    # an inline string is never a formula, whatever it starts with
    text = escape(_CONTROL.sub("", str(value))[:32000])
    return f'<c t="inlineStr" s="{style}"><is><t xml:space="preserve">{text}</t></is></c>'


def to_xlsx(report: Report, path: Path) -> None:
    """A plain workbook: one sheet for each section."""
    sheets, names = [], []
    for number, s in enumerate(report.sections, 1):
        rows = [[(_cell(t))] for t in s.text]
        if s.headers:
            rows += [[_cell(h, 1) for h in s.headers], *([_cell(x) for x in row] for row in s.rows)]
        body = "".join(f"<row>{''.join(r)}</row>" for r in rows[:1_048_576])
        width = '<cols><col min="1" max="12" width="24" customWidth="1"/></cols>'
        sheets.append(f'<worksheet xmlns="{_NS}/spreadsheetml/2006/main">{width}<sheetData>{body}</sheetData></worksheet>')
        names.append(f"{number} {re.sub(r'[^A-Za-z0-9 ]', '', s.title)}"[:31])
    head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    kind = "application/vnd.openxmlformats-officedocument.spreadsheetml"
    office = f"{_NS}/officeDocument/2006/relationships"
    parts = {
        "[Content_Types].xml": f'<Types xmlns="{_NS}/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/xl/workbook.xml" ContentType="{kind}.sheet.main+xml"/>'
        f'<Override PartName="/xl/styles.xml" ContentType="{kind}.styles+xml"/>' + "".join(
            f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="{kind}.worksheet+xml"/>'
            for i in range(1, len(sheets) + 1)) + "</Types>",
        "_rels/.rels": f'<Relationships xmlns="{_NS}/package/2006/relationships">'
        f'<Relationship Id="r1" Type="{office}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<workbook xmlns="{_NS}/spreadsheetml/2006/main" xmlns:r="{office}"><sheets>' + "".join(
            f'<sheet name="{escape(n)}" sheetId="{i}" r:id="s{i}"/>' for i, n in enumerate(names, 1))
        + "</sheets></workbook>",
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{_NS}/package/2006/relationships">' + "".join(
            f'<Relationship Id="s{i}" Type="{office}/worksheet" Target="worksheets/sheet{i}.xml"/>'
            for i in range(1, len(sheets) + 1))
        + f'<Relationship Id="st" Type="{office}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": f'<styleSheet xmlns="{_NS}/spreadsheetml/2006/main">'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill></fills>'
        "<borders count=\"1\"><border/></borders><cellStyleXfs count=\"1\"><xf/></cellStyleXfs>"
        '<cellXfs count="2"><xf fontId="0"/><xf fontId="1" applyFont="1"/></cellXfs></styleSheet>',
        **{f"xl/worksheets/sheet{i}.xml": x for i, x in enumerate(sheets, 1)},
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as book:
        for name, content in parts.items():
            book.writestr(name, head + content)


def write(report: Report, path: str | Path) -> None:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        to_xlsx(report, path)
    elif suffix == ".csv":
        path.write_text(to_csv(report), encoding="utf-8-sig", newline="")
    elif suffix == ".json":
        path.write_text(to_json(report), encoding="utf-8")
    else:
        path.write_text(to_html(report), encoding="utf-8")
