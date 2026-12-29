"""Build the interface catalogs from ``tools/translations/<language>.json``.

    python tools/translations.py list    # texts without a translation, as JSON
    python tools/translations.py build   # writes src/dbmasker/gui/resources/translations/*.qm
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
GUI = ROOT / "src" / "dbmasker" / "gui"
SOURCE = Path(__file__).resolve().parent / "translations"
LANGUAGES = ("az", "tr", "ru")


def dynamic() -> set[str]:
    """Texts that reach ``tr`` through a variable: titles and states defined as data."""
    from dbmasker import reports
    from dbmasker.engine import validation
    from dbmasker.gui.components import rule_dialog
    from dbmasker.gui.pages import scan
    from dbmasker.gui.services import jobs

    found = {title for title, _ in rule_dialog.GROUPS} | {title for _, title in scan.KINDS}
    found |= set(reports.RISK.values()) | set(scan.REVIEW_TONES)
    for value in (reports.KINDS, validation.GROUPS, jobs.SCAN_MODES):
        found |= set(_texts(value))
    return found | {
        "PASS", "WARNING", "BLOCK", "BLOCKED", "FAIL", "UNKNOWN", "NOT APPLICABLE", "INFO", "Completed", "Failed",
        "Interrupted", "Partially Completed", "Recovery Required", "Cancelled", "Incomplete", "sampled", "done",
        "pending", "running", "failed", "denied", "empty", "stopped", "not scanned", "rows hidden", "missing", "INCOMPLETE", "Full", "Partial", "Sampled", "Unverified",
        "READY", "COMPLETED", "FAILED", "INTERRUPTED", "RUNNING",
        "CANCELLING", "DRAFT", "APPROVED", "MANUAL REVIEW REQUIRED", "READY FOR APPROVED USE",
        "VERIFICATION FAILED", "VERIFICATION INCOMPLETE", "RECOVERY REQUIRED", "Enabled", "Disabled",
        "High", "Medium", "Low"}


def _texts(value: object) -> list[str]:
    if isinstance(value, str):
        return [value] if re.match(r"[A-Z].*[a-z]", value) else []
    if isinstance(value, dict):
        return [t for v in value.values() for t in _texts(v)]
    if isinstance(value, (list, tuple)):
        return [t for v in value for t in _texts(v)]
    return [t for v in vars(value).values() for t in _texts(v)] if hasattr(value, "__dict__") else []


def texts() -> list[str]:
    found: set[str] = set()
    for path in GUI.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "tr" and node.args:
                for part in ast.walk(node.args[0]):
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        found.add(part.value)
    return sorted((found | dynamic()) - {""})


def catalog(language: str) -> dict[str, str]:
    path = SOURCE / f"{language}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def build() -> None:
    target = GUI / "resources" / "translations"
    target.mkdir(parents=True, exist_ok=True)
    known = texts()
    for language in LANGUAGES:
        words = catalog(language)
        messages = "".join(f"<message><source>{escape(t)}</source><translation>{escape(words[t])}</translation></message>"
                           for t in known if words.get(t))
        with tempfile.TemporaryDirectory() as folder:
            ts = Path(folder) / "app.ts"
            ts.write_text(f'<?xml version="1.0" encoding="utf-8"?><!DOCTYPE TS><TS version="2.1" language="{language}">'
                          f"<context><name>DBMasker</name>{messages}</context></TS>", encoding="utf-8")
            subprocess.run(["pyside6-lrelease", str(ts), "-qm", str(target / f"dbmasker_{language}.qm")], check=True,
                           stdout=subprocess.DEVNULL)
        print(language, sum(bool(words.get(t)) for t in known), "of", len(known))


if __name__ == "__main__":
    if sys.argv[1:] == ["build"]:
        build()
    else:
        words = [catalog(language) for language in LANGUAGES]
        print(json.dumps([t for t in texts() if not all(w.get(t) for w in words)], ensure_ascii=False, indent=0))
