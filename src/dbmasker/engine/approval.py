"""Plans that may be executed: complete evidence, taken from this database, unchanged since.

A plan carries the manifest of the scan it is based on and a keyed seal over
manifest, rules and exclusions. Editing the file breaks the seal. Readiness is
always worked out from the evidence, and the evidence is compared with the
connected database again right before it is changed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from dbmasker import secretstore
from dbmasker.appdirs import write_json_atomic
from dbmasker.db.base import Adapter
from dbmasker.db.checks import Identity
from dbmasker.detect.coverage import Readiness, assess, table_fingerprint
from dbmasker.detect.scanner import ScanResult, scan
from dbmasker.engine.targets import Target
from dbmasker.errors import InputError
from dbmasker.masking.methods import rule_from
from dbmasker.models import MaskPlan, Table

VERSION = 2
_LEVELS = {"Low": 0, "Medium": 1, "High": 2}


def _content(plan: MaskPlan) -> bytes:
    data = plan.to_dict()
    part = {k: data[k] for k in ("version", "manifest", "exclusions", "tables")}
    return json.dumps(part, sort_keys=True, ensure_ascii=True).encode()


def _seal_key(by: str, salt: str, passphrase: str) -> bytes | None:
    if by == "store":
        raw = secretstore.get("plan-seal")
        return bytes.fromhex(raw) if raw else None
    if by == "passphrase" and passphrase:
        return hashlib.scrypt(passphrase.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
    return None


def seal(plan: MaskPlan, passphrase: str = "") -> MaskPlan:
    """Mark the plan as reviewed in its present form. Without any key it stays an unsealed draft.

    A given passphrase is enough: the credential store may ask on a desktop nobody is sitting at.
    """
    plan.version = VERSION
    by, salt = "store", ""
    if passphrase or secretstore.get_or_create("plan-seal") is None:
        by, salt = "passphrase", secrets.token_hex(16)
    key = _seal_key(by, salt, passphrase)
    if key is None:
        plan.seal, plan.status = {}, "draft"
        return plan
    plan.seal = {"by": by, "salt": salt, "mac": hmac.new(key, _content(plan), hashlib.sha256).hexdigest()}
    plan.status = "ready" if assess(plan).ready else "draft"
    return plan


def sealed(plan: MaskPlan, passphrase: str = "") -> bool:
    if plan.version != VERSION or not plan.seal.get("mac"):
        return False
    try:
        key = _seal_key(plan.seal.get("by", ""), plan.seal.get("salt", ""), passphrase)
    except ValueError:
        return False
    return key is not None and hmac.compare_digest(
        hmac.new(key, _content(plan), hashlib.sha256).hexdigest(), plan.seal["mac"])


def load_plan(path: str | Path) -> MaskPlan:
    try:
        return MaskPlan.from_dict(json.loads(Path(path).read_text(encoding="utf-8-sig")))
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise InputError(f"{path} is not a valid masking plan ({type(exc).__name__})") from None


def save_plan(plan: MaskPlan, path: str | Path) -> None:
    write_json_atomic(Path(path).absolute(), plan.to_dict())


def set_aside(path: str | Path) -> Path | None:
    """Move an existing plan away before a scan, so that it cannot be taken for the new result."""
    path = Path(path)
    if not path.exists():
        return None
    number = 1
    while (kept := path.with_name(f"{path.stem}.previous-{number}{path.suffix}")).exists():
        number += 1
    os.replace(path, kept)
    return kept


def parse_exclusions(items: Iterable[str]) -> list[dict[str, str]]:
    """``schema.table=reason`` or ``schema.table.column=reason``."""
    found = []
    for item in items:
        name, _, reason = item.partition("=")
        parts = [p.strip() for p in name.split(".")]
        if len(parts) not in (2, 3) or not all(parts) or not reason.strip():
            raise InputError(f"'{name}': write schema.table=reason or schema.table.column=reason")
        found.append({"schema": parts[0], "table": parts[1], "column": parts[2] if len(parts) == 3 else "",
                      "reason": reason.strip()})
    return found


def plan_from_scan(result: ScanResult, min_confidence: str = "Medium",
                   exclusions: Iterable[dict[str, str]] = ()) -> MaskPlan:
    plan = MaskPlan(manifest=json.loads(json.dumps(result.manifest.to_dict())), exclusions=list(exclusions))
    tables = {(t.schema, t.name): t for t in result.tables}
    for f in result.findings:
        if f.action == "mask" and _LEVELS[f.confidence] >= _LEVELS[min_confidence]:
            if not plan.excluded(f.schema, f.table, f.column):
                plan.add(f.schema, f.table, rule_from(tables[(f.schema, f.table)].column(f.column), f))
    return plan


def revalidate(adapter: Adapter, plan: MaskPlan, passphrase: str = "", exclusions: Iterable[dict[str, str]] = (),
               progress: Callable[[int, int, str], None] | None = None, cancel: threading.Event | None = None,
               sample: int = 200, deep: Iterable[str] = (), schemas: list[str] | None = None) -> MaskPlan:
    """Scan again and attach the new evidence to the rules of a reviewed, edited or older plan."""
    old: dict[str, Any] = plan.manifest
    merged = {(e["schema"], e["table"], e.get("column", "")): e for e in [*plan.exclusions, *exclusions]}
    scope = schemas or list(old.get("schemas") or [])
    if not scope and not old:
        scope = sorted({t.schema for t in plan.tables})
    result = scan(adapter, scope or None, sample or 200, progress, cancel, profile=old.get("profile", ""),
                  mode=old.get("mode") if old.get("mode") in ("quick", "spread") else "spread", deep=deep,
                  inventory=old.get("inventory") or [], exclusions=merged.values(),
                  tables=old.get("only_tables") or [])
    fresh = MaskPlan(MaskPlan.from_dict(plan.to_dict()).tables,
                     manifest=json.loads(json.dumps(result.manifest.to_dict())), exclusions=list(merged.values()))
    return seal(fresh, passphrase)


def check_evidence(plan: MaskPlan, identity: Identity, target: Target | None, tables: list[Table],
                   passphrase: str = "") -> tuple[list[tuple[str, str, str]], Readiness]:
    """``([(kind, table, problem)], readiness)`` for a plan that is about to be executed."""
    readiness = assess(plan)
    if not plan.manifest:
        return [("plan", "-", "this plan was made by an older version or by hand and has no scan evidence: "
                              "run 'dbmasker revalidate', or Revalidate on the Plan page")], readiness
    if not sealed(plan, passphrase):
        return [("plan", "-", "the plan was changed after it was approved, or was approved on another computer: "
                              "review it, then revalidate it")], readiness
    problems = [("coverage", "-", text) for text in [*readiness.coverage, *readiness.decisions]]
    saved = plan.manifest.get("identity") or {}
    if (saved.get("engine"), saved.get("fields")) != (identity.engine, identity.fields):
        problems.append(("plan", "-", "the plan was made for another database: scan this one"))
    elif saved.get("node") != identity.node and (target is None or saved.get("node") not in target.nodes):
        problems.append(("plan", "-", "the plan was scanned on another server than the approved target: "
                                      "revalidate it here"))
    scanned = {(t["schema"], t["table"]): t for t in plan.manifest.get("tables", [])}
    present = {(t.schema, t.name): t for t in tables}
    only = {name.casefold() for name in plan.manifest.get("only_tables") or []}
    if only:  # the scope was a list of tables: others were never part of it
        present = {k: t for k, t in present.items() if t.full_name.casefold() in only}
    for key, entry in scanned.items():
        if not entry.get("fingerprint"):
            continue
        name = ".".join(key)
        if key not in present:
            problems.append(("plan", name, "was scanned but is gone: revalidate the plan"))
        elif table_fingerprint(present[key]) != entry["fingerprint"]:
            problems.append(("plan", name, "its columns changed since the scan: revalidate the plan"))
    for key in present:
        if key not in scanned:
            problems.append(("plan", ".".join(key), "was created or became visible after the scan: "
                                                    "revalidate the plan"))
    return problems, readiness
