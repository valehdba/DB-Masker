"""User-defined detection rules, and built-in rules that were switched off.

A rule is data: names, value shapes and built-in validators. There is nothing in it
that could be executed, and matching always takes one pass over a value.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from dbmasker.appdirs import data_dir, write_json_atomic
from dbmasker.detect import rules
from dbmasker.detect import validators as v
from dbmasker.detect.rules import Category, normalize
from dbmasker.errors import InputError
from dbmasker.models import Column, Finding, Table

VALIDATORS = {
    "az_phone": lambda t: v.az_number(t) is not None, "phone": v.is_phone, "email": v.is_email,
    "credit_card": v.is_credit_card, "iban": v.is_iban, "az_fin": v.is_az_fin, "passport": v.is_passport,
    "imei": v.is_imei, "imsi": v.is_imsi, "iccid": v.is_iccid, "eid": v.is_eid, "ip": v.is_ip, "mac": v.is_mac,
}
SENSITIVITIES = ("critical", "high", "normal", "low")
KINDS = ("string", "int", "decimal", "date", "datetime")
MAX_RULES = 500


@dataclass
class CustomRule:
    id: str
    label: str
    #: Words of a column name, such as ``loyalty_no``. ``*`` at an end matches any beginning or ending.
    names: list[str] = field(default_factory=list)
    #: Value shapes: ``9`` a digit, ``A`` a letter, ``X`` either, anything else itself.
    shapes: list[str] = field(default_factory=list)
    validator: str = ""
    kinds: list[str] = field(default_factory=lambda: ["string"])
    method: str = "format_preserving"
    params: dict[str, Any] = field(default_factory=dict)
    sensitivity: str = "high"
    action: str = "review"  # review | mask
    advice: str = ""
    enabled: bool = True

    def check(self) -> None:
        from dbmasker.masking.methods import METHODS

        if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", self.id):
            raise InputError("a rule id is 2 to 41 characters: small letters, digits and _")
        if not self.label.strip():
            raise InputError("a rule needs a label")
        if not self.names and not self.shapes and not self.validator:
            raise InputError("a rule needs names, value shapes or a validator")
        if self.validator and self.validator not in VALIDATORS:
            raise InputError(f"unknown validator '{self.validator}'")
        if self.sensitivity not in SENSITIVITIES or self.action not in ("review", "mask"):
            raise InputError("sensitivity or action is not valid")
        if not self.kinds or set(self.kinds) - set(KINDS):
            raise InputError(f"column types are {', '.join(KINDS)}")
        if self.method not in METHODS or not set(self.kinds) <= set(METHODS[self.method].kinds):
            raise InputError(f"method '{self.method}' does not fit the column types of this rule")
        if any(len(s) > 200 for s in self.shapes) or any(not normalize(n.strip("*")).strip("_") for n in self.names):
            raise InputError("a name or value shape is empty or too long")

    def name_matches(self, name: str) -> bool:
        text = normalize(name)
        for word in self.names:
            core = normalize(word.strip("*"))
            core = core[1:] if word.startswith("*") else core
            core = core[:-1] if word.endswith("*") else core
            if core in text:
                return True
        return False

    def value_matches(self, value: str) -> bool:
        if self.validator and VALIDATORS[self.validator](value):
            return True
        return any(_fits(shape, value) for shape in self.shapes)


def _fits(shape: str, value: str) -> bool:
    return len(shape) == len(value) and all(
        c.isdigit() if s == "9" else c.isalpha() if s == "A" else c.isalnum() if s == "X" else c == s
        for s, c in zip(shape, value, strict=True))


@dataclass
class RuleSet:
    rules: list[CustomRule] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)  # ids of built-in categories


_lock = threading.Lock()


def rules_path() -> Path:
    return data_dir() / "rules.json"


def parse(data: dict) -> RuleSet:
    try:
        found = RuleSet([CustomRule(**r) for r in data.get("rules", [])], [str(x) for x in data.get("disabled", [])])
    except (TypeError, AttributeError) as exc:
        raise InputError(f"not a valid rule file ({type(exc).__name__})") from None
    if len(found.rules) > MAX_RULES:
        raise InputError(f"more than {MAX_RULES} rules")
    seen = set()
    for rule in found.rules:
        rule.check()
        if rule.id in seen or rule.id in _BUILT_IN:
            raise InputError(f"the rule id '{rule.id}' is used twice, or belongs to a built-in rule")
        seen.add(rule.id)
    return found


def load(path: Path | None = None) -> RuleSet:
    path = path or rules_path()
    if not path.exists():
        return RuleSet()
    try:
        found = parse(json.loads(path.read_text(encoding="utf-8-sig")))
    except ValueError as exc:
        raise InputError(f"{path.name}: {exc if isinstance(exc, InputError) else 'not valid JSON'}") from None
    _register(found)
    return found


def save(rule_set: RuleSet, path: Path | None = None) -> None:
    data = {"version": 1, "rules": [asdict(r) for r in rule_set.rules], "disabled": sorted(set(rule_set.disabled))}
    parse(data)
    write_json_atomic(path or rules_path(), data)
    _register(rule_set)


_BUILT_IN = frozenset(rules.BY_ID)


def _register(rule_set: RuleSet) -> None:
    """Make the categories known to reports, plans and the desktop application."""
    with _lock:
        for rule in rule_set.rules:
            rules.BY_ID[rule.id] = Category(rule.id, rule.label, "(?!)", rule.method, rule.advice or "Custom rule.",
                                            tuple(rule.kinds), dict(rule.params))
            rules.LEVELS[rule.id] = rule.sensitivity


def match(rule_set: RuleSet, table: Table, column: Column, texts: Sequence[str]) -> Finding | None:
    """The first custom rule that fits. Names alone are weaker than names and values."""
    for rule in rule_set.rules:
        if not rule.enabled or column.kind not in rule.kinds:
            continue
        named = rule.name_matches(column.name)
        has_values = bool(rule.shapes or rule.validator)
        hits = sum(rule.value_matches(t) for t in texts) if has_values else 0
        good = bool(texts) and hits >= 0.8 * len(texts)
        if not (named and (good or not has_values or not texts) or not rule.names and good and len(texts) >= 5):
            continue
        score = 0.9 if named and good else 0.7
        category = rules.BY_ID.get(rule.id)
        return Finding(
            schema=table.schema, table=table.name, column=column.name, data_type=column.data_type, category=rule.id,
            confidence="High" if score >= 0.8 else "Medium", score=score,
            evidence=f"custom rule '{rule.label}'" + (f", {hits} of {len(texts)} values match" if hits else ""),
            method=rule.method, advice=category.advice if category else rule.advice, row_estimate=table.row_estimate,
            params=dict(rule.params), sensitivity=rule.sensitivity, action=rule.action,
            reasons=[f"custom:{rule.id}", *(["name"] if named else []), *(["value"] if hits else [])],
            matches=hits, examined=len(texts))
    return None


def duplicate(rule: CustomRule, taken: set[str]) -> CustomRule:
    number = 2
    while f"{rule.id}_{number}" in taken:
        number += 1
    return replace(rule, id=f"{rule.id}_{number}", label=f"{rule.label} (copy)", names=list(rule.names),
                   shapes=list(rule.shapes), kinds=list(rule.kinds), params=dict(rule.params))
