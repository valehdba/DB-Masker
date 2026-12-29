"""Opt-in discovery profile for telecom databases in Azerbaijan.

It adds categories and value patterns to the general rules. Whatever could also
be a technical identifier is reported for review instead of being planned.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from dbmasker.detect import validators as v
from dbmasker.detect.rules import BY_ID, TELECOM, Category, _t, match_name, normalize
from dbmasker.models import Column, Finding, Table

ID = "az_telecom"
_PHONE_NAMES = re.compile(_t(
    "msisdn", "dn_num", "dn_number", "gsm_no", "gsm_number", "a_number", "b_number", "a_num", "b_num",
    "cli", "calling_no", "called_no", "calling_number", "called_number", "caller_no", "subscriber_no", "abone_nomresi",
    "nomre", "telefon_nomresi"))
#: Names of numbers that only look like phones or devices.
_TECHNICAL = re.compile(r"_(order|invoice|payment|transaction|txn|batch|sequence|seq|timestamp|ts|date|time|amount|qty|"
                        r"count|total|version|row|request|event|log)_")
_FIN_CONTEXT = re.compile(_t("fin", "fin_kod", "fin_code", "passport", "seriya", "serial_no", "id_card", "voen",
                             "ad", "soyad", "ata_adi", "first_name", "last_name", "birth_date", "dogum_tarixi"))
_PARTNERS = (("latitude", "longitude"), ("lat", "lon"), ("lat", "lng"))
_MIN_VALUES = 5


def _finding(table: Table, column: Column, category: Category, score: float, action: str, reasons: list[str],
             matches: int, examined: int, method: str = "", params: dict | None = None) -> Finding:
    confidence = "High" if score >= 0.8 else ("Medium" if score >= 0.6 else "Low")
    evidence = f"{matches} of {examined} values match" if examined else "column name only"
    return Finding(
        schema=table.schema, table=table.name, column=column.name, data_type=column.data_type,
        category=category.id, confidence=confidence, score=round(score, 2),
        evidence=f"{evidence} ({', '.join(reasons)})", method=method or category.method, advice=category.advice,
        row_estimate=table.row_estimate, params=dict(params if params is not None else category.params),
        sensitivity=category.sensitivity, action=action, reasons=reasons, matches=matches, examined=examined,
    )


def _pin(table: Table, column: Column, texts: Sequence[str]) -> Finding:
    """PIN is the personal code (FIN) in some systems and a secret in others."""
    fin = sum(v.is_az_fin(t.upper()) for t in texts)
    short = sum(t.isdigit() and 4 <= len(t) <= 6 for t in texts)
    names = "".join(normalize(c.name) for c in table.columns if c.name != column.name)
    if texts and fin >= 0.8 * len(texts):
        return _finding(table, column, BY_ID["national_id"], 0.9, "mask", ["name:pin", "value:fin"], fin, len(texts))
    if texts and short >= 0.8 * len(texts) and not _FIN_CONTEXT.search(names) and re.search(
            r"_(puk|puk1|puk2|iccid|sim|login|user|username|password)_", names):
        return _finding(table, column, BY_ID["password"], 0.8, "mask", ["name:pin", "context:authentication"],
                        short, len(texts), method="format_preserving", params={})
    return _finding(table, column, BY_ID["ambiguous_pin"], 0.7, "review", ["name:pin", "ambiguous"], 0, len(texts))


def _partner(table: Table, column: Column) -> str:
    here = normalize(column.name)
    for a, b in _PARTNERS:
        for one, other in ((a, b), (b, a)):
            if f"_{one}_" in here:
                wanted = here.replace(f"_{one}_", f"_{other}_")
                for candidate in table.columns:
                    if normalize(candidate.name) == wanted:
                        return candidate.name
    return ""


def analyze(table: Table, column: Column, texts: Sequence[str]) -> tuple[bool, Finding | None]:
    """``(decided, finding)``. Undecided columns go on to the general rules."""
    name, total = normalize(column.name), len(texts)
    technical = bool(_TECHNICAL.search(name))
    if re.search(r"_pin(_code|_kod)?_", name) and column.kind in ("string", "int", "decimal"):
        return True, _pin(table, column, texts)

    phones = sum(v.is_az_mobile(t) for t in texts)
    general = match_name(column.name, table.name)
    if column.kind in ("string", "int", "decimal") and (_PHONE_NAMES.search(name) or general and general[0].id == "phone"):
        valid = sum(v.az_number(t) is not None for t in texts)
        if not texts:
            return True, _finding(table, column, BY_ID["phone"], 0.7, "mask", ["name:phone"], 0, 0, "msisdn",
                                  {"other": "fail"})
        reasons = ["name:phone", "value:az_number"] if valid else ["name:phone", "value:other_format"]
        if valid == total:
            return True, _finding(table, column, BY_ID["phone"], 0.7 + 0.3 * valid / total, "mask", reasons, valid,
                                  total, "msisdn", {"other": "fail"})
        # foreign numbers, short codes or a lost leading zero: a person decides what happens to them
        reasons.append("value:mixed_formats")
        return True, _finding(table, column, BY_ID["phone"], 0.7, "review", reasons, valid, total, "msisdn",
                              {"other": "phone"})

    for category in TELECOM:
        if column.kind not in category.kinds or not re.search(category.names, name):
            continue
        if category.id == "coordinates":
            other = _partner(table, column)
            reasons = ["name:coordinate", "pair:" + other if other else "pair:missing"]
            return True, _finding(table, column, category, 0.8, "block", reasons, 0, total)
        if category.id in ("customer_key", "cell"):
            return True, _finding(table, column, category, 0.7, "review", [f"name:{category.id}", "technical_key"], 0,
                                  total)
        good = sum(bool(category.validator and category.validator(t)) for t in texts)
        if total and good < total:
            return True, _finding(table, column, category, 0.7, "review",
                                  [f"name:{category.id}", "value:invalid_format"], good, total)
        return True, _finding(table, column, category, 0.7 + (0.3 if good else 0), "mask",
                              [f"name:{category.id}"] + (["value:valid"] if good else []), good, total)

    comment = match_name(column.comment, table.name) if column.comment else None
    words = normalize(column.comment) if column.comment else ""
    if general is None and column.kind in ("string", "int", "decimal") and (
            _PHONE_NAMES.search(words) or comment and comment[0].id == "phone"):
        return True, _finding(table, column, BY_ID["phone"], 0.6 + (0.3 * phones / total if total else 0), "review",
                              ["comment:phone"], phones, total, "msisdn", {"other": "phone"})
    if general is None and comment and comment[0].id != "free_text" and column.kind in comment[0].kinds:
        return True, _finding(table, column, comment[0], 0.6, "review", [f"comment:{comment[0].id}"], 0, total)
    if general is not None or total < _MIN_VALUES or column.kind not in ("string", "int", "decimal"):
        return False, None

    # no helpful name: judge by the values, and only ever for review unless the notation is explicit
    if phones >= 0.8 * total:
        explicit = sum(t.startswith(("+", "00994", "0")) for t in texts) == total
        if explicit and not technical:
            return True, _finding(table, column, BY_ID["phone"], 0.45 + 0.4 * phones / total, "mask",
                                  ["value:az_number"], phones, total, "msisdn",
                                  {"other": "fail" if phones == total else "phone"})
        reasons = ["value:az_number_without_plus"] + (["name:technical"] if technical else [])
        return True, _finding(table, column, BY_ID["phone"], 0.5 if technical else 0.6, "review", reasons, phones,
                              total, "msisdn", {"other": "phone"})
    if not technical:
        for category_id in ("eid", "iccid", "imei"):
            category = BY_ID[category_id]
            good = sum(bool(category.validator and category.validator(t)) for t in texts)
            if good >= 0.95 * total and len(set(texts)) >= min(total, 5):
                return True, _finding(table, column, category, 0.6, "review", [f"value:{category_id}"], good, total)
    return False, None
