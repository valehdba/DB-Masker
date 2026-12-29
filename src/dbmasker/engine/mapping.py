"""Shared mapping profiles: equal pseudonyms across jobs, databases and engines.

The profile file is not secret. It names a key that lives elsewhere and pins
everything that influences the result. The key that recovers one interrupted job
(see ``state.py``) is a different one and never enters a profile.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from dbmasker import secretstore
from dbmasker.appdirs import write_json_atomic
from dbmasker.errors import PolicyError
from dbmasker.masking import lists
from dbmasker.masking.contract import ALGORITHM, NORMALIZATION, Contract
from dbmasker.masking.methods import METHODS
from dbmasker.models import MaskPlan, Table

#: These give the same result without a key, or keep parts of the value in place.
_KEYLESS = ("nullify", "fixed", "redact", "date_year", "document", "text_scrub")


@dataclass
class MappingProfile:
    name: str
    scope: str  # tenant or refresh this mapping belongs to
    version: int
    key_ref: str  # env:NAME, file:/path or keyring:NAME
    key_check: str
    policy: dict[str, dict] = field(default_factory=dict)
    #: [{"domain": ..., "approved_by": ..., "columns": ["alias:schema.table.column"]}]
    groups: list[dict] = field(default_factory=list)
    algorithm: int = ALGORITHM
    normalization: int = NORMALIZATION
    created: str = ""

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()

    def contract(self) -> Contract:
        return Contract(self.policy)

    def reference(self) -> dict:
        """What a job, a plan or a report may say about the mapping."""
        return {"name": self.name, "scope": self.scope, "version": self.version, "digest": self.digest()}


def _decode(raw: str) -> bytes:
    raw = raw.strip()
    try:
        return bytes.fromhex(raw)
    except ValueError:
        pass
    try:
        return base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        raise PolicyError("the mapping key must be hexadecimal or base64 text") from None


def read_key(reference: str) -> bytes:
    kind, _, name = reference.partition(":")
    if kind == "env":
        raw = os.environ.get(name)
    elif kind == "keyring":
        raw = secretstore.get(name)
    elif kind == "file":
        path = Path(name)
        if not path.is_file():
            raise PolicyError(f"the mapping key {reference} does not exist")
        if os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise PolicyError(f"the key file {name} is readable by other users: chmod 600 it")
        raw = path.read_text(encoding="ascii", errors="replace")
    else:
        raise PolicyError("a key reference is env:NAME, file:/path or keyring:NAME")
    if not raw:
        raise PolicyError(f"the mapping key {reference} is not available")
    key = _decode(raw)
    if len(key) < 32 or len(set(key)) < 12:
        raise PolicyError("the mapping key is too weak: use 32 random bytes (openssl rand -hex 32)")
    return key


def _check(key: bytes) -> str:
    return hmac.new(key, b"dbmasker mapping key check", hashlib.sha256).hexdigest()[:24]


def derive(profile: MappingProfile) -> bytes:
    """The masking key of this profile. Fails when anything it was made for has changed."""
    if (profile.algorithm, profile.normalization) != (ALGORITHM, NORMALIZATION):
        raise PolicyError(
            f"mapping profile '{profile.name}' was made for algorithm {profile.algorithm} and normalization "
            f"{profile.normalization}, this version uses {ALGORITHM} and {NORMALIZATION}: results would differ")
    key = read_key(profile.key_ref)
    if not hmac.compare_digest(_check(key), profile.key_check):
        raise PolicyError(f"the key at {profile.key_ref} is not the one of mapping profile "
                          f"'{profile.name}' version {profile.version}")
    info = json.dumps(["dbmasker mapping", profile.scope, profile.version, profile.algorithm,
                       profile.normalization]).encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(key)


def _policy_entry(method: str, params: dict) -> dict:
    params = {**METHODS[method].params, **{k: x for k, x in params.items() if k != "group"}}
    if method == "custom_list":
        values = lists.resolve(str(params.get("list", "")))
        params["list_digest"] = hashlib.sha256("\n".join(values).encode()).hexdigest()
    return {"method": method, "params": params}


def create(path: str | Path, name: str, scope: str, version: int, key_ref: str, plan: MaskPlan) -> MappingProfile:
    if not name.strip() or not scope.strip() or version < 1:
        raise PolicyError("a mapping profile needs a name, a scope and a version from 1")
    if Path(path).exists():
        raise PolicyError(f"{path} exists. A profile never changes: write a new version to a new file")
    policy: dict[str, dict] = {}
    for table in plan.tables:
        for rule in table.rules:
            for part in [rule, *_document_rules(rule)]:
                if part.method in _KEYLESS:
                    continue
                domain = str(part.params.get("group") or part.category)
                if not domain:
                    raise PolicyError(f"{table.full_name}.{rule.column} has no category: it cannot be shared")
                entry = _policy_entry(part.method, part.params)
                if policy.setdefault(domain, entry) != entry:
                    raise PolicyError(f"domain '{domain}' is masked in different ways in this plan: choose one")
    profile = MappingProfile(name, scope, version, key_ref, _check(read_key(key_ref)), policy,
                             created=dt.date.today().isoformat())
    write_json_atomic(Path(path), asdict(profile))
    return profile


def load(path: str | Path) -> MappingProfile:
    try:
        return MappingProfile(**json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError) as exc:
        raise PolicyError(f"mapping profile {path} cannot be read ({type(exc).__name__})") from None


def _document_rules(rule):
    from dbmasker.models import MaskRule

    return [MaskRule(f["path"], f["method"], dict(f.get("params") or {}), f.get("category", ""))
            for f in rule.params.get("fields") or []] if rule.method == "document" else []


def _output_length(method: str, params: dict) -> int | None:
    """Longest result of methods whose output does not follow the input."""
    longest = {name: max(map(len, values)) for name, values in lists.BUILTIN.items()}
    if method == "custom_list":
        return max(map(len, lists.resolve(str(params.get("list", "")))))
    return {
        "email": longest["first_names"] + 14 + len(str(params.get("domain", "example.com"))),
        "hash": min(64, max(8, int(params.get("length", 32) or 32))),
        "first_name": longest["first_names"], "last_name": longest["last_names"],
        "full_name": longest["first_names"] + 1 + longest["last_names"], "city": longest["cities"],
        "company": longest["companies"], "address": 6 + longest["streets"] + longest["cities"], "tckn": 11,
    }.get(method)


def check_plan(profile: MappingProfile, plan: MaskPlan, tables: dict[tuple[str, str], Table],
               alias: str = "") -> list[tuple[str, str]]:
    """``(table, problem)`` for everything that would break the shared mapping. Nothing is written yet."""
    problems = []
    planned: dict[str, str] = {}
    for item in plan.tables:
        table = tables.get((item.schema, item.table))
        for rule in item.rules:
            planned[f"{item.full_name}.{rule.column}"] = str(rule.params.get("group") or rule.category)
            for part in [rule, *_document_rules(rule)]:
                if part.method in _KEYLESS or part.method not in METHODS:
                    continue
                domain = str(part.params.get("group") or part.category)
                expected = profile.policy.get(domain)
                if expected is None:
                    problems.append((item.full_name, f"{part.column}: domain '{domain}' is not part of mapping "
                                                     f"profile '{profile.name}'"))
                    continue
                if _policy_entry(part.method, part.params) != expected:
                    problems.append((item.full_name, f"{part.column}: '{part.method}' or its parameters differ "
                                                     f"from the shared policy for '{domain}' ({expected['method']})"))
                column = table.column(rule.column) if table and part is rule else None
                need = _output_length(part.method, part.params)
                if column is not None and need and column.max_length is not None and column.max_length < need:
                    problems.append((item.full_name, f"{rule.column}: holds {column.max_length} characters, the "
                                                     f"shared mapping for '{domain}' needs {need}"))
    for group in profile.groups:
        if not str(group.get("approved_by", "")).strip():
            problems.append(("-", f"the column group for '{group.get('domain')}' has not been approved"))
        for entry in group.get("columns", []):
            where, _, column = entry.partition(":")
            if where != alias or not alias:
                continue
            if planned.get(column) is None:
                problems.append(("-", f"{column} belongs to the shared group '{group.get('domain')}' but is not "
                                      "in the plan"))
            elif planned[column] != group.get("domain"):
                problems.append(("-", f"{column} is planned as '{planned[column]}', its shared group is "
                                      f"'{group.get('domain')}'"))
    return problems


def suggest_groups(plans: dict[str, MaskPlan]) -> list[dict]:
    """Columns of one category in several databases. For review: ``approved_by`` stays empty."""
    found: dict[str, list[str]] = {}
    for alias, plan in plans.items():
        for table in plan.tables:
            for rule in table.rules:
                if rule.category and rule.method not in _KEYLESS:
                    found.setdefault(rule.category, []).append(f"{alias}:{table.full_name}.{rule.column}")
    return [{"domain": domain, "approved_by": "", "columns": sorted(columns)}
            for domain, columns in sorted(found.items())
            if len({c.partition(":")[0] for c in columns}) > 1]
