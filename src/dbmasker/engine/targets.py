"""The operator's list of databases that may be masked.

It lives outside of plans and is compared with what the connected server reports,
never with connection arguments. A name such as ``app_test`` proves nothing.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path

from dbmasker.appdirs import data_dir, write_json_atomic
from dbmasker.db.checks import BLOCK, UNKNOWN, Capability, Identity
from dbmasker.errors import TargetError

log = logging.getLogger("dbmasker.targets")

ENVIRONMENTS = ("isolated_clone", "disposable")
#: What a registered database is used for. Only shown: it never makes a target maskable.
STAGES = ("TEST", "UAT", "DEVELOPMENT")
PRODUCTION = "production"


@dataclass
class Target:
    alias: str
    engine: str
    environment: str
    fields: dict[str, str]
    nodes: list[dict[str, str]]  # approved cluster members
    role: str = "primary"
    approved_by: str = ""
    approved_at: str = ""
    expires: str = ""  # ISO date
    #: Who confirmed that outbound jobs, links and external replication cannot reach other systems.
    isolation: str = ""
    #: check name -> reason, for findings the operator accepts on this copy
    acknowledged: dict[str, str] = field(default_factory=dict)
    stage: str = "TEST"


def environment_of(identity: Identity) -> str:
    """From the server's own answer and the operator's list, never from a name."""
    if identity.role == "replica":
        return "STANDBY"
    try:
        same = [t for t in load_targets() if _same_database(t, identity) and identity.node in t.nodes]
    except TargetError:
        return "UNKNOWN"
    if any(t.environment == PRODUCTION for t in same):
        return "PRODUCTION"
    return same[0].stage if same and same[0].environment in ENVIRONMENTS else "UNKNOWN"


def register_production(identity: Identity, alias: str, by: str) -> Target:
    """Mark the connected database as one that must never be masked."""
    if not alias.strip() or not by.strip() or not identity.fields:
        raise TargetError("an alias, a name and a server that says who it is are required")
    targets = load_targets()
    if any(t.alias == alias and not (_same_database(t, identity) and t.environment == PRODUCTION) for t in targets):
        raise TargetError(f"alias '{alias}' already names another entry")
    target = Target(alias, identity.engine, PRODUCTION, identity.fields, [identity.node], approved_by=by,
                    approved_at=dt.datetime.now().isoformat(timespec="seconds"), stage="PRODUCTION")
    _store([*(t for t in targets if t.alias != alias), target])
    log.info("'%s' (%s) registered as production by %s", alias, identity.engine, by)
    return target


def revoke(alias: str) -> None:
    log.info("target '%s' removed from the approved databases", alias)
    _store([t for t in load_targets() if t.alias != alias])


def _store(targets: list[Target]) -> None:
    write_json_atomic(targets_path(), {"version": 1, "targets": [asdict(t) for t in targets]})


def targets_path() -> Path:
    override = os.environ.get("DBMASKER_TARGETS")
    return Path(override) if override else data_dir() / "targets.json"


def load_targets() -> list[Target]:
    path = targets_path()
    if not path.exists():
        return []
    if os.name == "posix" and path.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise TargetError(f"{path} can be changed by other users: chmod 600 it, then review its content")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [Target(**entry) for entry in data["targets"]]
    except (ValueError, KeyError, TypeError) as exc:
        raise TargetError(f"{path} is not a valid target list ({type(exc).__name__})") from None


def _same_database(target: Target, identity: Identity) -> bool:
    return target.engine == identity.engine and bool(identity.fields) and target.fields == identity.fields


def match_target(identity: Identity) -> Target:
    """The approval for this server, or a refusal that says what is wrong."""
    if identity.unknown:
        raise TargetError("the identity of this server cannot be established: "
                          f"{', '.join(identity.unknown)} not readable by this account")
    if not identity.fields or not identity.node:
        raise TargetError("this server does not report who it is")
    if identity.role != "primary":
        raise TargetError(f"this server is a {identity.role}, not a primary: masking it is refused")
    if identity.writable is not True:
        raise TargetError("this database is read-only, or its state is unknown")
    same = [t for t in load_targets() if _same_database(t, identity)]
    if any(t.environment == PRODUCTION and identity.node in t.nodes for t in same):
        raise TargetError("this database is registered as PRODUCTION: it is never masked")
    if not same:
        raise TargetError("this database is not in the list of approved targets. Check it with "
                          "'dbmasker target show', then approve it with 'dbmasker target approve'")
    for target in same:
        if identity.node not in target.nodes:
            continue
        if target.environment not in ENVIRONMENTS:
            raise TargetError(f"target '{target.alias}' is marked '{target.environment}': only "
                              f"{' or '.join(ENVIRONMENTS)} may be masked")
        if target.role != identity.role:
            raise TargetError(f"target '{target.alias}' is approved as {target.role}")
        if target.expires and target.expires < dt.date.today().isoformat():
            raise TargetError(f"the approval of target '{target.alias}' expired on {target.expires}")
        return target
    raise TargetError(f"the database matches target '{same[0].alias}', but it is answered by a server that "
                      "is not approved. A copy keeps the identity of its original: this may be production")


def approve(identity: Identity, alias: str, environment: str, approved_by: str, confirm: str,
            isolation: str = "", acknowledged: dict[str, str] | None = None, expires: str = "", stage: str = "TEST") -> Target:
    """Record an approval. ``confirm`` repeats the start of the fingerprint the operator reviewed."""
    if environment not in ENVIRONMENTS:
        raise TargetError(f"the environment must be {' or '.join(ENVIRONMENTS)}")
    if stage not in STAGES:
        raise TargetError(f"the stage must be {', '.join(STAGES)}")
    if not alias.strip() or not approved_by.strip():
        raise TargetError("an alias and the name of the approver are required")
    if identity.unknown:
        raise TargetError(f"cannot approve: {', '.join(identity.unknown)} not readable by this account")
    if len(confirm) < 12 or not identity.fingerprint().startswith(confirm.lower()):
        raise TargetError("the fingerprint does not match this server: run 'dbmasker target show' and review it")
    targets = load_targets()
    now = dt.datetime.now().isoformat(timespec="seconds")
    nodes = [identity.node]
    for old in [t for t in targets if t.alias == alias]:
        if not _same_database(old, identity):
            raise TargetError(f"alias '{alias}' already names another database")
        nodes = [*[n for n in old.nodes if n != identity.node], identity.node]  # another cluster member
    target = Target(alias, identity.engine, environment, identity.fields, nodes, "primary", approved_by, now,
                    expires, isolation, dict(acknowledged or {}), stage)
    kept = [t for t in targets if t.alias != alias]
    _store([*kept, target])
    log.info("target '%s' (%s, %s) approved by %s", alias, identity.engine, stage, approved_by)
    return target


def settle(checks: list[Capability], target: Target | None) -> tuple[list[Capability], list[Capability]]:
    """``(open, accepted)``: blocking results left, and those the operator took responsibility for."""
    unresolved, accepted = [], []
    for check in checks:
        if check.status not in (BLOCK, UNKNOWN):
            continue
        reason = target.acknowledged.get(check.check, "") if target else ""
        if target and target.isolation and check.check in ("outbound", "external_replication"):
            reason = reason or target.isolation
        (accepted if check.acknowledgeable and reason.strip() else unresolved).append(check)
    return unresolved, accepted
