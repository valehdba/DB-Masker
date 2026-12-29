"""What works on a connection and what does not, step by step and without writing anything."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field

from dbmasker.db import create_adapter
from dbmasker.db.checks import Identity
from dbmasker.errors import safe_error
from dbmasker.models import ConnectionConfig, ServerInfo

PASS, WARNING, FAILED, UNKNOWN = "PASS", "WARNING", "FAILED", "UNKNOWN"


@dataclass
class Step:
    name: str
    status: str
    detail: str


@dataclass
class Diagnosis:
    steps: list[Step] = field(default_factory=list)
    info: ServerInfo | None = None
    identity: Identity | None = None
    environment: str = "UNKNOWN"
    details: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.info is not None


def _network(config: ConnectionConfig) -> Step:
    if config.dsn:
        return Step("Network connectivity", UNKNOWN, "the address is inside the connect descriptor")
    try:
        socket.create_connection((config.host, config.port), timeout=config.connect_timeout).close()
    except OSError as exc:
        return Step("Network connectivity", FAILED, f"{config.host}:{config.port}: {safe_error(exc)}")
    return Step("Network connectivity", PASS, f"{config.host}:{config.port} answers")


def _tls(config: ConnectionConfig) -> Step:
    if config.tls == "verify":
        return Step("TLS status", PASS, "encrypted, server certificate verified")
    if config.tls == "require":
        return Step("TLS status", WARNING, "encrypted, but the server certificate is not verified")
    return Step("TLS status", WARNING, "encryption is not enforced")


def diagnose(config: ConnectionConfig) -> Diagnosis:
    from dbmasker.engine.targets import environment_of

    result = Diagnosis()
    steps = result.steps
    steps.append(_network(config))
    if steps[0].status == FAILED:
        return result
    adapter = create_adapter(config)
    try:
        adapter.connect()
        result.info = info = adapter.server_info()
    except Exception as exc:
        steps.append(Step("Authentication", FAILED, safe_error(exc)))
        adapter.close()
        return result
    try:
        steps.append(Step("Authentication", WARNING if info.is_superuser else PASS,
                          f"{info.user} ({info.privilege_label})" + (
                              ": prefer an account that can only reach the data to be masked"
                              if info.is_superuser else "")))
        steps.append(Step("Database version", PASS, info.version))
        note = adapter.compatibility()
        steps.append(Step("Driver compatibility", WARNING if note[0] else PASS, note[1]))
        steps.append(_tls(config))
        try:
            tables = adapter.list_tables()
            denied = adapter.denied_tables()
            steps.append(Step("Metadata permissions", PASS if tables else WARNING, f"{len(tables)} tables visible"))
            steps.append(Step("SELECT permissions", WARNING if denied else PASS if tables else UNKNOWN,
                              f"{len(denied)} visible tables cannot be read" if denied
                              else "every visible table can be read" if tables else "no table to try"))
            can, cannot = adapter.update_rights(tables[:200])
            steps.append(Step("UPDATE permissions", UNKNOWN if can is None else PASS if not cannot else WARNING,
                              "cannot be asked for on this server" if can is None
                              else f"{can} of {can + cannot} tables can be updated"))
        except Exception as exc:
            steps.append(Step("Metadata permissions", FAILED, safe_error(exc)))
        steps.append(Step("Checkpoint capability", PASS if info.can_create_table else WARNING,
                          "checkpoints are kept in the database" if info.can_create_table
                          else "no CREATE TABLE privilege: progress is kept in a local file"))
        try:
            who = result.identity = adapter.identity()
            role_ok = who.role == "primary" and who.writable
            steps.append(Step("Database role", UNKNOWN if who.role == "unknown" else PASS if role_ok else WARNING,
                              f"{who.role}, {'writable' if who.writable else 'read-only or unknown'}"))
            result.environment = environment_of(who)
            steps.append(Step("Environment verification", PASS if result.environment in (
                "TEST", "UAT", "DEVELOPMENT") else WARNING if result.environment != "UNKNOWN" else UNKNOWN,
                f"{result.environment}" + (": this database is not registered" if result.environment == "UNKNOWN"
                                           else "") + (f"; not readable: {', '.join(who.unknown)}"
                                                       if who.unknown else "")))
            result.details = {**{k: str(x) for k, x in who.fields.items()},
                              **{k: str(x) for k, x in who.node.items()}, "role": who.role,
                              "fingerprint": who.fingerprint()}
        except Exception as exc:
            steps.append(Step("Database role", UNKNOWN, safe_error(exc)))
        result.details.update(adapter.server_facts())
        for text in info.notes:
            steps.append(Step("Note", WARNING, text))
    finally:
        adapter.close()
    return result
