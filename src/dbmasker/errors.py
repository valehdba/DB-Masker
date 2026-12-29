"""Errors that may be shown, logged and exported.

Driver messages can quote row values, bind variables and connection strings. Only
messages written by this application (``SafeError``) are passed on as they are;
everything else is reduced to its type, its error code and a fixed explanation.
"""

from __future__ import annotations

import re

EXIT_OK, EXIT_RUNTIME, EXIT_USAGE, EXIT_COVERAGE = 0, 1, 2, 3
EXIT_VERIFICATION, EXIT_POLICY, EXIT_TARGET, EXIT_CANCELLED = 4, 5, 6, 130


class SafeError(RuntimeError):
    """The message was written by this application and holds no data values."""

    exit_code = EXIT_RUNTIME


class InputError(SafeError, ValueError):
    """Something the user can correct."""


class PolicyError(SafeError):
    """Plan, policy, mapping profile or key does not match."""

    exit_code = EXIT_POLICY


class TargetError(SafeError):
    """The server is not the approved target, or that cannot be established."""

    exit_code = EXIT_TARGET


_CODES = {
    "28P01": "wrong user name or password", "28000": "login refused by the server",
    "3D000": "the database does not exist", "42501": "permission denied",
    "42P01": "the table does not exist", "23505": "a unique constraint would be violated",
    "23503": "a foreign key would be violated", "23514": "a check constraint would be violated",
    "23502": "a NOT NULL column would become empty", "22001": "a value is too long for its column",
    "40P01": "deadlock", "55P03": "lock timeout", "57014": "statement cancelled",
    "57P01": "the session was terminated", "25006": "the database is read-only",
    "1044": "permission denied", "1045": "wrong user name or password", "1049": "the database does not exist",
    "1142": "permission denied", "1227": "permission denied", "1062": "a unique key would be violated",
    "1406": "a value is too long for its column", "1451": "a foreign key would be violated",
    "1452": "a foreign key would be violated", "1205": "lock timeout or deadlock", "1213": "deadlock",
    "2003": "the server cannot be reached", "2013": "the connection was lost",
    "18456": "wrong user name or password", "4060": "the database cannot be opened",
    "229": "permission denied", "230": "permission denied", "297": "permission denied",
    "2627": "a unique constraint would be violated", "2601": "a unique index would be violated",
    "547": "a foreign key or check constraint would be violated", "2628": "a value is too long for its column",
    "8152": "a value is too long for its column", "1222": "lock timeout",
    "596": "the session was terminated", "20002": "the connection failed",
    "20017": "the connection was lost", "20009": "the server cannot be reached", "20047": "the connection was lost",
    "ORA-01017": "wrong user name or password", "ORA-28000": "the account is locked",
    "ORA-00942": "the table does not exist or is not accessible", "ORA-01031": "insufficient privileges",
    "ORA-00001": "a unique constraint would be violated", "ORA-12899": "a value is too long for its column",
    "ORA-02291": "a foreign key would be violated", "ORA-02292": "a foreign key would be violated",
    "ORA-12514": "the listener does not know this service", "ORA-12541": "no listener at this address",
    "ORA-12170": "connection timeout", "ORA-00060": "deadlock", "ORA-16000": "the database is read-only",
    "ORA-01950": "no quota on the tablespace", "ORA-28009": "SYS must connect AS SYSDBA",
    "ORA-14402": "a partition key would move the row", "DPY-6005": "the server cannot be reached",
    "DPY-4011": "the connection was lost", "DPI-1047": "Oracle Client could not be loaded",
}
_PATTERNS = (
    (r"password authentication failed", "wrong user name or password"),
    (r"database .* does not exist", "the database does not exist"),
    (r"role .* does not exist", "the user does not exist"),
    (r"no pg_hba\.conf entry", "the server does not allow this client"),
    (r"certificate|ssl|tls", "TLS negotiation failed"),
    (r"refused", "connection refused"),
    (r"timed? ?out|timeout", "timeout"),
    (r"translate host|getaddrinfo|name or service|nodename", "the host name is unknown"),
    (r"closed|terminat|reset|broken|lost|gone away", "the connection was lost"),
)


def error_code(exc: BaseException) -> str:
    """SQLSTATE, vendor number or ORA/DPY code; empty when the driver gives none."""
    state = getattr(exc, "sqlstate", None)
    if state:
        return str(state)
    first = exc.args[0] if exc.args else None
    full = getattr(first, "full_code", "")
    if full:
        return str(full)
    if isinstance(first, tuple) and first:
        first = first[0]
    if isinstance(first, str):  # pymssql: "Cannot begin transaction: (596, '...')"
        inner = re.match(r"[\w ]{1,60}: \((\d+), ", first)
        return inner.group(1) if inner else ""
    return str(first) if isinstance(first, int) and not isinstance(first, bool) else ""


def safe_error(exc: BaseException) -> str:
    if isinstance(exc, SafeError):
        return str(exc)
    name, code = type(exc).__name__, error_code(exc)
    if isinstance(exc, PermissionError):
        return f"{name}: permission denied"
    if isinstance(exc, OSError) and exc.strerror and not code:
        return f"{name}: {exc.strerror}"
    hint = _CODES.get(code, "")
    if not hint:
        text = str(exc)
        hint = next((meaning for pattern, meaning in _PATTERNS if re.search(pattern, text, re.IGNORECASE)), "")
    label = f"{name} [{code}]" if code else name
    return f"{label}: {hint}" if hint else label
