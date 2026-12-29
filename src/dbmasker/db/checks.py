"""What a server says about itself and about the tables that are to be changed."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

PASS, BLOCK, UNKNOWN, NOT_APPLICABLE = "PASS", "BLOCK", "UNKNOWN", "NOT APPLICABLE"


@dataclass
class Capability:
    """Result of one safety check. BLOCK and UNKNOWN stop a write."""

    check: str
    status: str
    reason: str
    table: str = ""
    #: The operator may accept this one in the target allowlist, with a reason.
    acknowledgeable: bool = False


@dataclass
class Identity:
    """``fields`` name the database, ``node`` the server that answered (a cluster has several)."""

    engine: str
    fields: dict[str, str] = field(default_factory=dict)
    node: dict[str, str] = field(default_factory=dict)
    role: str = "unknown"  # primary | replica | unknown
    writable: bool | None = None
    unknown: list[str] = field(default_factory=list)  # what this account may not read
    version: str = ""

    def fingerprint(self) -> str:
        text = json.dumps([self.engine, self.fields, self.node], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()
