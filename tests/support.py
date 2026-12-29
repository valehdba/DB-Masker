"""What an operator does before masking: approve the target, scan, review, decide."""

import keyring
from keyring.backend import KeyringBackend

from dbmasker.db import create_adapter
from dbmasker.db.checks import BLOCK, UNKNOWN
from dbmasker.detect.scanner import scan
from dbmasker.engine import targets
from dbmasker.engine.approval import seal
from dbmasker.engine.runner import JobRunner
from dbmasker.errors import TargetError
from dbmasker.models import MaskPlan

REASON = "disposable test database"


class MemoryKeyring(KeyringBackend):
    """Tests must never touch the credential store of the computer they run on."""

    priority = 1

    def __init__(self):
        super().__init__()
        self.values = {}

    def set_password(self, service, username, password):
        self.values[service, username] = password

    def get_password(self, service, username):
        return self.values.get((service, username))

    def delete_password(self, service, username):
        del self.values[service, username]


def use_memory_keyring():
    keyring.set_keyring(MemoryKeyring())


def approve_target(adapter, plan=None, alias="test"):
    """Approve the connected database, accepting only what an operator is allowed to accept."""
    identity = adapter.identity()
    adapter.rollback()
    accepted = {}
    if plan is not None:
        tables = {(t.schema, t.name): t for t in adapter.list_tables(sorted({t.schema for t in plan.tables}) or None)}
        items = [(tables[(p.schema, p.table)], [r.column for r in p.rules]) for p in plan.tables
                 if (p.schema, p.table) in tables]
        accepted = {c.check: REASON for c in adapter.capabilities(items)
                    if c.acknowledgeable and c.status in (BLOCK, UNKNOWN)}
        adapter.rollback()
    return targets.approve(identity, alias, "disposable", "pytest", identity.fingerprint(),
                           isolation=REASON, acknowledged=accepted)


def ready_plan(adapter, plan, passphrase="", schemas=None, sample=50):
    """The plan with real scan evidence. Whatever it leaves out is excluded with a reason."""
    schemas = schemas or sorted({t.schema for t in plan.tables})
    ruled = {(t.schema, t.table, r.column) for t in plan.tables for r in t.rules}
    planned = {(s, t) for s, t, _ in ruled}
    exclusions = []
    for table in adapter.list_tables(schemas):
        if (table.schema, table.name) not in planned:
            exclusions.append({"schema": table.schema, "table": table.name, "column": "", "reason": REASON})
        else:
            exclusions += [{"schema": table.schema, "table": table.name, "column": c.name, "reason": REASON}
                           for c in table.columns if (table.schema, table.name, c.name) not in ruled]
    exclusions += [{"schema": s, "table": t, "column": "", "reason": REASON} for s, t in adapter.denied_tables(schemas)]
    adapter.rollback()
    result = scan(adapter, schemas, sample, mode="quick", exclusions=exclusions)
    fresh = MaskPlan(MaskPlan.from_dict(plan.to_dict()).tables, manifest=result.manifest.to_dict(),
                     exclusions=exclusions)
    return seal(fresh, passphrase)


class ApprovedRunner(JobRunner):
    """A JobRunner whose operator did the work above."""

    def __init__(self, config, plan, options=None, passphrase="", resume=None, *args, **kwargs):
        if resume is None and plan.tables:
            with create_adapter(config) as adapter:
                try:
                    targets.match_target(adapter.identity())
                    adapter.rollback()
                    approve_target(adapter, plan, targets.load_targets()[0].alias)
                except TargetError:
                    approve_target(adapter, plan)
                if not plan.manifest:
                    plan = ready_plan(adapter, plan, passphrase)
        super().__init__(config, plan, options, passphrase, resume, *args, **kwargs)
