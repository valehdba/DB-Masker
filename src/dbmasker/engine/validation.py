"""The complete answer to "may this plan run here": also what passed and what cannot be known."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from dbmasker.db.checks import BLOCK, NOT_APPLICABLE, PASS, UNKNOWN

WARNING = "WARNING"

#: check or issue group -> (title, what to do)
GROUPS = {
    "target": ("Target database safety", "Connect to an approved isolated copy, or approve this one after checking "
                                         "its identity."),
    "privileges": ("User privileges", "Grant what is missing to the masking account."),
    "plan": ("Plan and policy", "Review the plan, then revalidate it against this database."),
    "coverage": ("Scan completeness", "Scan the open objects again, or exclude them with a reason."),
    "primary_key": ("Primary keys", "Add a primary key, or allow a temporary key column."),
    "foreign_key": ("Foreign keys", "Turn on foreign key masking so that linked columns change together."),
    "unique": ("Unique and composite constraints", "Use a method that keeps values distinct, such as Keyed hash."),
    "not_null": ("NOT NULL constraints", "Choose a method that does not produce NULL."),
    "type": ("Data type compatibility", "Choose a method that supports this column type."),
    "length": ("Column length and encoding", "Shorten the replacement, or choose a format preserving method."),
    "triggers": ("Triggers", "Disable the triggers on the copy."),
    "partition_key": ("Partitions", "Leave partition keys out of the plan."),
    "outbound": ("Database links and outbound jobs", "Cut the copy off from other systems and record it in the "
                                                     "target approval."),
    "cdc": ("Change data capture", "Turn CDC off on the copy."),
    "replication": ("Replication", "Remove publications, subscriptions and replicas from the copy."),
    "external_replication": ("GoldenGate isolation", "Record in the target approval who confirmed the isolation."),
    "row_visibility": ("Row-level security", "Use an account that is exempt, or disable the policy on the copy."),
    "read_masking": ("Dynamic masking and redaction", "Use an account that sees the real values."),
    "encryption": ("Column encryption", "Decrypt the column on the copy."),
    "temporal": ("Temporal tables and history", "Turn versioning off on the copy and clear the history."),
    "storage": ("Storage engine", "Convert the table to a transactional engine."),
    "copies": ("Indirect copies", "Mask or drop objects that hold copies of masked columns."),
    "checkpoint": ("Checkpoint readiness", "Allow CREATE TABLE for crash-safe checkpoints."),
    "space": ("Available storage", "Check free space for undo, redo or WAL before large tables."),
    "recovery": ("Recovery readiness", "Finish or discard earlier jobs and keep a tested backup."),
}
_ALIASES = {"storage_engine": "storage", "binary_log": "replication", "publications": "replication",
            "materialized_views": "copies", "inheritance": "partition_key", "flashback_archive": "temporal",
            "redaction": "read_masking", "": "plan"}


@dataclass
class Item:
    group: str
    object: str
    status: str  # PASS | WARNING | BLOCK | UNKNOWN | NOT APPLICABLE
    reason: str
    blocking: bool = False

    @property
    def title(self) -> str:
        return GROUPS[self.group][0]

    @property
    def remedy(self) -> str:
        return "" if self.status in (PASS, NOT_APPLICABLE) else GROUPS[self.group][1]


@dataclass
class Validation:
    items: list[Item] = field(default_factory=list)
    strategies: dict[str, str] = field(default_factory=dict)
    target: str = ""
    identity: dict = field(default_factory=dict)
    environment: str = "UNKNOWN"
    rows: int = 0
    tables: int = 0
    columns: int = 0
    schemas: int = 0
    mapping: str = "isolated"

    @property
    def ready(self) -> bool:
        return bool(self.items) and not any(i.blocking for i in self.items)

    def count(self, status: str) -> int:
        return sum(i.status == status for i in self.items)


def build(runner, issues: list, strategies: dict) -> Validation:
    """Put the results of one validation run in order. It decides nothing by itself."""
    from dbmasker.engine.targets import environment_of

    result = Validation(strategies={k: s.describe() for k, s in strategies.items()})
    names = [t.full_name for t in runner.plan.tables]
    accepted = {(c.check, c.table) for c in runner.accepted}
    for c in runner.capability_results:
        group = _ALIASES.get(c.check, c.check)
        group = group if group in GROUPS else "privileges"
        open_ = c.status in (BLOCK, UNKNOWN) and (c.check, c.table) not in accepted
        status = WARNING if c.status in (BLOCK, UNKNOWN) and not open_ else c.status
        reason = c.reason if open_ or status in (PASS, NOT_APPLICABLE) else f"accepted in the approval: {c.reason}"
        result.items.append(Item(group, c.table or "database", status, reason, open_))
    for issue in issues:
        if issue.kind == "safety" or "accepted by the approval" in issue.message:
            continue  # already listed as a capability
        group = issue.group or (issue.kind if issue.kind in GROUPS else "plan")
        blocking = issue.level == "error"
        result.items.append(Item(group, issue.table if issue.table != "-" else "database",
                                 BLOCK if blocking else WARNING, issue.message, blocking))
    seen = {i.group for i in result.items}
    if "privileges" not in seen:
        can, cannot = runner.rights
        result.items.append(
            Item("privileges", "database", UNKNOWN, "this server or account cannot tell which tables may be updated")
            if can is None else Item("privileges", "all planned tables", WARNING if cannot else PASS,
                                     f"UPDATE is granted on {can} of {can + cannot} planned tables"))
    fine = f"{len(names)} table(s) checked"
    if runner.target is not None and "target" not in seen:
        result.items.append(Item("target", "database", PASS, f"approved as '{runner.target.alias}'"))
    for group in ("coverage", "plan", "primary_key", "foreign_key", "unique", "not_null", "type", "length",
                  "copies", "checkpoint", "recovery"):
        if group not in seen:
            result.items.append(Item(group, "all planned tables", PASS, fine))
    result.items.append(Item("space", "database", UNKNOWN,
                             "not measurable through a database session; this does not stop the job"))
    for group in GROUPS:
        if group not in {i.group for i in result.items}:
            checked = bool(runner.capability_results)
            result.items.append(Item(group, "database", NOT_APPLICABLE if checked else UNKNOWN,
                                     "nothing of this kind is used here" if checked else "not checked"))
    order = list(GROUPS)
    rank = {BLOCK: 0, WARNING: 1, UNKNOWN: 2, PASS: 3}
    result.items.sort(key=lambda i: (not i.blocking, rank.get(i.status, 4), order.index(i.group), i.object))
    who = runner.identity
    if who is not None:
        result.identity = {"engine": who.engine, **who.fields, **who.node, "role": who.role,
                           "writable": who.writable, "version": who.version}
        result.environment = environment_of(who)
    result.target = runner.target.alias if runner.target else ""
    result.rows, result.tables = runner.row_estimate, len(names)
    result.columns, result.schemas = runner.plan.rule_count(), len({t.schema for t in runner.plan.tables})
    result.mapping = runner.options.mapping_profile or "isolated: a key for this job only"
    return result


def to_dict(validation: Validation) -> dict:
    return {**asdict(validation), "ready": validation.ready,
            "items": [{**asdict(i), "title": i.title, "remedy": i.remedy} for i in validation.items]}
