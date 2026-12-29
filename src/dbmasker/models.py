"""Plain data objects shared by adapters, scanner, engine and UI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ENGINES = {
    "postgresql": "PostgreSQL",
    "oracle": "Oracle",
    "mssql": "SQL Server",
    "mysql": "MySQL / MariaDB",
}
DEFAULT_PORTS = {"postgresql": 5432, "oracle": 1521, "mssql": 1433, "mysql": 3306}


@dataclass
class ConnectionConfig:
    engine: str
    host: str = "localhost"
    port: int = 0
    database: str = ""  # Oracle: service name
    user: str = ""
    password: str = field(default="", repr=False)
    # Oracle
    sysdba: bool = False
    dsn: str = ""  # full Easy Connect / TNS descriptor, overrides host/port/database
    oracle_client_dir: str = ""  # enables thick mode for pre-12.1 servers
    # SQL Server
    windows_auth: bool = False
    # TLS: default | require | verify
    tls: str = "default"
    ca_file: str = ""
    connect_timeout: int = 10
    sid: str = ""  # Oracle, instead of a service name
    wallet_dir: str = ""  # Oracle wallet (thin mode)
    client_cert: str = ""  # PostgreSQL and MySQL
    client_key: str = ""

    def __post_init__(self) -> None:
        if self.engine not in ENGINES:
            raise ValueError(f"Unknown engine: {self.engine}")
        if not self.port:
            self.port = DEFAULT_PORTS[self.engine]

    def public_dict(self) -> dict[str, Any]:
        """Serializable form that never contains the password."""
        data = asdict(self)
        data.pop("password")
        return data

    def label(self) -> str:
        where = self.dsn or f"{self.host}:{self.port}/{self.database or self.sid}"
        return f"{ENGINES[self.engine]} {self.user}@{where}"


@dataclass
class ServerInfo:
    version: str
    user: str
    database: str
    is_superuser: bool
    privilege_label: str
    can_create_table: bool = True
    notes: list[str] = field(default_factory=list)


@dataclass
class Column:
    name: str
    data_type: str
    kind: str  # string | int | decimal | float | date | datetime | uuid | binary | bool | json | other
    nullable: bool = True
    max_length: int | None = None
    byte_length: bool = False  # max_length is in bytes, not characters
    scale: int | None = None
    precision: int | None = None
    generated: bool = False
    int_max: int | None = None
    collation: str = ""  # only where it can make different texts equal
    comment: str = ""


@dataclass
class UniqueKey:
    name: str
    columns: list[str]
    primary: bool = False
    nulls_equal: bool = False  # two NULLs violate the key (SQL Server, NULLS NOT DISTINCT)


@dataclass
class SpecialIndex:
    """A unique index whose rule cannot be evaluated here (expression, filter, prefix)."""

    name: str
    reason: str
    columns: list[str] = field(default_factory=list)  # empty: unknown, assume every column


@dataclass
class ForeignKey:
    name: str
    columns: list[str]
    ref_schema: str
    ref_table: str
    ref_columns: list[str]


@dataclass
class ForeignKeyRef:
    """A foreign key with its child table: what has to be suspended and restored."""

    schema: str
    table: str
    name: str
    columns: list[str]
    ref_schema: str
    ref_table: str
    ref_columns: list[str]


@dataclass
class Table:
    schema: str
    name: str
    columns: list[Column] = field(default_factory=list)
    unique_keys: list[UniqueKey] = field(default_factory=list)
    foreign_keys: list[ForeignKey] = field(default_factory=list)
    referenced_columns: set[str] = field(default_factory=set)  # targets of other tables' FKs
    triggers: list[str] = field(default_factory=list)
    row_estimate: int = 0
    partitioned: bool = False
    temporal: bool = False
    partition_columns: list[str] = field(default_factory=list)
    special_indexes: list[SpecialIndex] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.schema}.{self.name}"

    def column(self, name: str) -> Column | None:
        return next((c for c in self.columns if c.name == name), None)


@dataclass
class Finding:
    schema: str
    table: str
    column: str
    data_type: str
    category: str
    confidence: str  # High | Medium | Low
    score: float
    evidence: str
    method: str
    advice: str
    row_estimate: int = 0
    params: dict[str, Any] = field(default_factory=dict)
    #: How bad a leak would be (critical | high | normal), independent of how sure the scanner is.
    sensitivity: str = "normal"
    action: str = "mask"  # mask | review (a person must decide) | block (no safe method)
    reasons: list[str] = field(default_factory=list)  # codes, never values
    matches: int = 0
    examined: int = 0


@dataclass
class MaskRule:
    column: str
    method: str
    params: dict[str, Any] = field(default_factory=dict)
    category: str = ""


@dataclass
class TablePlan:
    schema: str
    table: str
    rules: list[MaskRule] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.schema}.{self.table}"


@dataclass
class MaskPlan:
    tables: list[TablePlan] = field(default_factory=list)
    version: int = 2
    status: str = "draft"  # for the reader only: readiness is always worked out again
    manifest: dict[str, Any] = field(default_factory=dict)  # what was scanned, see detect/coverage.py
    #: [{"schema", "table", "column" ("" = whole table), "reason"}]
    exclusions: list[dict[str, str]] = field(default_factory=list)
    seal: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MaskPlan:
        return cls(
            tables=[
                TablePlan(t["schema"], t["table"], [MaskRule(**r) for r in t["rules"]])
                for t in data.get("tables", [])
            ],
            version=int(data.get("version", 1)),
            status=str(data.get("status", "draft")),
            manifest=dict(data.get("manifest") or {}),
            exclusions=[dict(e) for e in data.get("exclusions") or []],
            seal=dict(data.get("seal") or {}),
        )

    def excluded(self, schema: str, table: str, column: str = "") -> str:
        """The recorded reason for leaving this out, or an empty string."""
        for e in self.exclusions:
            if (e.get("schema"), e.get("table")) == (schema, table) and e.get("column", "") in ("", column):
                if str(e.get("reason", "")).strip():
                    return str(e["reason"])
        return ""

    def rule_count(self) -> int:
        return sum(len(t.rules) for t in self.tables)

    def add(self, schema: str, table: str, rule: MaskRule) -> None:
        for existing in self.tables:
            if existing.schema == schema and existing.table == table:
                existing.rules = [r for r in existing.rules if r.column != rule.column] + [rule]
                return
        self.tables.append(TablePlan(schema, table, [rule]))


@dataclass
class JobOptions:
    batch_size: int = 2000
    workers: int = 2
    dry_run: bool = True
    allow_temp_key: bool = False
    pause_ms: int = 0  # throttle between batches
    lock_timeout_s: int = 30
    max_retries: int = 5
    mask_foreign_keys: bool = False
    split_rows: int = 500_000  # tables from this size are shared by several workers; 0 = never
    verify: bool = True  # sampled check afterwards
    strict_verify: bool = False  # record the expected result of every row first, then compare
    mapping_profile: str = ""  # file; empty: a key of its own for each job
    preview_originals: bool = False  # show real values in a preview
