"""Requirements of the critical safety brief that need no database server. All data is synthetic."""

import json
import logging
import subprocess
import sys
from dataclasses import replace

import pytest
from support import approve_target, ready_plan, use_memory_keyring

from dbmasker import cli, secretstore
from dbmasker.db.base import Adapter
from dbmasker.db.checks import BLOCK, UNKNOWN, Capability, Identity
from dbmasker.detect.coverage import Manifest, assess
from dbmasker.detect.scanner import QUICK, analyze_column, analyze_document, scan
from dbmasker.engine import mapping, runner, targets
from dbmasker.engine.approval import (
    load_plan,
    parse_exclusions,
    plan_from_scan,
    revalidate,
    save_plan,
    seal,
    sealed,
    set_aside,
)
from dbmasker.engine.evidence import ColumnSums, EvidenceFile, KeyCheck
from dbmasker.engine.runner import JobRunner, PreflightError
from dbmasker.engine.state import JobState
from dbmasker.errors import InputError, PolicyError, TargetError, safe_error
from dbmasker.masking.methods import Masker
from dbmasker.models import (
    Column,
    ConnectionConfig,
    JobOptions,
    MaskPlan,
    MaskRule,
    ServerInfo,
    Table,
    TablePlan,
    UniqueKey,
)

SENTINEL = "Zx9-sentinel@corp.az"
KEY = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"
HOME = Identity("postgresql", {"system_identifier": "1", "database": "app"}, {"address": "10.0.0.1", "port": "5432"},
                "primary", True, [], "14.0")


class StubAdapter(Adapter):
    """Serves tables from memory and records everything that would change the server."""

    engine = "postgresql"
    tables: list = []
    rows: dict = {}
    who = HOME
    findings: list = []
    fail_on: dict = {}
    mutations: list = []

    def connect(self):
        self.conn = None

    def quote(self, identifier):
        return f'"{identifier}"'

    def server_info(self):
        return ServerInfo("stub", "tester", "app")

    def identity(self):
        return self.who

    def list_tables(self, schemas=None):
        return [t for t in self.tables if not schemas or t.schema in schemas]

    def sample_rows(self, table, columns, limit):
        if table.name in self.fail_on:
            raise self.fail_on[table.name]
        places = [table.columns.index(table.column(c)) for c in columns]
        return [tuple(r[i] for i in places) for r in self.rows.get(table.name, [])[:limit]]

    def sample_regions(self, table, columns, limit):
        return self.sample_rows(table, columns, limit), "first rows"

    def sample_filled(self, table, columns, limit):
        rows = self.sample_rows(table, columns, 10**9)
        return [r for r in rows if any(x is not None for x in r)][:limit]

    def stream_columns(self, table, columns, size):
        rows = self.sample_rows(table, columns, 10**9)
        for start in range(0, len(rows), size):
            yield rows[start:start + size]

    def _foreign_key_rows(self):
        return []

    def capabilities(self, items):
        return self.findings

    def visibility(self, table):
        return []

    def default_schema(self):
        return "TEST"

    def table_exists(self, schema, table):
        return False

    def is_transient(self, exc):
        return False

    def query(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        self.mutations.append(sql)
        return 0

    def execute_many(self, sql, rows):
        self.mutations.append(sql)

    def commit(self):
        self.mutations.append("COMMIT")

    def rollback(self):
        pass


def table(name="CDR", columns=(("MSISDN", "string"), ("X01", "string")), keys=()):
    return Table("TEST", name, [Column(n, k, k, max_length=60 if k == "string" else None) for n, k in columns],
                 unique_keys=list(keys), row_estimate=10)


@pytest.fixture
def stub(monkeypatch):
    StubAdapter.tables, StubAdapter.rows, StubAdapter.fail_on = [table()], {}, {}
    StubAdapter.who, StubAdapter.findings, StubAdapter.mutations = HOME, [], []
    monkeypatch.setattr(cli, "create_adapter", StubAdapter)
    monkeypatch.setattr(runner, "create_adapter", StubAdapter)
    monkeypatch.setenv("DBMASKER_PASSWORD", "stub")
    return StubAdapter


def run_cli(*args):
    connection = ["--engine", "postgresql", "--database", "app", "--user", "u"]
    return cli.main([args[0], *([args[1]] if args[0] in ("target",) else []), *connection,
                     *args[2 if args[0] == "target" else 1:]])


# -- R1 and P0-01: coverage ----------------------------------------------------------

def test_r1_failed_sample_is_not_a_clean_scan(stub, tmp_path, capsys):
    stub.fail_on = {"CDR": PermissionError("no access to +994500000001")}
    plan_file, report = tmp_path / "p.json", tmp_path / "r.json"
    assert run_cli("scan", "--plan", str(plan_file), "--report", str(report)) == 3
    out = capsys.readouterr()
    assert "INCOMPLETE" in out.out and "1 failed" in out.out
    assert "+994500000001" not in out.out + out.err + report.read_text() + plan_file.read_text()
    saved = json.loads(report.read_text())
    assert [(f["column"], f["category"]) for f in saved["findings"]] == [("MSISDN", "phone")]  # kept evidence
    assert {c["status"] for c in saved["coverage"]["tables"][0]["columns"]} == {"failed"}
    assert load_plan(plan_file).status == "draft"
    approve_target(stub(ConnectionConfig("postgresql")))
    assert run_cli("run", str(plan_file), "--execute", "--confirm-database", "app") == 3
    assert not stub.mutations


def test_no_visible_table_is_not_a_clean_scan(stub, tmp_path, capsys):
    stub.tables = []
    assert run_cli("scan", "--plan", str(tmp_path / "p.json")) == 3
    assert "no table is visible" in capsys.readouterr().err


def test_zero_findings_with_readable_tables_is_clean(stub, tmp_path, capsys):
    stub.tables, stub.rows = [table("T", [("QTY", "int")])], {"T": [(i,) for i in range(20)]}
    assert run_cli("scan", "--plan", str(tmp_path / "p.json")) == 0
    assert "COMPLETE: 1 sampled" in capsys.readouterr().out


def test_failed_scan_leaves_no_old_plan_in_place(stub, tmp_path, monkeypatch):
    path = tmp_path / "p.json"
    path.write_text("old")

    def refuse(self):
        raise ConnectionError("refused")

    monkeypatch.setattr(stub, "connect", refuse)
    assert run_cli("scan", "--plan", str(path)) == 1
    assert not path.exists() and (tmp_path / "p.previous-1.json").read_text() == "old"
    path.write_text("newer")
    assert set_aside(path).name == "p.previous-2.json"


def test_cancelled_scan_is_a_draft(stub):
    import threading

    stub.tables = [table("A"), table("B")]
    stop = threading.Event()
    result = scan(stub(None), progress=lambda i, n, t: stop.set(), cancel=stop)
    assert result.cancelled and [t.status for t in result.manifest.tables] == ["empty", "cancelled"]
    plan = seal(plan_from_scan(result))
    assert plan.status == "draft" and not assess(plan).ready


def test_inventory_denied_and_missing_schema_are_reported(stub, monkeypatch):
    stub.rows = {"CDR": [("+994500000001", "x")]}
    monkeypatch.setattr(stub, "denied_tables", lambda self, s: [("TEST", "SECRETS")])
    result = scan(stub(None), ["TEST", "NOPE"], inventory=["test.cdr", "TEST.GONE"])
    status = {t.table: t.status for t in result.manifest.tables}
    assert status == {"CDR": "sampled", "SECRETS": "denied", "GONE": "missing"}
    problems = "\n".join(assess(plan_from_scan(result)).coverage)
    assert "NOPE" in problems and "GONE" in problems and "SECRETS" in problems


def test_column_states_and_one_bad_column(stub, monkeypatch):
    stub.tables = [table("T", [("EMAIL", "string"), ("NOTE", "string"), ("PIC", "binary"), ("BAD", "string")])]
    stub.rows = {"T": [("a@corp.az", None, b"1", "x")] * 9}
    real = stub.sample_rows

    def picky(self, t, columns, limit):
        if "BAD" in columns:
            raise ValueError("cannot decode")
        return real(self, t, columns, limit)

    monkeypatch.setattr(stub, "sample_rows", picky)
    result = scan(stub(None))
    states = {c.name: c.status for c in result.manifest.tables[0].columns}
    assert states == {"EMAIL": "sampled", "NOTE": "all NULL", "PIC": "unsupported type", "BAD": "failed"}
    readiness = assess(plan_from_scan(result))
    assert any("T.BAD" in x for x in readiness.coverage) and any("T.PIC" in x for x in readiness.unresolved)


def test_low_confidence_candidates_stay_visible(stub):
    stub.tables = [table("T", [("PASSWORD_HASH", "string")])]
    stub.rows = {"T": [("x",)] * 9}
    result = scan(stub(None))
    assert result.findings
    for finding in result.findings:
        finding.confidence = "Low"
    result.manifest.candidates[0].update(confidence="Low", sensitivity="critical")
    assert any("neither planned nor excluded" in x for x in assess(plan_from_scan(result)).decisions)
    result.manifest.candidates[0].update(sensitivity="normal")
    readiness = assess(plan_from_scan(result))
    assert readiness.ready and len(readiness.below_threshold) == 1


def test_exclusions_need_a_reason():
    assert parse_exclusions(["a.b.c=not used"])[0]["column"] == "c"
    for bad in ("a.b", "a.b=", "a=reason", "a.b.c.d=x"):
        with pytest.raises(InputError):
            parse_exclusions([bad])


# -- plans ---------------------------------------------------------------------------

def good_plan(stub, **kw):
    stub.rows = {"CDR": [(f"+9945000{i:05d}", "x") for i in range(20)]}
    adapter = stub(ConnectionConfig("postgresql", database="app"))
    approve_target(adapter)
    plan = MaskPlan([TablePlan("TEST", "CDR", [MaskRule("MSISDN", "msisdn", {"other": "fail"}, "phone")])])
    return ready_plan(adapter, plan, **kw)


def execute(plan, passphrase="", **kw):
    return JobRunner(ConnectionConfig("postgresql", database="app"), plan, JobOptions(dry_run=False, **kw),
                     passphrase).run()


def test_editing_a_plan_cannot_establish_coverage(stub, tmp_path):
    stub.fail_on = {"CDR": PermissionError()}
    plan = seal(plan_from_scan(scan(stub(None))))
    assert sealed(plan)
    approve_target(stub(None))
    data = plan.to_dict()
    data["status"] = "ready"
    data["manifest"]["tables"][0]["status"] = "sampled"
    for c in data["manifest"]["tables"][0]["columns"]:
        c["status"] = "sampled"
    (tmp_path / "p.json").write_text(json.dumps(data))
    forged = load_plan(tmp_path / "p.json")
    assert not sealed(forged)
    with pytest.raises(PreflightError, match="changed after it was approved") as caught:
        execute(forged)
    assert caught.value.exit_code == 5 and not stub.mutations


def test_old_plans_open_and_need_revalidation(stub, tmp_path):
    old = {"tables": [{"schema": "TEST", "table": "CDR", "rules": [{"column": "MSISDN", "method": "phone"}]}]}
    (tmp_path / "old.json").write_text(json.dumps(old))
    plan = load_plan(tmp_path / "old.json")
    assert plan.rule_count() == 1
    good_plan(stub)
    with pytest.raises(PreflightError, match="revalidate") as caught:
        execute(plan)
    assert caught.value.exit_code == 5 and not stub.mutations
    fresh = revalidate(stub(None), plan, exclusions=parse_exclusions(["TEST.CDR.X01=no data"]))
    assert sealed(fresh) and fresh.status == "ready"
    assert [r.method for t in fresh.tables for r in t.rules] == ["phone"]


@pytest.mark.parametrize("change", ["type", "new column", "dropped table", "new table"])
def test_stale_plan_changes_nothing(stub, change):
    plan = good_plan(stub)
    if change == "type":
        stub.tables = [table(columns=(("MSISDN", "string"), ("X01", "int")))]
    elif change == "new column":
        stub.tables = [table(columns=(("MSISDN", "string"), ("X01", "string"), ("EMAIL", "string")))]
    elif change == "dropped table":
        stub.tables = [table("OTHER")]
    else:
        stub.tables = [*stub.tables, table("NEW")]
    with pytest.raises(PreflightError) as caught:
        execute(plan)
    assert caught.value.exit_code == 5 and not stub.mutations


def test_plan_without_any_key_stays_a_draft(stub, monkeypatch):
    monkeypatch.setattr(secretstore, "available", lambda: False)
    assert not good_plan(stub).seal
    plan = good_plan(stub, passphrase="long enough phrase")
    assert sealed(plan, "long enough phrase") and not sealed(plan, "other") and not sealed(plan)


# -- P0-02: targets ------------------------------------------------------------------

@pytest.mark.parametrize("change", [
    {"fields": {"system_identifier": "2", "database": "app"}},  # same name, other server
    {"fields": {"system_identifier": "1", "database": "app", "container": "PDB2"}},
    {"node": {"address": "10.0.0.9", "port": "5432"}},  # an unapproved copy or the original
    {"writable": False}, {"writable": None}, {"role": "replica"}, {"role": "unknown"},
    {"unknown": ["V$DATABASE"]}, {"fields": {}}, {"node": {}},
])
def test_unapproved_targets_are_never_written(stub, change):
    plan = good_plan(stub)
    stub.who = replace(HOME, **change)
    with pytest.raises(PreflightError) as caught:
        execute(plan)
    assert caught.value.exit_code == 6
    assert not stub.mutations and not JobState.unfinished()


def test_unlisted_production_and_expired_targets_are_refused(stub):
    plan = good_plan(stub)
    path = targets.targets_path()
    saved = json.loads(path.read_text())
    for field, value in (("environment", "production"), ("expires", "2020-01-01"), ("role", "standby")):
        path.write_text(json.dumps({"targets": [{**saved["targets"][0], field: value}]}))
        with pytest.raises(PreflightError) as caught:
            execute(plan)
        assert caught.value.exit_code == 6
    path.unlink()
    with pytest.raises(PreflightError, match="not in the list"):
        execute(plan)
    assert not stub.mutations


def test_target_list_must_not_be_writable_by_others(stub):
    if sys.platform == "win32":
        pytest.skip("POSIX permissions")
    good_plan(stub)
    targets.targets_path().chmod(0o666)
    with pytest.raises(TargetError, match="chmod"):
        targets.match_target(HOME)


def test_approved_clone_and_second_cluster_node_match(stub):
    good_plan(stub)
    assert targets.match_target(HOME).alias == "test"
    second = replace(HOME, node={"address": "10.0.0.2", "port": "5432"})
    with pytest.raises(TargetError):
        targets.match_target(second)
    targets.approve(second, "test", "disposable", "dba", second.fingerprint()[:12])
    assert targets.match_target(HOME).alias == targets.match_target(second).alias == "test"  # allowed failover
    with pytest.raises(TargetError, match="fingerprint"):
        targets.approve(HOME, "x", "disposable", "dba", "0" * 64)


def test_reconnect_to_another_server_is_refused(stub):
    plan = good_plan(stub)
    job = JobRunner(ConnectionConfig("postgresql", database="app"), plan, JobOptions(dry_run=False))
    job._authorize(stub(None))
    job._connect().close()
    stub.who = replace(HOME, fields={"system_identifier": "2", "database": "app"})
    with pytest.raises(TargetError, match="another database"):
        job._connect()
    stub.who = replace(HOME, node={"address": "10.0.0.9", "port": "5432"})
    with pytest.raises(TargetError):
        job._connect()
    assert not stub.mutations


@pytest.mark.parametrize("status", [BLOCK, UNKNOWN])
def test_safety_findings_stop_the_job_unless_accepted(stub, status):
    plan = good_plan(stub)
    stub.findings = [Capability("triggers", status, "copies rows", "TEST.CDR", acknowledgeable=False)]
    with pytest.raises(PreflightError, match="copies rows") as caught:
        execute(plan)
    assert caught.value.exit_code == 6 and not stub.mutations
    soft = Capability("outbound", status, "a job may run", acknowledgeable=True)
    unresolved, accepted = targets.settle([soft], targets.match_target(HOME))
    assert accepted == [soft] and not unresolved  # the approval records the isolation
    assert targets.settle([soft], None)[0] == [soft]


# -- R2 and P0-04: shared mapping ----------------------------------------------------

CHILD = """
import sys
from dbmasker.engine import mapping
from dbmasker.masking.methods import Masker
from dbmasker.models import Column, MaskRule
p = mapping.load(sys.argv[1])
m = Masker(MaskRule("c", "msisdn", {"other": "fail"}, "phone"), Column("c", "text", sys.argv[3]),
           mapping.derive(p), p.contract())
print(m(int(sys.argv[2]) if sys.argv[3] == "int" else sys.argv[2]))
"""


def shared_profile(tmp_path, monkeypatch, **kw):
    monkeypatch.setenv("MAP_KEY", kw.pop("key", KEY))
    plan = MaskPlan([TablePlan("TEST", "CDR", [MaskRule("MSISDN", "msisdn", {"other": "fail"}, "phone")])])
    path = tmp_path / f"map-{len(list(tmp_path.glob('map-*')))}.json"
    mapping.create(path, "refresh", kw.get("scope", "q1"), kw.get("version", 1), "env:MAP_KEY", plan)
    return path


def test_r2_separate_processes_share_one_mapping(tmp_path, monkeypatch):
    path = shared_profile(tmp_path, monkeypatch)
    results = {}
    for value, kind in (("+994500000001", "string"), ("994500000001", "int"), ("0500000001", "string")):
        out = subprocess.run([sys.executable, "-c", CHILD, str(path), value, kind], capture_output=True, text=True,
                             check=True, env={"MAP_KEY": KEY, "PYTHONPATH": "src", "PATH": ""}).stdout.strip()
        results[value] = out
    assert len({r[-9:] for r in results.values()}) == 1, results  # one subscriber, each in its own notation
    assert KEY not in path.read_text()


def test_r2_isolated_jobs_differ_even_with_one_passphrase():
    import secrets

    rule, column = MaskRule("c", "msisdn", {}, "phone"), Column("c", "text", "string")
    a, b = (Masker(rule, column, runner.derive_secret("same", secrets.token_bytes(16))) for _ in range(2))
    assert a("+994500000001") == a("+994500000001") != b("+994500000001")


def test_mapping_profile_refuses_whatever_changes_the_result(tmp_path, monkeypatch):
    path = shared_profile(tmp_path, monkeypatch)
    other = shared_profile(tmp_path, monkeypatch, version=2)
    assert mapping.derive(mapping.load(path)) != mapping.derive(mapping.load(other))
    monkeypatch.setenv("MAP_KEY", KEY[::-1])
    with pytest.raises(PolicyError, match="not the one"):
        mapping.derive(mapping.load(path))
    monkeypatch.delenv("MAP_KEY")
    with pytest.raises(PolicyError, match="not available"):
        mapping.derive(mapping.load(path))
    for weak in ("ab" * 32, "1234"):
        monkeypatch.setenv("MAP_KEY", weak)
        with pytest.raises(PolicyError, match="weak"):
            mapping.read_key("env:MAP_KEY")
    data = json.loads(path.read_text())
    monkeypatch.setenv("MAP_KEY", KEY)
    path.write_text(json.dumps({**data, "algorithm": 99}))
    with pytest.raises(PolicyError, match="algorithm"):
        mapping.derive(mapping.load(path))


def test_missing_profile_never_falls_back_to_an_isolated_key(stub, tmp_path):
    stub.tables = [table(keys=[UniqueKey("pk", ["X01"], primary=True)])]
    stub.tables[0].columns[1].nullable = False
    plan = good_plan(stub)
    with pytest.raises(PolicyError, match="cannot be read"):
        execute(plan, mapping_profile=str(tmp_path / "gone.json"))
    assert not stub.mutations


def test_groups_need_approval_and_every_member(tmp_path, monkeypatch):
    profile = mapping.load(shared_profile(tmp_path, monkeypatch))
    plan = MaskPlan([TablePlan("TEST", "CDR", [MaskRule("MSISDN", "msisdn", {"other": "fail"}, "phone")])])
    tables = {("TEST", "CDR"): table()}
    assert mapping.check_plan(profile, plan, tables, "crm") == []
    profile.groups = [{"domain": "phone", "approved_by": "", "columns": ["crm:TEST.CDR.MSISDN", "crm:TEST.CDR.X01"]}]
    text = " ".join(m for _, m in mapping.check_plan(profile, plan, tables, "crm"))
    assert "not been approved" in text and "X01 belongs to the shared group" in text
    plan.tables[0].rules[0].method = "hash"
    assert any("differ" in m for _, m in mapping.check_plan(profile, plan, tables, "crm"))
    assert mapping.suggest_groups({"a": plan, "b": plan})[0]["approved_by"] == ""


# -- P0-05: secrets and error texts --------------------------------------------------

def test_driver_errors_are_reduced_to_type_and_code():
    class DriverError(Exception):
        sqlstate = "23505"

    text = safe_error(DriverError(f"Key (email)=({SENTINEL}) already exists"))
    assert SENTINEL not in text and "23505" in text and "unique" in text
    assert SENTINEL not in safe_error(ValueError(SENTINEL))
    wrapped = "Cannot begin transaction: (596, 'session is in the kill state')"
    assert "596" in safe_error(RuntimeError(wrapped))


def test_log_file_never_holds_exception_texts():
    from dbmasker.logging_setup import setup_logging

    setup_logging()
    try:
        raise ValueError(SENTINEL)
    except ValueError:
        logging.getLogger("dbmasker.test").exception("it failed")
    from dbmasker.appdirs import sub_dir

    for handler in logging.getLogger().handlers + logging.getLogger("dbmasker").handlers:
        handler.flush()
    text = "".join(p.read_text() for p in sub_dir("logs").glob("*"))
    assert SENTINEL not in text


def job_state(**kw):
    return JobState("j1", "now", {}, {"tables": []}, {}, **kw)


def test_job_file_holds_neither_key_nor_row_keys():
    job = job_state(tables={"t": {"checkpoint": {"key": [["j", SENTINEL]]}, "rows": 1}})
    secret = bytes(range(32))
    job.keep_secret(secret)
    job.unlock(secret)
    job.save()
    text = job.path.read_text()
    assert SENTINEL not in text and secret.hex() not in text
    if sys.platform != "win32":
        assert job.path.stat().st_mode & 0o077 == 0 and job.path.parent.stat().st_mode & 0o077 == 0
    again = JobState.load("j1")
    assert again.read_secret() == secret
    again.unlock(secret)
    assert again.tables["t"]["checkpoint"]["key"] == [["j", SENTINEL]]
    with pytest.raises(PolicyError):
        JobState.load("j1").unlock(bytes(32))
    again.delete()
    assert secretstore.get("job-j1") is None


def test_legacy_key_moves_only_when_the_store_works(monkeypatch):
    job = job_state(secret="ab" * 32)
    job.save()
    monkeypatch.setattr(secretstore, "available", lambda: False)
    job.migrate_secret()
    assert JobState.load("j1").secret == "ab" * 32
    monkeypatch.undo()
    use_memory_keyring()
    job.save()
    job.migrate_secret()
    assert not JobState.load("j1").secret and JobState.load("j1").read_secret() == b"\xab" * 32


def test_without_a_credential_store_a_passphrase_is_required(monkeypatch):
    monkeypatch.setattr(secretstore, "available", lambda: False)
    with pytest.raises(PolicyError, match="passphrase"):
        job_state().keep_secret(bytes(32))


def test_sql_server_refuses_certificate_checks_it_cannot_do():
    from dbmasker.db import create_adapter

    with pytest.raises(Exception, match="(?i)certificate|verify"):
        create_adapter(ConnectionConfig("mssql", "127.0.0.1", 1, "x", "u", "p", tls="verify")).connect()


# -- R3 and P0-06: telecom profile ---------------------------------------------------

N = 994500000001


def judge(name, values, kind="string", **kw):
    found = analyze_column(Table("s", "t"), Column(name, kind, kind, **kw), values, "az_telecom")
    return found and (found.category, found.action)


def test_r3_numbers_under_a_meaningless_name():
    assert judge("X01", [str(N)] * 20) == ("phone", "review")
    assert judge("X01", [N] * 20, "int") == ("phone", "review")
    assert judge("X01", [f"+{N}"] * 20) == ("phone", "mask")
    documents = [json.dumps({"memo": f"Call +{N} today"})] * 20
    _, found = analyze_document(Table("s", "t"), Column("X01", "json", "json"), documents, "az_telecom")
    assert (found.method, found.action, found.reasons) == ("document", "mask", ["document:phone"])
    masked = Masker(MaskRule("X01", found.method, found.params, found.category), Column("X01", "json", "json"),
                    bytes(32))(documents[0])
    assert str(N) not in masked and json.loads(masked)["memo"].startswith("Call +994")
    assert str(N) not in found.evidence


@pytest.mark.parametrize(("name", "values"), [
    ("ORDER_ID", [202401010000 + i for i in range(20)]), ("CREATED_TS", [1700000000000 + i for i in range(20)]),
    ("X02", [123456789012 + i for i in range(20)]), ("AMOUNT", [100 + i for i in range(20)]),
])
def test_technical_numbers_are_not_phones(name, values):
    assert judge(name, values, "int") is None


def test_keys_that_look_like_phones_are_never_planned():
    assert judge("INVOICE_NO", [N + i for i in range(20)], "int")[1] == "review"
    assert judge("CUST_ID", [1, 2, 3], "int") == ("customer_key", "review")


def test_ambiguous_and_blocked_categories():
    assert judge("PIN", ["1234"] * 9) == ("ambiguous_pin", "review")
    assert judge("PIN", ["5ABC12D"] * 9) == ("national_id", "mask")
    assert judge("LATITUDE", [40.4093], "float") == ("coordinates", "block")
    assert judge("IMEI", ["490154203237518"] * 6) == ("imei", "mask")
    assert judge("IMEI", ["490154203237519"] * 6) == ("imei", "review")  # wrong check digit
    assert judge("F9", [5] * 3, "int", comment="Abonentin telefon nomresi") == ("phone", "review")


def test_general_profile_is_unchanged_by_telecom_rules():
    assert analyze_column(Table("s", "t"), Column("X01", "int", "int"), [N] * 20) is None


# -- P0-07: limits and deep inspection ------------------------------------------------

def deep_scan(stub, rows, deep=("*",), kind="string"):
    stub.tables, stub.rows = [table("T", [("BODY", kind)])], {"T": [(r,) for r in rows]}
    result = scan(stub(None), profile="az_telecom", deep=deep)
    return result.findings, result.manifest.tables[0].columns[0]


def test_value_after_the_sample_needs_deep_inspection(stub):
    rows = ["nothing here"] * 900 + [f"call +{N}"]
    found, column = deep_scan(stub, rows, ())
    assert not found and column.status == "sampled"  # never called clean
    found, column = deep_scan(stub, rows)
    assert found[0].reasons == ["embedded:phone"] and (column.status, column.values) == ("inspected", 901)


def test_phone_behind_character_2000_is_found(stub):
    found, column = deep_scan(stub, ["x " * 1500 + f"+{N}"] * 5, ())
    assert found and column.longest > 3000


def test_long_documents_and_many_paths_are_reported_as_limits(stub):
    big = json.dumps({"memo": "y" * (QUICK.document_chars + 10) + f" +{N}"})
    found, column = deep_scan(stub, [big] * 3, (), "json")
    assert not found and column.status == "limit reached" and "200,000" in column.detail
    assert deep_scan(stub, [big] * 3, kind="json")[0]
    wide = json.dumps({**{f"k{i}": "v" for i in range(600)}, "zz": f"+{N}"})
    found, column = deep_scan(stub, [wide] * 3, (), "json")
    assert column.status == "limit reached" and "500" in column.detail
    assert deep_scan(stub, [wide] * 3, kind="json")[1].status == "inspected"


def test_reached_limits_make_the_scan_incomplete(stub):
    big = json.dumps({"memo": "y" * (QUICK.document_chars + 10)})
    stub.tables, stub.rows = [table("T", [("BODY", "json")])], {"T": [(big,)]}
    assert any("incomplete" in x for x in assess(plan_from_scan(scan(stub(None)))).coverage)


# -- P0-08: unique keys --------------------------------------------------------------

def collide(pairs, key=None, columns=(None, None), engine="postgresql"):
    check = KeyCheck(key or UniqueKey("u", ["a", "b"]), columns, engine, bytes(32))
    check.add(pairs)
    return check.close()


def test_final_and_intermediate_collisions_of_composite_keys():
    assert collide([((1, "a"), (1, "x")), ((2, "b"), (2, "x"))]) == (0, 0)
    assert collide([((1, "a"), (1, "x")), ((1, "b"), (1, "x"))])[0] == 1
    assert collide([((1, "a"), (1, "b")), ((1, "b"), (1, "c"))]) == (0, 1)  # swapped through another row


def test_null_and_collation_rules():
    same = [((1, None), (1, None)), ((1, None), (1, None))]
    assert collide(same) == (0, 0)
    assert collide(same, UniqueKey("u", ["a", "b"], nulls_equal=True))[0] == 1
    assert collide(same, engine="oracle")[0] == 1  # Oracle compares the filled part
    assert collide([((None, None), (None, None))] * 2, engine="oracle") == (0, 0)
    ci = Column("b", "text", "string", collation="Latin1_General_CI_AS")
    pairs = [((1, "p"), (1, "Abc")), ((1, "q"), (1, "aBC"))]
    assert collide(pairs)[0] == 0 and collide(pairs, columns=(None, ci))[0] == 1


# -- P0-09: evidence -----------------------------------------------------------------

def test_evidence_notices_one_row_and_cannot_be_forged(tmp_path):
    def sums(rows):
        found = ColumnSums(bytes(32), "t", ["c"], [False])
        for key, value in rows:
            found.add((key,), (value,))
        return found.to_dict(["id"])

    rows = [(i, f"v{i}") for i in range(3000)]
    assert sums(rows) == sums(reversed(rows))
    assert sums(rows) != sums([*rows[:2500], (2500, SENTINEL), *rows[2501:]])
    assert sums(rows) != sums([(0, "v1"), (1, "v0"), *rows[2:]])  # swapped between rows
    file = EvidenceFile(tmp_path / "e")
    file.save({"t": sums(rows)}, bytes(32))
    assert file.load(bytes(32)) and "v2500" not in file.path.read_text()
    assert file.load(b"1" * 32) is None
    file.path.write_text(file.path.read_text().replace("3000", "2999"))
    assert file.load(bytes(32)) is None


def test_manifest_round_trip(stub):
    manifest = scan(stub(None)).manifest
    assert Manifest.from_dict(json.loads(json.dumps(manifest.to_dict()))) == manifest
    save_plan(MaskPlan(manifest=manifest.to_dict()), targets.targets_path().with_name("p.json"))


def test_a_passphrase_seals_a_plan_without_the_credential_store(monkeypatch):
    """The store of a desktop can open a dialog: a job started by a scheduler would wait for ever."""
    from dbmasker import secretstore
    from dbmasker.engine import approval

    monkeypatch.setattr(secretstore, "_backend", lambda: pytest.fail("the credential store was used"))
    plan = approval.seal(MaskPlan([TablePlan("s", "t", [MaskRule("c", "email")])]), "correct horse")
    assert approval.sealed(plan, "correct horse") and not approval.sealed(plan, "wrong")


@pytest.mark.parametrize("release, known", [((11, 2, 0, 2, 0), True), ((10, 2, 0, 5, 0), True), ((11, 2, 0, 4, 0), False),
                                            ((19, 3, 0, 0, 0), False)])
def test_redaction_is_unknown_only_where_oracle_has_it(release, known, monkeypatch):
    from dbmasker.db.oracle import OracleAdapter

    adapter = OracleAdapter.__new__(OracleAdapter)
    adapter.release, adapter.version = release, release[0]
    adapter.config = type("Config", (), {"sysdba": False})()
    monkeypatch.setattr(adapter, "_has_privilege", lambda name: False)
    monkeypatch.setattr(adapter, "_readable", lambda *views: None)
    found = adapter._check_redaction(Table("S", "T", []))
    assert found.status == ("NOT APPLICABLE" if known else "UNKNOWN")
