"""The generated SQL scripts, run by the database's own client inside its test container."""

import datetime as dt
import os
import re
import shutil
import subprocess
from decimal import Decimal
from pathlib import Path

import pytest
from test_integration import ENGINES, Db

from dbmasker.engine.script import DIALECTS, generate
from dbmasker.models import Column, ForeignKey, MaskPlan, MaskRule, Table, TablePlan, UniqueKey

ROOT = Path(__file__).resolve().parent.parent
SERVICE = {"postgresql": "postgres", "mysql": "mysql", "mssql": "mssql", "oracle": "oracle"}
KEY = "a-synthetic-key-for-tests-only"
COLUMNS = [
    ("id", "int NOT NULL PRIMARY KEY", "", {}), ("email", "str:120 NOT NULL UNIQUE", "email", {}),
    ("first_name", "str:50", "first_name", {}), ("whole_name", "str:80", "full_name", {}),
    ("phone", "str:30", "msisdn", {"group": "phone"}), ("phone2", "str:30", "msisdn", {"group": "phone"}),
    ("card", "str:20", "credit_card", {}), ("fin", "str:10", "format_preserving", {}),
    ("code", "str:12", "format_preserving", {"keep_prefix": 2}), ("token", "str:16", "hash", {}),
    ("note", "str:60", "redact", {"keep_first": 1}), ("addr", "str:90", "address", {}), ("town", "str:5", "city", {}),
    ("iban", "str:34", "iban", {}), ("fixed", "str:20", "fixed", {"value": "it's & masked;"}),
    ("gone", "str:20", "nullify", {}), ("born", "date", "date_shift", {"max_days": 30}), ("since", "date", "date_year", {}),
    ("salary", "money", "number_noise", {"percent": 10}), ("score", "int", "random_number", {"min": 5, "max": 9}),
    ("acc", "int", "format_preserving", {}),
]
N = 300


def rows():
    for i in range(1, N + 1):
        yield (i, f"person{i}@corp.az", f"Person{i % 40}", f"Person{i} Test", f"+99450{i:07d}", f"050 {i:07d}",
               "4111 1111 1111 1111", f"{1000000 + i}", f"AZ{i:05d}x", f"secret{i}", f"O'Neil {i}", f"Street {i}", "Baku",
               f"AZ21NABZ{i:020d}", "x", "y", dt.date(1980, 1, 1) + dt.timedelta(days=i), dt.date(2001, 5, 17),
               Decimal("1500.50"), i, 100000 + i) if i % 10 else (i, f"person{i}@corp.az", *[None] * (len(COLUMNS) - 2))


@pytest.fixture(params=ENGINES)
def db(request):
    if shutil.which("docker") is None:
        pytest.skip("needs the clients inside the test containers")
    database = Db(request.param)
    database.create("dbm_t_script", [c[:2] for c in COLUMNS], list(rows()))
    yield database
    database.adapter.rollback()
    database.drop("dbm_t_script")
    database.adapter.close()


def run(db, text):
    """Returns ``(exit code, output)``."""
    c = db.config
    script = text.encode("utf-8-sig" if db.engine == "mssql" else "utf-8")
    inside = {
        "postgresql": f"psql -U {c.user} -d {c.database} -f /tmp/dbm.sql",
        "mysql": f"MYSQL_PWD=$DBM_PASSWORD mysql --skip-reconnect -u {c.user} {c.database} < /tmp/dbm.sql",
        "mssql": f"SQLCMDPASSWORD=$DBM_PASSWORD /opt/mssql-tools18/bin/sqlcmd -C -b -S localhost -U {c.user} -d {c.database} "
                 "-i /tmp/dbm.sql",
        "oracle": f"echo {KEY} | sqlplus -L -S {c.user}/$DBM_PASSWORD@localhost/{c.database} @/tmp/dbm.sql",
    }[db.engine]
    password = os.environ["DBMASKER_TEST_PASSWORD"]
    done = subprocess.run(
        ["docker", "compose", "-f", str(ROOT / "docker-compose.test.yml"), "exec", "-T", "-e", "DBM_PASSWORD",
         SERVICE[db.engine], "sh", "-c", f"cat > /tmp/dbm.sql && {{ {inside}; }}; code=$?; rm -f /tmp/dbm.sql; exit $code"],
        input=script, capture_output=True, timeout=120,
        env={**os.environ, "DBM_TEST_PASSWORD": password, "DBM_PASSWORD": password})
    return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")


def script_of(db, database=""):
    table = next(t for t in db.adapter.list_tables([db.schema]) if t.name == db.n("dbm_t_script"))
    fields = db.adapter.identity().fields
    db.adapter.rollback()
    plan = MaskPlan([TablePlan(db.schema, table.name, [MaskRule(db.n(c), m, p, c) for c, _, m, p in COLUMNS if m])])
    name = database or fields.get("database") or fields.get("container") or fields["name"]
    return generate(db.engine, name, plan, {(db.schema, table.name): table}, db.adapter.server_info().version)


def content(db):
    names = [c[0] for c in COLUMNS]
    return [dict(zip(names, row, strict=True)) for row in db.fetch("dbm_t_script", names, ["id"])]


def test_script_masks_every_column(db):
    before = content(db)
    script = script_of(db)
    assert script.missing == [] and script.columns == len(COLUMNS) - 1
    assert "corp.az" not in script.text and KEY not in script.text
    code, output = run(db, script.text)
    assert code == 0, output[-3000:]
    assert KEY not in output
    after = content(db)
    assert len(after) == N and [r["id"] for r in after] == [r["id"] for r in before]
    for old, new in zip(before, after, strict=True):
        assert re.fullmatch(r"[0-9a-f]{24}@example\.com", new["email"])
        if old["phone"] is None:
            assert all(new[c] is None for c in new if c not in ("id", "email")), new
            continue
        assert new["phone"][:6] == "+99450" and len(new["phone"]) == 13 and new["phone2"][:3] == "050"
        assert new["phone"][-7:] == new["phone2"][-7:]  # one subscriber in two notations
        assert re.fullmatch(r"411111\d{10}", new["card"])
        assert re.fullmatch(r"\d{7}", new["fin"]) and re.fullmatch(r"AZ[0-9A-F]{6}", new["code"])
        assert re.fullmatch(r"[0-9a-f]{16}", new["token"])
        assert new["note"] == "O" + "*" * (len(old["note"]) - 5) + old["note"][-4:]
        assert re.fullmatch(r"\d+ .+, \w+", new["addr"]) and 0 < len(new["town"]) <= 5
        assert re.fullmatch(r"AZ\d{26}", new["iban"])
        assert new["fixed"] == "it's & masked;" and new["gone"] is None
        shift = abs(_day(new["born"]) - _day(old["born"])).days
        assert 1 <= shift <= 30 and _day(new["since"]) == dt.date(2001, 1, 1)
        assert Decimal("1350.45") <= Decimal(str(new["salary"])) <= Decimal("1650.55")
        assert 5 <= new["score"] <= 9 and 100000 <= new["acc"] <= 199999
    filled = [(o, n) for o, n in zip(before, after, strict=True) if o["phone"]]
    for column in ("phone", "fin", "code", "token", "acc", "iban"):
        same = sum(o[column] == n[column] for o, n in filled)
        assert same <= 2, (column, same)
    names = {}
    for old, new in filled:
        assert names.setdefault(old["first_name"], new["first_name"]) == new["first_name"]
    assert len(set(names.values())) > 5


def _day(value):
    return value.date() if isinstance(value, dt.datetime) else value


def test_script_refuses_another_database(db):
    before = content(db)
    code, output = run(db, script_of(db, database="some_other_db").text)
    assert code != 0 and content(db) == before, output[-2000:]


@pytest.mark.parametrize("engine", list(DIALECTS))
def test_what_the_script_cannot_do_is_named(engine):
    text = Column("a", "varchar", "string", max_length=50)
    table = Table("s", "t\n; DROP TABLE x --", [
        text, Column("doc", "json", "json"), Column("free", "varchar", "string"), Column("ref", "int", "int"),
        Column("must", "varchar", "string", False), Column("tiny", "varchar", "string", max_length=12)],
        [UniqueKey("u", ["a"])], [ForeignKey("f", ["ref"], "s", "p", ["id"])])
    rules = [MaskRule("a", "phone"), MaskRule("doc", "document"), MaskRule("free", "text_scrub"),
             MaskRule("ref", "format_preserving"), MaskRule("must", "nullify"), MaskRule("tiny", "email"),
             MaskRule("nowhere", "hash")]
    script = generate(engine, "copy", MaskPlan([TablePlan("s", table.name, rules)]), {("s", table.name): table})
    assert [name.rsplit(".", 1)[1] for name, _ in script.missing] == ["doc", "free", "ref", "must", "tiny", "nowhere"]
    assert script.columns == 1 and "is unique" in script.text and "NOT APPROVED" in script.text
    assert "NOT MASKED BY THIS SCRIPT (6 columns)" in script.text
    assert not any(line.startswith("; DROP") and "UPDATE" not in line for line in script.text.split("UPDATE ")[0].splitlines())
