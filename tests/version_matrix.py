"""One line of evidence for the version matrix, from a real server.

    DBMASKER_TEST_PASSWORD=... DBM_MATRIX_KEY=... python tests/version_matrix.py ENGINE HOST:PORT:DATABASE:USER OUT.json

Works only on tables named ``dbm_t_matrix`` that it creates itself. Every run uses the same synthetic rows and the
same mapping key, so the masked values of all engines have to be identical.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "src")]
ENGINE, SPEC, OUT = sys.argv[1:4]
os.environ[f"DBMASKER_TEST_{ENGINE.upper()}"] = SPEC
os.environ["DBMASKER_HOME"] = tempfile.mkdtemp(prefix="dbmasker-matrix-")

from support import ApprovedRunner, use_memory_keyring  # noqa: E402
from test_integration import Db, make_config  # noqa: E402

from dbmasker import __version__  # noqa: E402
from dbmasker.db import create_adapter  # noqa: E402
from dbmasker.engine import mapping  # noqa: E402
from dbmasker.engine.state import JobState  # noqa: E402
from dbmasker.errors import safe_error  # noqa: E402
from dbmasker.models import JobOptions, MaskPlan, MaskRule, TablePlan  # noqa: E402

ROWS, TABLE = 4000, "dbm_t_matrix"
COLUMNS = [("id", "int NOT NULL PRIMARY KEY"), ("msisdn", "str:20"), ("email", "str:120"), ("note", "str:200")]


def rows() -> list[tuple]:
    return [(i, f"+99450{i:07d}", f"subscriber{i}@synthetic.example", f"call +99450{i:07d} back")
            for i in range(1, ROWS + 1)]


def wait() -> None:
    """A container that was just started needs a while."""
    end = time.monotonic() + float(os.environ.get("DBM_MATRIX_WAIT", "50"))
    while True:
        try:
            if ENGINE == "mssql":
                config = make_config(ENGINE)
                name, config.database = config.database, "master"
                with create_adapter(config) as adapter:
                    adapter.conn.autocommit(True)
                    adapter.execute(f"IF DB_ID('{name}') IS NULL CREATE DATABASE [{name}]")
            if ENGINE == "oracle":
                config = make_config(ENGINE)
                owner, config.user, config.sysdba = config.user, "sys", True
                with create_adapter(config) as adapter:
                    adapter.execute(f"GRANT SELECT_CATALOG_ROLE TO {owner}")
            with create_adapter(make_config(ENGINE)):
                return
        except Exception as exc:
            if time.monotonic() > end:
                raise SystemExit(f"{ENGINE} {SPEC}: not reachable: {safe_error(exc)}") from exc
            time.sleep(3)


def main() -> int:
    use_memory_keyring()
    wait()
    db = Db(ENGINE)
    ok_text = db.adapter.compatibility()[1]
    line = {"engine": ENGINE, "tool": __version__, "client": platform.platform(), "python": platform.python_version(),
            "server": db.adapter.server_info().version.splitlines()[0], "driver": ok_text,
            "facts": db.adapter.server_facts()}
    plan = MaskPlan([TablePlan(db.schema, db.n(TABLE), [
        MaskRule(db.n("msisdn"), "msisdn", {"other": "fail"}, "phone"), MaskRule(db.n("email"), "email", {}, "email"),
        MaskRule(db.n("note"), "text_scrub", {}, "free_text")])])
    profile = Path(tempfile.mkdtemp()) / "matrix.json"
    mapping.create(profile, "version-matrix", "synthetic", 1, "env:DBM_MATRIX_KEY", plan)

    def options(**kw) -> JobOptions:
        return JobOptions(**{"dry_run": False, "batch_size": 500, "workers": 2, "strict_verify": True,
                             "mapping_profile": str(profile), **kw})

    def read() -> list[tuple]:
        return [tuple(r) for r in db.fetch(TABLE, [c for c, _ in COLUMNS], ["id"])]

    def step(name: str, check) -> None:
        began = time.monotonic()
        try:
            line[name] = "PASS" if check() else "FAIL"
        except Exception as exc:
            line[name] = f"FAIL: {safe_error(exc)}"
        line[f"{name} seconds"] = round(time.monotonic() - began, 1)
        db.adapter.rollback()

    def scanned() -> bool:
        from dbmasker.detect.scanner import scan

        found = scan(db.adapter, [db.schema])
        categories = {f.column.lower(): f.category for f in found.findings if f.table == db.n(TABLE)}
        read = not found.errors and found.scanned_tables > 0
        return read and categories.get("msisdn") == "phone" and categories.get("email") == "email" and "note" in categories

    def dry() -> bool:
        return ApprovedRunner(db.config, plan, options(dry_run=True)).run().ok and read() == rows()

    masked: list[list[tuple]] = []

    def executed() -> bool:
        result = ApprovedRunner(db.config, plan, options()).run()
        masked.append(read())
        line["verification"] = "PASS" if result.release.ready else f"FAIL: {result.release.reasons}"
        return result.ok and not {r[1] for r in masked[0]} & {r[1] for r in rows()}

    def resumed() -> bool:
        db.create(TABLE, COLUMNS, rows())
        cancel = threading.Event()

        def stop(progress) -> None:
            if progress.status == "running" and progress.rows_done:
                cancel.set()

        first = ApprovedRunner(db.config, plan, options(), progress=stop, cancel=cancel).run()
        half = sum(a[1] != b[1] for a, b in zip(read(), rows(), strict=True))
        line["rows before the interruption"] = half
        job = JobState.load(first.job_id)
        second = ApprovedRunner(db.config, MaskPlan.from_dict(job.plan), options(), resume=job).run()
        return not first.ok and 0 < half < ROWS and second.ok and second.release.ready and read() == masked[0]

    db.create(TABLE, COLUMNS, rows())
    try:
        step("scan", scanned)
        step("dry run", dry)
        step("execution", executed)
        step("interrupted resume", resumed)
        line["tokens"] = hashlib.sha256(json.dumps([[int(r[0]), *r[1:]] for r in masked[0]]).encode()).hexdigest() if masked else ""
    finally:
        db.adapter.rollback()
        db.drop(TABLE)
        db.adapter.close()
    Path(OUT).write_text(json.dumps(line, indent=1), encoding="utf-8")
    failed = [k for k, v in line.items() if str(v).startswith("FAIL")]
    print(line["server"][:70], "FAILED: " + ", ".join(f"{k} {line[k]}" for k in failed) if failed else "all PASS",
          line["tokens"][:12])
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
