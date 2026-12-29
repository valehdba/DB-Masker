"""Command line interface, for servers and scheduled refreshes of test databases.

The password is read from the DBMASKER_PASSWORD environment variable or prompted.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
import threading

from dbmasker import __version__
from dbmasker.db import create_adapter
from dbmasker.detect.scanner import scan
from dbmasker.engine.runner import JobRunner, PreflightError, TableProgress
from dbmasker.engine.state import JobState
from dbmasker.logging_setup import setup_logging
from dbmasker.masking.methods import suggest_rule
from dbmasker.models import ENGINES, ConnectionConfig, JobOptions, MaskPlan
from dbmasker.report import export_findings, export_job


def _connection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--engine", required=True, choices=list(ENGINES))
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--database", default="", help="database name, or Oracle service name")
    parser.add_argument("--user", default="")
    parser.add_argument("--dsn", default="", help="Oracle Easy Connect string or TNS descriptor")
    parser.add_argument("--sysdba", action="store_true", help="Oracle: connect AS SYSDBA")
    parser.add_argument("--windows-auth", action="store_true", help="SQL Server integrated security")
    parser.add_argument("--tls", choices=["default", "require", "verify"], default="default")
    parser.add_argument("--ca-file", default="")
    parser.add_argument("--oracle-client-dir", default="", help="use Oracle Client (thick mode)")


def _config(args: argparse.Namespace) -> ConnectionConfig:
    password = os.environ.get("DBMASKER_PASSWORD", "")
    if not password and not args.windows_auth:
        password = getpass.getpass("Database password: ")
    return ConnectionConfig(
        engine=args.engine, host=args.host, port=args.port, database=args.database, user=args.user,
        password=password, dsn=args.dsn, sysdba=args.sysdba, windows_auth=args.windows_auth,
        tls=args.tls, ca_file=args.ca_file, oracle_client_dir=args.oracle_client_dir,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dbmasker", description="Find and mask sensitive data.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("gui", help="open the desktop application")

    test = sub.add_parser("test", help="test a connection")
    _connection_args(test)

    scan_p = sub.add_parser("scan", help="find sensitive columns and write a masking plan")
    _connection_args(scan_p)
    scan_p.add_argument("--schema", action="append", help="repeatable; default: all user schemas")
    scan_p.add_argument("--sample", type=int, default=200, help="rows sampled per table")
    scan_p.add_argument("--plan", default="masking.plan.json", help="plan file to write")
    scan_p.add_argument("--report", help="report file (.html, .csv or .json)")
    scan_p.add_argument("--min-confidence", choices=["High", "Medium", "Low"], default="Medium")

    run = sub.add_parser("run", help="apply a plan (dry run unless --execute)")
    _connection_args(run)
    run.add_argument("plan", nargs="?", help="plan file (not needed with --resume)")
    run.add_argument("--execute", action="store_true", help="really change the data")
    run.add_argument("--confirm-database", help="required with --execute: the database/service name")
    run.add_argument("--resume", metavar="JOB_ID", help="continue an interrupted job")
    run.add_argument("--batch-size", type=int, default=2000)
    run.add_argument("--workers", type=int, default=2, help="database connections used at the same time")
    run.add_argument("--split-rows", type=int, default=500_000,
                     help="share tables from this size between workers (0 = never)")
    run.add_argument("--pause-ms", type=int, default=0, help="throttle between batches")
    run.add_argument("--allow-temp-key", action="store_true", help="MySQL/SQL Server tables without a key")
    run.add_argument("--mask-foreign-keys", action="store_true",
                     help="mask linked columns together; constraints are suspended and restored")
    run.add_argument("--no-verify", action="store_true", help="skip the checks after masking")
    run.add_argument("--report", help="report file (.html or .json)")

    sub.add_parser("jobs", help="list unfinished jobs")
    selftest = sub.add_parser("selftest", help="check that all database drivers load")
    selftest.add_argument("--oracle-client", action="store_true", help="also load Oracle Instant Client")
    return parser


def _progress(p: TableProgress) -> None:
    if p.status == "running" and p.rows_total:
        print(f"  {p.table}: {p.rows_done:,}/{p.rows_total:,} rows ({p.rows_per_second:,.0f}/s)", flush=True)
    elif p.status != "waiting":
        print(f"  {p.table}: {p.status} {p.message}".rstrip(), flush=True)


def _cmd_test(args) -> int:
    with create_adapter(_config(args)) as adapter:
        info = adapter.server_info()
    print(f"OK: {info.version}\nUser: {info.user} ({info.privilege_label})\nDatabase: {info.database}")
    for note in info.notes:
        print(f"Note: {note}")
    return 0


def _cmd_scan(args) -> int:
    config = _config(args)
    with create_adapter(config) as adapter:
        result = scan(adapter, args.schema, args.sample,
                      progress=lambda i, n, t: t and print(f"  [{i + 1}/{n}] {t}", flush=True))
    order = {"Low": 0, "Medium": 1, "High": 2}
    tables = {(t.schema, t.name): t for t in result.tables}
    plan = MaskPlan()
    for f in result.findings:
        print(f"{f.confidence:6} {f.schema}.{f.table}.{f.column}: {f.category} -> {f.method}")
        if order[f.confidence] >= order[args.min_confidence]:
            column = tables[(f.schema, f.table)].column(f.column)
            plan.add(f.schema, f.table, suggest_rule(column, f.category, f.params))
    with open(args.plan, "w", encoding="utf-8") as handle:
        json.dump(plan.to_dict(), handle, indent=2)
    print(f"\n{len(result.findings)} findings in {result.scanned_tables} tables. "
          f"Plan with {plan.rule_count()} rules written to {args.plan}. Review it before running.")
    for error in result.errors:
        print(f"Skipped: {error}", file=sys.stderr)
    if args.report:
        export_findings(result.findings, args.report, config.label())
    return 0


def _cmd_run(args) -> int:
    resume = JobState.load(args.resume) if args.resume else None
    if resume:
        plan, options = MaskPlan.from_dict(resume.plan), JobOptions(**resume.options)
        options.dry_run = False
    else:
        if not args.plan:
            print("error: a plan file is required", file=sys.stderr)
            return 2
        with open(args.plan, encoding="utf-8") as handle:
            plan = MaskPlan.from_dict(json.load(handle))
        options = JobOptions(
            batch_size=max(1, args.batch_size), workers=args.workers, dry_run=not args.execute,
            allow_temp_key=args.allow_temp_key, pause_ms=args.pause_ms,
            mask_foreign_keys=args.mask_foreign_keys, verify=not args.no_verify,
            split_rows=max(0, args.split_rows),
        )
    config = _config(args)
    if not options.dry_run:
        expected = config.database or config.dsn
        if args.confirm_database != expected:
            print(f"error: masking is irreversible. Add --confirm-database '{expected}' to proceed.",
                  file=sys.stderr)
            return 2
    if resume:
        saved = resume.connection
        current = config.public_dict()
        if any(saved.get(k) != current.get(k) for k in ("engine", "host", "port", "database", "dsn")):
            print("error: this job belongs to a different server or database", file=sys.stderr)
            return 2

    cancel = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: (cancel.set(), print("Stopping after the current batch...")))
    runner = JobRunner(config, plan, options, os.environ.get("DBMASKER_PASSPHRASE", ""),
                       resume, _progress, cancel)
    try:
        result = runner.run()
    except PreflightError as exc:
        print(exc, file=sys.stderr)
        return 1
    for issue in result.issues:
        print(issue)
    for table in result.tables:
        print(f"{table.table}: {table.status}, {table.rows:,} rows, {table.strategy} {table.error}".rstrip())
        for column, before, after in table.preview:
            print(f"    {column}: {before!r} -> {after!r}")
    for check in result.checks:
        print(f"{check.status.upper():4} {check.table}.{check.column}: {check.name}: {check.detail}")
    if result.constraint_error:
        print(f"Foreign keys were NOT restored: {result.constraint_error}\n"
              f"Restore script: {result.restore_script}", file=sys.stderr)
    if args.report:
        export_job(result, args.report, config.label())
    if not result.verified:
        print("Verification FAILED: review the checks above before sharing this database.", file=sys.stderr)
    if not result.dry_run and (result.constraint_error or any(t.status != "done" for t in result.tables)):
        print(f"Job incomplete. Resume with: --resume {result.job_id}", file=sys.stderr)
    return 0 if result.ok else 1


def _cmd_selftest(oracle_client: bool = False) -> int:
    failed = 0
    for engine, label in ENGINES.items():
        try:
            create_adapter(ConnectionConfig(engine))
            print(f"OK      {label}")
        except Exception as exc:
            failed = 1
            print(f"FAILED  {label}: {exc}")
    if oracle_client:
        from dbmasker.db import oracle_client as client

        try:
            client.enable()
            import oracledb

            version = ".".join(map(str, oracledb.clientversion()))
            print(f"OK      Oracle Instant Client {version} from {client.find_client()}")
        except Exception as exc:
            failed = 1
            print(f"FAILED  Oracle Instant Client: {exc}")
    return failed


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    setup_logging()
    if args.command in (None, "gui"):
        from dbmasker.gui.app import main as gui_main

        return gui_main()
    if args.command == "selftest":
        return _cmd_selftest(args.oracle_client)
    if args.command == "jobs":
        for job in JobState.unfinished():
            print(f"{job.job_id}  {job.status:9}  {job.connection.get('engine')} "
                  f"{job.connection.get('host')}/{job.connection.get('database')}")
        return 0
    try:
        return {"test": _cmd_test, "scan": _cmd_scan, "run": _cmd_run}[args.command](args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
