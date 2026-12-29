"""Command line interface, for servers and scheduled refreshes of test databases.

The password is read from the DBMASKER_PASSWORD environment variable or prompted.
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

from dbmasker import __version__
from dbmasker.db import create_adapter
from dbmasker.detect import coverage as cov
from dbmasker.detect.coverage import Manifest, Readiness, assess
from dbmasker.detect.scanner import MODES, PROFILES, scan
from dbmasker.engine import mapping
from dbmasker.engine.approval import (
    load_plan,
    parse_exclusions,
    plan_from_scan,
    revalidate,
    save_plan,
    seal,
    set_aside,
)
from dbmasker.engine.history import record_scan
from dbmasker.engine.runner import JobRunner, PreflightError, TableProgress, discard_job
from dbmasker.engine.state import JobState
from dbmasker.engine.targets import ENVIRONMENTS, approve, match_target, targets_path
from dbmasker.errors import (
    EXIT_CANCELLED,
    EXIT_COVERAGE,
    EXIT_OK,
    EXIT_POLICY,
    EXIT_RUNTIME,
    EXIT_TARGET,
    EXIT_USAGE,
    InputError,
    SafeError,
    TargetError,
    safe_error,
)
from dbmasker.logging_setup import setup_logging
from dbmasker.models import ENGINES, ConnectionConfig, JobOptions, MaskPlan
from dbmasker.report import export_findings, export_job, scan_status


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


def _evidence_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--deep", action="append", default=[], metavar="SCHEMA.TABLE[.COLUMN]",
                        help="read these completely ('*' = everything); repeatable")
    parser.add_argument("--exclude", action="append", default=[], metavar="SCHEMA.TABLE[.COLUMN]=REASON",
                        help="leave out, with the reason; repeatable")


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
    scan_p.add_argument("--sample", type=int, default=200, help="rows sampled per table (0 = names only)")
    scan_p.add_argument("--profile", choices=[p for p in PROFILES if p], default="",
                        help="additional discovery rules for a country and sector")
    scan_p.add_argument("--mode", choices=MODES, default="spread",
                        help="spread: rows from all parts of a table; quick: its first rows")
    scan_p.add_argument("--inventory", help="text file with one schema.table per line that must be covered")
    _evidence_args(scan_p)
    scan_p.add_argument("--plan", default="masking.plan.json", help="plan file to write")
    scan_p.add_argument("--report", help="report file (.html, .csv or .json)")
    scan_p.add_argument("--min-confidence", choices=["High", "Medium", "Low"], default="Medium")

    again = sub.add_parser("revalidate", help="scan again and approve an edited or older plan")
    _connection_args(again)
    again.add_argument("plan")
    again.add_argument("--schema", action="append", help="scope, when the plan does not record one")
    again.add_argument("--sample", type=int, default=200)
    _evidence_args(again)

    target = sub.add_parser("target", help="databases that may be masked")
    actions = target.add_subparsers(dest="action", required=True)
    show = actions.add_parser("show", help="what the connected server says about itself")
    _connection_args(show)
    allow = actions.add_parser("approve", help="allow masking of the connected database")
    _connection_args(allow)
    allow.add_argument("--alias", required=True)
    allow.add_argument("--environment", required=True, choices=ENVIRONMENTS)
    allow.add_argument("--approved-by", required=True)
    allow.add_argument("--confirm", required=True, metavar="FINGERPRINT", help="from 'target show', at least 12 characters")
    allow.add_argument("--isolation", default="", help="how outbound jobs, links and replication were cut off")
    allow.add_argument("--acknowledge", action="append", default=[], metavar="CHECK=REASON",
                       help="accept a finding of the safety checks on this copy")
    allow.add_argument("--expires", default="", metavar="YYYY-MM-DD")

    profile = sub.add_parser("profile", help="shared mapping: equal masked values across databases")
    actions = profile.add_subparsers(dest="action", required=True)
    init = actions.add_parser("init", help="write a profile from a plan")
    init.add_argument("plan")
    init.add_argument("--out", required=True)
    init.add_argument("--name", required=True)
    init.add_argument("--scope", required=True, help="tenant or refresh the mapping belongs to")
    init.add_argument("--profile-version", type=int, default=1)
    init.add_argument("--key-ref", required=True, help="env:NAME, file:/path or keyring:NAME")
    check = actions.add_parser("check", help="test that profile, key and program version fit together")
    check.add_argument("file")
    suggest = actions.add_parser("suggest", help="propose column groups across databases, for review")
    suggest.add_argument("plans", nargs="+", metavar="ALIAS=PLAN")

    discard = sub.add_parser("discard", help="give up an unfinished job; its tables stay partly masked")
    _connection_args(discard)
    discard.add_argument("job_id")
    discard.add_argument("--confirm-database", help="the database/service name")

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
    run.add_argument("--strict-verify", action="store_true",
                     help="record the expected result of every row first, compare every row afterwards")
    run.add_argument("--mapping-profile", default="", metavar="FILE", help="shared mapping, see 'profile init'")
    run.add_argument("--show-originals", action="store_true", help="dry run: print real values in the preview")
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


def _on_interrupt(message: str) -> threading.Event:
    cancel = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: (cancel.set(), print(message, file=sys.stderr)))
    return cancel


def _scan_progress(index: int, total: int, table: str) -> None:
    if table:
        print(f"  [{index + 1}/{total}] {table}", flush=True)


def _passphrase() -> str:
    return os.environ.get("DBMASKER_PASSPHRASE", "")


def _incomplete(manifest: Manifest, readiness: Readiness) -> bool:
    """Something that was asked for could not be done. Names only, when asked for, is complete."""
    if manifest.mode != cov.METADATA:
        return bool(readiness.coverage)
    return bool(manifest.problems) or not manifest.tables or any(
        t.status not in (cov.METADATA, cov.EXCLUDED) for t in manifest.tables)


def _print_readiness(manifest: Manifest, readiness: Readiness) -> None:
    print(f"Coverage {scan_status(manifest, readiness)}")
    for label, lines in (("Not examined", readiness.coverage), ("Needs a decision", readiness.decisions),
                         ("Open for release", readiness.unresolved),
                         ("Below the chosen confidence", readiness.below_threshold)):
        for line in lines:
            print(f"{label}: {line}", file=sys.stderr)


def _plan_status(plan: MaskPlan, readiness: Readiness) -> str:
    if not plan.seal:
        return ("DRAFT, not approved: this computer has no credential store, set DBMASKER_PASSPHRASE")
    return "ready for review and execution" if readiness.ready else "DRAFT, cannot be executed"


def _cmd_scan(args) -> int:
    exclusions = parse_exclusions(args.exclude)
    inventory = []
    if args.inventory:
        lines = Path(args.inventory).read_text(encoding="utf-8-sig").splitlines()
        inventory = [x.strip() for x in lines if x.strip() and not x.startswith("#")]
    if args.sample < 0:
        raise InputError("--sample must not be negative")
    config = _config(args)
    kept = set_aside(args.plan)
    if kept:
        print(f"The existing plan was moved to {kept}")
    cancel = _on_interrupt("Stopping after the current table...")
    began = time.monotonic()
    with create_adapter(config) as adapter:
        result = scan(adapter, args.schema, args.sample, _scan_progress, cancel, profile=args.profile,
                      mode=args.mode, deep=args.deep, inventory=inventory, exclusions=exclusions)
    record_scan(result, config.label(), time.monotonic() - began)
    for f in result.findings:
        advice = f.method if f.action == "mask" else f"{f.action.upper()} ({f.advice})"
        print(f"{f.confidence:6} {f.schema}.{f.table}.{f.column}: {f.category} -> {advice}")
    plan = seal(plan_from_scan(result, args.min_confidence, exclusions), _passphrase())
    readiness = assess(plan)
    save_plan(plan, args.plan)
    print(f"\n{len(result.findings)} findings, {result.scanned_tables} of {len(result.manifest.tables)} tables read.")
    _print_readiness(result.manifest, readiness)
    print(f"Plan with {plan.rule_count()} rules written to {args.plan}: {_plan_status(plan, readiness)}.")
    if args.report:
        export_findings(result.findings, args.report, config.label(), result.manifest, readiness)
    if result.cancelled:
        return EXIT_CANCELLED
    return EXIT_COVERAGE if _incomplete(result.manifest, readiness) else EXIT_OK


def _cmd_revalidate(args) -> int:
    exclusions = parse_exclusions(args.exclude)
    old = load_plan(args.plan)
    cancel = _on_interrupt("Stopping after the current table...")
    with create_adapter(_config(args)) as adapter:
        plan = revalidate(adapter, old, _passphrase(), exclusions, _scan_progress, cancel, args.sample, args.deep,
                          args.schema)
    manifest, readiness = Manifest.from_dict(plan.manifest), assess(plan)
    _print_readiness(manifest, readiness)
    if manifest.cancelled:
        print("Cancelled: the plan file was not changed.", file=sys.stderr)
        return EXIT_CANCELLED
    kept = set_aside(args.plan)
    save_plan(plan, args.plan)
    print(f"{args.plan}: {_plan_status(plan, readiness)}. The previous version is {kept}")
    return EXIT_COVERAGE if readiness.coverage else EXIT_OK if readiness.ready and plan.seal else EXIT_POLICY


def _cmd_target(args) -> int:
    with create_adapter(_config(args)) as adapter:
        identity = adapter.identity()
        adapter.rollback()
    if args.action == "approve":
        accepted = {}
        for item in args.acknowledge:
            name, _, reason = item.partition("=")
            if not name.strip() or not reason.strip():
                raise InputError("--acknowledge needs CHECK=REASON")
            accepted[name.strip()] = reason.strip()
        target = approve(identity, args.alias, args.environment, args.approved_by, args.confirm, args.isolation,
                         accepted, args.expires)
        print(f"Approved '{target.alias}' ({target.environment}) in {targets_path()}")
        return EXIT_OK
    print(f"Engine:      {identity.engine} ({identity.version})")
    for label, values in (("Database", identity.fields), ("Server", identity.node)):
        for key, value in values.items():
            print(f"{label + ':':12} {key} = {value}")
    print(f"Role:        {identity.role}, {'writable' if identity.writable else 'NOT writable or unknown'}")
    if identity.unknown:
        print(f"Unknown:     {', '.join(identity.unknown)} (not readable by this account)")
    print(f"Fingerprint: {identity.fingerprint()}")
    try:
        print(f"Approved as: {match_target(identity).alias}")
    except TargetError as exc:
        print(f"Not approved: {exc}")
        return EXIT_TARGET
    return EXIT_OK


def _cmd_profile(args) -> int:
    if args.action == "init":
        profile = mapping.create(args.out, args.name, args.scope, args.profile_version, args.key_ref,
                                 load_plan(args.plan))
        print(f"{args.out}: {len(profile.policy)} domains ({', '.join(sorted(profile.policy))})")
    elif args.action == "check":
        profile = mapping.load(args.file)
        mapping.derive(profile)
        print(f"OK: '{profile.name}' version {profile.version}, scope {profile.scope}, "
              f"{len(profile.policy)} domains, digest {profile.digest()[:16]}")
    else:
        plans = {}
        for item in args.plans:
            alias, _, path = item.partition("=")
            if not path:
                raise InputError("write ALIAS=PLAN for each database")
            plans[alias] = load_plan(path)
        print(json.dumps(mapping.suggest_groups(plans), indent=2, ensure_ascii=False))
        print("For review: set approved_by before adding a group to a profile.", file=sys.stderr)
    return EXIT_OK


def _cmd_discard(args) -> int:
    config, job = _config(args), JobState.load(args.job_id)
    expected = config.database or config.dsn
    if args.confirm_database != expected:
        print(f"error: the tables of this job stay partly masked. Add --confirm-database '{expected}'", file=sys.stderr)
        return EXIT_USAGE
    discard_job(config, job)
    print(f"Job {job.job_id} discarded.")
    if job.constraints:
        print(f"Foreign keys stay suspended. Restore script: {job.restore_script}", file=sys.stderr)
    return EXIT_OK


def _cmd_run(args) -> int:
    resume = JobState.load(args.resume) if args.resume else None
    if resume:
        plan, options = MaskPlan.from_dict(resume.plan), JobOptions(**resume.options)
        options.dry_run = False
    else:
        if not args.plan:
            print("error: a plan file is required", file=sys.stderr)
            return EXIT_USAGE
        plan = load_plan(args.plan)
        options = JobOptions(
            batch_size=max(1, args.batch_size), workers=args.workers, dry_run=not args.execute,
            allow_temp_key=args.allow_temp_key, pause_ms=args.pause_ms,
            mask_foreign_keys=args.mask_foreign_keys, verify=not args.no_verify,
            split_rows=max(0, args.split_rows), strict_verify=args.strict_verify,
            mapping_profile=str(Path(args.mapping_profile).absolute()) if args.mapping_profile else "",
            preview_originals=args.show_originals and not args.execute,
        )
    config = _config(args)
    if not options.dry_run:
        expected = config.database or config.dsn
        if args.confirm_database != expected:
            print(f"error: masking is irreversible. Add --confirm-database '{expected}' to proceed.",
                  file=sys.stderr)
            return EXIT_USAGE

    cancel = _on_interrupt("Stopping after the current batch...")
    runner = JobRunner(config, plan, options, _passphrase(), resume, _progress, cancel)
    try:
        result = runner.run()
    except PreflightError as exc:
        print(exc, file=sys.stderr)
        return EXIT_CANCELLED if cancel.is_set() else exc.exit_code
    for issue in result.issues:
        print(issue)
    if result.preview_note:
        print(result.preview_note)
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
    if result.dry_run:
        return EXIT_OK if result.ok else EXIT_RUNTIME
    print(f"Verification: {result.verification}{'' if result.verified else ', FAILED'}")
    print("Release: " + ("ready" if result.release.ready else "NOT ready"))
    for reason in result.release.reasons:
        print(f"  - {reason}")
    if not result.verified:
        print("Verification FAILED: do not share this database.", file=sys.stderr)
    if result.constraint_error or any(t.status != "done" for t in result.tables):
        print(f"Job incomplete. Resume with: --resume {result.job_id}", file=sys.stderr)
        if cancel.is_set() and not result.constraint_error:
            return EXIT_CANCELLED
    return result.exit_code


def _cmd_selftest(oracle_client: bool = False) -> int:
    failed = 0
    for engine, label in ENGINES.items():
        try:
            create_adapter(ConnectionConfig(engine))
            print(f"OK      {label}")
        except Exception as exc:
            failed = 1
            print(f"FAILED  {label}: {safe_error(exc)}")
    if oracle_client:
        from dbmasker.db import oracle_client as client

        try:
            client.enable()
            import oracledb

            version = ".".join(map(str, oracledb.clientversion()))
            print(f"OK      Oracle Instant Client {version} from {client.find_client()}")
        except Exception as exc:
            failed = 1
            print(f"FAILED  Oracle Instant Client: {safe_error(exc)}")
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
    commands = {"test": _cmd_test, "scan": _cmd_scan, "run": _cmd_run, "revalidate": _cmd_revalidate,
                "target": _cmd_target, "profile": _cmd_profile, "discard": _cmd_discard}
    try:
        return commands[args.command](args)
    except KeyboardInterrupt:
        return EXIT_CANCELLED
    except SafeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE if isinstance(exc, InputError) else exc.exit_code
    except Exception as exc:
        logging.getLogger("dbmasker.cli").exception("command failed")
        print(f"error: {safe_error(exc)}", file=sys.stderr)
        return EXIT_RUNTIME
