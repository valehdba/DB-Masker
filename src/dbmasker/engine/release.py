"""Finishing a job is not the same as having proof that the copy can be handed over."""

from __future__ import annotations

from dataclasses import dataclass, field

from dbmasker.detect.coverage import Readiness

PSEUDONYMS = ("Deterministic pseudonyms can be linked by whoever holds the key or a list of candidate values. "
              "This report is not a claim of irreversible anonymization.")
OUTSIDE = ("Backups, logs, history, replicas and messages sent earlier (SMS, email) are outside of this check and "
           "keep original values.")


@dataclass
class Release:
    ready: bool = False
    reasons: list[str] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=lambda: [PSEUDONYMS, OUTSIDE])


def decide(result, readiness: Readiness | None, critical: set[tuple[str, str]], verify: bool,
           strict: bool) -> Release:
    release = Release()

    def no(reason: str, remedy: str) -> None:
        release.reasons.append(reason)
        if remedy not in release.remediation:
            release.remediation.append(remedy)

    if result.dry_run:
        no("dry run: nothing was masked", "Execute the plan")
        return release
    unfinished = [t.table for t in result.tables if t.status != "done"]
    if unfinished:
        no(f"not finished: {', '.join(unfinished)}", f"Fix the cause, then resume job {result.job_id}")
    if result.constraint_error:
        no("suspended constraints were not restored", "Run the restore script, then resume the job")
    if not verify:
        no("unverified: verification was turned off", "Run the job with verification")
    for check in result.checks:
        if check.status == "fail":
            no(f"{check.table}.{check.column}: {check.name} failed", "Do not share this copy: restore it and "
                                                                     "mask it again")
    proven = {(c.table, c.column) for c in result.checks if c.name == STRICT and c.status == "pass"}
    if verify and critical - proven:
        missing = ", ".join(sorted(".".join(x) for x in critical - proven))
        no(f"no strict verification of critical columns: {missing}" if not strict
           else f"strict verification did not certify: {missing}",
           "Use strict verification (--strict-verify) on an idle copy")
    if readiness is None:
        no("this job has no scan evidence", "Scan the masked copy again and review it")
    else:
        for text in [*readiness.coverage, *readiness.decisions, *readiness.unresolved]:
            no(text, "Inspect the open fields (--deep), mask them, or exclude them with a reason")
    release.ready = not release.reasons
    return release


STRICT = "every row as expected"
