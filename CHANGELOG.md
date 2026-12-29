# Changelog

## 2.1.1 (2026-12-29)
- When the check before **Start masking** breaks, for example because the connection is lost, the approval is withdrawn and
  the reason is shown.
- A connection lost while a worker checks the identity of the server is retried. Before, it was reported as a missing
  privilege and the table failed (seen on MySQL).
- The buttons of the Execution Center fit in Russian on small windows.
- The generated SQL scripts are tested with psql, mysql, sqlcmd and SQL*Plus on PostgreSQL 14 and 17, MySQL 8.0,
  SQL Server 2022, Oracle 23ai, and by hand on Oracle 11.2.

## 2.1.0 (2026-12-29)
- **Start masking** does the remaining steps with one button: it approves and validates the plan, asks once with the
  verified database name, masks and verifies. A database still has to be registered, and open points still stop it.
- The way from connection to verification is shown as six steps on the Dashboard and in the Execution Center.
- Live progress: percent, start time, duration, remaining time and expected finish, also in the status bar. The estimate
  uses the average speed of the last 20 seconds.
- **Generate SQL script** writes the plan as a script that a DBA runs by hand (psql, mysql, sqlcmd, SQL*Plus). The key is
  never in the file, the script refuses to run on another database, and columns it cannot mask are listed.

## 2.0.2 (2026-12-29)
- Azercell logo on the Dashboard, for light and dark themes.
- CI tests each database in its own job. A release repeats the database tests only when they have not passed on the same files.

## 2.0.1 (2026-12-29)
- New application icon that stays readable at 16 pixels.
- The author is shown on the About page and in the file properties of both executables.
- Releases are signed when a code signing certificate is configured (`docs/windows-build.md`). Without one, Windows still
  shows an unknown publisher.

## 2.0.0 (2026-12-29)

### Changed: action needed
- Masking runs only on databases you approved (`target approve`, or **Register this database**). Production,
  replicas, read-only and unknown databases are refused with exit code 6.
- Plans carry scan evidence and a seal. Plans of 1.x open for reading and need `revalidate` before they run.
- Incomplete scans return 3 and produce drafts. Exit codes: 0 ok, 1 runtime, 2 arguments, 3 incomplete discovery,
  4 verification failed, 5 plan/policy/key, 6 unsafe target, 130 cancelled.
- Dry runs hide original values (`--show-originals` shows them).
- `--tls verify` is refused for SQL Server, whose driver cannot verify certificates.

### Added
- New desktop interface: dashboard, connection check, database explorer, scan, own classification rules,
  relationships, plan designer with undo, policies, validation, execution with live figures, job history,
  verification, reports (HTML, PDF, XLSX, CSV, JSON), settings and logs. Light, dark and high contrast.
  English, Azerbaijani, Turkish and Russian, chosen from the globe button in the top bar.
- Shared mapping profiles: equal values become equal results in several databases and engines.
- Discovery profile for telecom and Azerbaijan: MSISDN in every notation, SIM and device ids, local ids.
- Coverage of every table and column in each scan, spread sampling over partitions, `--deep`, `--inventory`,
  `--exclude` with a reason.
- Strict verification of every row, and a release decision that stays closed while anything is open.
- Safety checks before writing: row filters, dynamic masking, triggers, history, change capture, replication,
  storage engine, composite and expression keys.
- Large tables are divided between several workers (`--split-rows`).
- Preview of the first 100 rows of a table by right click.
- Main events (connection, approval, scan, job) are in the application log, without values.

### Fixed
- A failed sample was counted as a scanned table, and a partial scan returned success.
- The documentation promised equal values across databases with one passphrase. That never worked.
- Azerbaijani phone numbers without `+`, or stored as numbers, were missed; text inside JSON was not searched.
- Job files held the masking key in plain text; errors and reports could quote values.
- With a passphrase the credential store is not opened any more: on a server its dialog blocked the job.
- The advice for colliding numeric keys named methods that do not fit numbers.
- **Retry failed** left out tables that had been denied.
- PyInstaller found the application only when it was also installed.

## 1.4.0

### Fixed
- Oracle 11g and older could not be used: Instant Client is now found and loaded automatically
  when the built-in driver reports an unsupported server, and SQL that needed 12c was replaced
  on older versions.
- A killed Oracle session in client mode is retried.
- The Windows executable could not load Instant Client.
- The Oracle driver is kept below 4.0, which dropped Instant Client older than 19c.

## 1.3.0

### Added
- Warnings about indirect copies of masked data: lookalike tables, materialized views,
  statistics, change capture, replication and binary logs, each with a suggested fix.

## 1.2.0

### Added
- JSON and XML: sensitive fields are found inside documents (native and text columns) and masked
  in place, one method per path; verification checks the values inside.

### Fixed
- Oracle `XMLTYPE` columns were treated as generated columns and never scanned.
- Oracle: updating several large text values in one batch failed with ORA-24816.

## 1.1.0

### Added
- Foreign key masking: linked columns are masked identically; constraints are suspended and
  restored, with a restore script written first (`--mask-foreign-keys`).
- Verification after masking, shown in the application and in run reports (`--no-verify`).

### Fixed
- Masking a unique column could fail half way when a new value equalled another row's old value.
  Such a plan is now refused before anything is written.

## 1.0.0

First release: discovery, masking and resumable execution for PostgreSQL, Oracle, SQL Server
and MySQL, as a Windows desktop application and a command line tool.
