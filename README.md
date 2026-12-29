# DB Masker

Find sensitive data in **PostgreSQL, Oracle, SQL Server and MySQL**, get masking advice, and mask it
in place with deterministic methods, built-in lists or your own sample lists. Desktop application
(`DBMasker.exe`) plus a command line tool (`dbmasker-cli.exe`).

> **Masking is irreversible.** Run it on a restored copy or clone, never on production.

## Download

Get `DBMasker.exe` from [Releases](https://github.com/valehdba/DB-Masker/releases). No installation
and no database client are needed. The binaries are not code-signed, so Windows SmartScreen may
warn on first start; compare the file with `SHA256SUMS.txt`.

## Workflow

| Step | What you do |
|------|-------------|
| 1 Connect | Pick the engine, **Test connection**, then Connect. Profiles are saved without passwords. |
| 2 Scan | Column names (EN, AZ, TR, RU) and sampled values are analysed. Review, export the report. |
| 3 Plan | Adjust the method per column, add columns the scanner missed, save the plan. |
| 4 Run | **Validate**, **Preview** (dry run), then **Execute** (type the database name to confirm). |

Shortcuts: `Ctrl+1..5` switch pages, `F5` scans. A dark theme is under *View*.

## Masking methods

| Method | Keeps | Unique-safe |
|--------|-------|-------------|
| Format preserving | length, digit/letter shape, separators | yes |
| Fake email (`example.com`) | valid address | yes |
| Phone (keep prefix) | country/operator code | yes |
| Turkish ID (TCKN) | valid checksum | yes |
| Keyed hash (HMAC-SHA256) | stable pseudonym | yes |
| Card number | Luhn check, optionally BIN | no |
| IBAN | country, bank code, mod-97 checksum | no |
| Names, city, address, company | realistic values from built-in lists | no |
| My sample list | values from your TXT/CSV file | no |
| Shift date, keep year, number noise, random in range | realistic distribution | no |
| Set NULL, fixed value, redact, scrub text | | no |

Methods are **deterministic**: equal input in the same category gives equal output, so joins still
work. NULL and empty values stay as they are. By default the key is random per job. Enter a
**passphrase** to get the same results across several databases.

## Large tables and failures

```mermaid
flowchart LR
    A[Preflight] --> B{Unique key?}
    B -- yes --> C[Keyset batches<br/>commit data + checkpoint together]
    B -- no, PostgreSQL/Oracle --> D[Stream by ctid/ROWID<br/>one transaction]
    B -- no, MySQL/SQL Server --> E[Temporary identity column<br/>opt-in]
    E --> C
    C -- connection lost, deadlock --> F[Reconnect and continue]
    F --> C
```

- Memory use depends on the batch size, not the table size. Batches are capped at 200 rows for
  unbounded text columns.
- The checkpoint table `dbmasker_checkpoint` is updated in the same transaction as the data and
  emptied when the job completes. Without `CREATE TABLE` rights the journal is a local file.
- A stopped or crashed job appears under **Unfinished jobs**; **Resume** continues where it stopped.
  While a job is unfinished, its file in the application data folder holds the masking key (unless
  you used a passphrase). Protect that folder.
- Tables are processed in parallel; one failing table does not stop the others.
- Without a unique key the whole table is one transaction: size undo/WAL for it.

Measured on a laptop with local Docker databases (3 text columns, batch 5000, some engines
emulated): 10,000 to 25,000 rows/s with about 50 MB of client memory. Your numbers will differ.

## Preflight refuses plans that would fail half way

Masked foreign key or referenced columns (unless foreign key masking is on), `NOT NULL` columns set to NULL, unique columns with a
method that would create duplicates, methods that do not fit the column type, generated columns,
and tables with an unfinished job. It warns about triggers and temporal tables.

## Accounts

A dedicated least-privilege account is enough. `SELECT` and `UPDATE` on the tables are required;
`CREATE TABLE` enables in-database checkpoints.

```sql
-- PostgreSQL
GRANT USAGE, CREATE ON SCHEMA app TO masker;
GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA app TO masker;

-- MySQL (CREATE TEMPORARY TABLES makes updates much faster)
GRANT SELECT, UPDATE, CREATE, CREATE TEMPORARY TABLES ON appdb.* TO 'masker'@'%';
GRANT DELETE, INSERT ON appdb.dbmasker_checkpoint TO 'masker'@'%';

-- SQL Server
ALTER ROLE db_datareader ADD MEMBER masker;
ALTER ROLE db_datawriter ADD MEMBER masker;
GRANT CREATE TABLE TO masker;
GRANT ALTER ON SCHEMA::dbo TO masker;

-- Oracle
GRANT CREATE SESSION, CREATE TABLE TO masker;
GRANT UNLIMITED TABLESPACE TO masker;
GRANT SELECT, UPDATE ON app.customers TO masker;
```

Superuser, `sysadmin` and Oracle **AS SYSDBA** connections work and are flagged in the status bar.
Oracle-maintained schemas are never offered, and no objects are created in `SYS` or `SYSTEM`.

## Command line

```bash
export DBMASKER_PASSWORD=...        # or you are prompted
C="--engine postgresql --host db1 --database appcopy --user masker"
dbmasker-cli test $C
dbmasker-cli scan $C --schema app --plan app.plan.json --report findings.html
dbmasker-cli run  $C app.plan.json                       # dry run
dbmasker-cli run  $C app.plan.json --execute --confirm-database appcopy --report run.html
dbmasker-cli run  $C --resume JOB_ID --execute --confirm-database appcopy
```

A dry run prints sample current and masked values to the terminal, so treat that output as
sensitive. Exported reports list columns, methods and counts, not data; a database error message copied into
a run report could quote a value.

## After masking

Old values survive in places an `UPDATE` cannot reach: dead tuples, undo, WAL/redo/binlog,
flashback, CDC and temporal history, replicas and earlier backups. The application lists the
steps for your engine when a job finishes. Then scan again and test the application.

## Limitations

- Binary and array columns are not scanned; they can only be set to NULL.
- JSON / XML: fields are found by sampling; a field that only appears in unsampled rows is masked
  only if its text holds an email, IBAN, card or phone number. Key, element and attribute *names*
  are never changed. XML with entity declarations is refused.
- The scanner samples rows and uses heuristics. It can miss data: review the schema yourself.
- Foreign key masking needs a method that keeps values distinct (keyed hash, fake email, format
  preserving, phone, Turkish ID) and columns of the same data type.
- A unique column is refused when format preserving masking would collide with existing values;
  this is common for short or dense keys. The check does not cover multi-column unique keys.
- Verification works on a sample of up to 1000 rows per table. It is evidence, not proof.
- Foreign keys that are already disabled are not followed.
- Oracle: waits on rows locked by another session are not time limited. Mask an idle copy.
- SQL Server: Windows authentication is implemented but not tested; certificate verification is
  not available (encryption can be required).
- Tested against PostgreSQL 14 and 17, MySQL 8.0, SQL Server 2022, Oracle 11.2 XE, 18c XE and 23ai Free.
  MariaDB and older SQL Server releases are not tested.

## Oracle versions

| Server | What you need |
|---|---|
| 12.1 and newer | nothing: the built-in driver is used |
| 11.2 | Oracle Instant Client 19 (64-bit, Basic or Basic Light) |
| 9.2, 10g | Oracle Instant Client 11.2 (64-bit) |

Download the client from oracle.com and unzip it into a folder named `instantclient...` next to
`DBMasker.exe`; it is found automatically. Or point **Client directory** (`--oracle-client-dir`,
or the `DBMASKER_ORACLE_CLIENT` variable) at it. Restart the application after adding it.
On Linux the folder must also be in `LD_LIBRARY_PATH`. Instant Client 19 needs the Microsoft
Visual C++ 2017 runtime, and 11.2 needs the 2005 SP1 runtime.

Tested: 11.2 XE (through Instant Client 19), 18c XE and 23ai Free. **9i, 10g, 12c, 19c and 21c
have not been tested.**

## JSON and XML

The scan looks inside `json`, `jsonb`, `xml`, `XMLTYPE` and text columns that hold documents,
and proposes the method **JSON / XML fields** with one rule per path:

```
/customer/email = email
/customer/@phone = phone
/orders/*/card = credit_card
```

`*` stands for any array position. Only the listed values are rewritten, so key order, number
precision and namespaces are preserved, and a value masks the same way inside a document as in
an ordinary column. With `scrub_other` (default) the remaining text is also searched for emails,
IBANs, card and phone numbers. A value that is not a valid document stops the job
(`invalid_values = mask` replaces it in text columns instead). **Review the field list**: add
any path the sample missed.

## Indirect copies

Validate, Preview and Execute warn about places that keep real values after masking, with a
suggested fix. Nothing there is changed by the application.

| Engine | Checked |
|---|---|
| all | tables named like a copy (`customers_bak`, `audit_customers`) with the same column names |
| PostgreSQL | materialized views, publications, planner statistics |
| Oracle | materialized views, flashback archive, optimizer statistics |
| SQL Server | Change Data Capture, Change Tracking, replication, statistics histograms |
| MySQL | binary log, column histograms |

A check the database user is not allowed to run is skipped silently, and copies under unrelated
names are not found.

## Foreign keys and verification

**Mask foreign key columns together** (`--mask-foreign-keys`) adds every column linked to a
planned column to the plan, with the same method and size limits, so references stay valid.

| Engine | During the job | Privilege needed |
|---|---|---|
| PostgreSQL | constraint is dropped, then re-created from its own definition | owner of the referencing table |
| Oracle | `DISABLE` / `ENABLE` (`VALIDATE` state kept) | owner, or `ALTER ANY TABLE` |
| SQL Server | `NOCHECK` / `WITH CHECK CHECK` (trust state kept) | `ALTER` on the referencing table |
| MySQL | `foreign_key_checks = 0` for the masking sessions only | no schema change |

While a job is unfinished, the constraints stay suspended, and applications writing to these
tables are not checked. Resume the job to restore them.

**Rollback:** before anything changes, the restore statements are saved to
`jobs/<job id>.restore.sql` in the application data folder. Run that file by hand if a job is
discarded or cannot be completed (it can fail while the tables are partly masked). The masked
values themselves cannot be rolled back: restore the copy from backup.

After masking, the job **verifies** the result (`--no-verify` to skip): sampled rows no longer
hold their original value, nulled columns are empty, and suspended references have no orphans.
Only keyed fingerprints of the originals are stored, and they are deleted when the job completes.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests && pytest tests/test_masking.py

# integration tests against all four engines (throwaway containers)
export DBM_TEST_PASSWORD="Dbm$(openssl rand -hex 10)aA1" DBMASKER_TEST_PASSWORD="$DBM_TEST_PASSWORD"
export DBMASKER_TEST_POSTGRESQL=127.0.0.1:55432:postgres:postgres \
       DBMASKER_TEST_MYSQL=127.0.0.1:53306:dbm:root \
       DBMASKER_TEST_MSSQL=127.0.0.1:51433:dbm:sa \
       DBMASKER_TEST_ORACLE=127.0.0.1:51521:FREEPDB1:dbm
export DBM_TEST_PASSWORD DBMASKER_TEST_PASSWORD
docker compose -f docker-compose.test.yml up -d
PYTHONPATH=tests python tests/wait_for_databases.py && pytest

pyinstaller packaging/dbmasker.spec   # build on Windows for .exe
```

The `.exe` bundles Qt for Python (LGPLv3), psycopg (LGPLv3), pymssql/FreeTDS (LGPL),
python-oracledb (Apache-2.0/UPL), PyMySQL (MIT) and cryptography (Apache-2.0/BSD).
