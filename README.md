# DB Masker

Find sensitive data in **PostgreSQL, Oracle, SQL Server and MySQL**, get masking advice, and mask it
in place with deterministic methods, built-in lists or your own sample lists. Desktop application
(`DBMasker.exe`) plus a command line tool (`dbmasker-cli.exe`).

> **Masking is irreversible.** Run it on a restored, isolated copy, never on production. The program
> refuses every database that you have not approved.

![Dashboard](docs/screenshots/dashboard-dark.png)

More pages, dark and light: [docs/screenshots](docs/screenshots).

## Download

Get `DBMasker.exe` from [Releases](https://github.com/valehdba/DB-Masker/releases). No installation
and no database client are needed. The binaries are not code-signed, so Windows SmartScreen may
warn on first start; compare the file with `SHA256SUMS.txt`. How to sign them:
[windows-build.md](docs/windows-build.md#publisher-name-and-signing).

## Workflow

| Step | Page | What you do |
|---|---|---|
| 1 | Connections | Choose the engine, **Test connection**, connect. Profiles are saved without passwords. |
| 2 | Connections | **Register this database**: compare what the server says about itself with your copy, then approve it. |
| 3 | Sensitive Data Scan | Names, comments and sampled values are analysed. Review, approve, reject or exclude findings. |
| 4 | Masking Plans | Adjust methods and mapping domains, then **Approve plan**. An edit removes the approval. |
| 5 | Preview & Validation | Privileges, keys, triggers, indirect copies, collisions. Nothing is written. |
| 6 | Execution Center | **Dry run**, then **Execute masking**: type the name the server reports. |
| 7 | Verification | See what was compared, what is open, and whether the copy is ready for approved use. |

`Ctrl+K` searches pages, tables, columns and commands. `Ctrl+1` to `Ctrl+5` open the main steps, `Ctrl+F`
searches a table, `Ctrl+Z` / `Ctrl+Y` undo and redo plan changes, `F5` refreshes. Right-click a table for its
first 100 rows. The interface is available in English, Azerbaijani, Turkish and Russian, with light, dark and
high contrast themes. Reports, method names and messages of the engine stay English.

## Safety rules

- **Approved targets only.** The list lives outside of plans, in `targets.json` of the application data folder
  (or `DBMASKER_TARGETS`). A database is recognized by what the server reports, never by its name or by the
  connection arguments. Production, replicas, read-only and unknown databases are refused. The check runs
  before the first write, on resume, and again for each worker and each reconnect.
- **A plan needs evidence.** It carries the result of a scan and a seal. A failed, cancelled or partial scan
  gives a draft that cannot run, and changing a file by hand breaks the seal.
- **Unknown is not fine.** A check your account may not perform is `UNKNOWN` and stops the job until the person
  who approved the copy accepts it with a reason.
- The program never switches off security policies, change capture, jobs or replication for you.

The desktop application, the command line and direct use of the engine go through the same checks.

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

Methods are **deterministic** within a job: equal input in one mapping domain gives equal output, so joins
still work. NULL and empty values stay as they are.

### Equal values in several databases

| Mode | Key | Use it for |
|---|---|---|
| Isolated (default) | random for each job | one database |
| Shared mapping profile | yours, from a protected source | databases that are used together |

A **passphrase does not share mappings**: it only protects the recovery key of a job. Earlier versions of this
document said otherwise. For equal results in several databases create a profile:

```bash
export DBMASKER_SHARED_KEY="$(openssl rand -hex 32)"      # keep it in your vault, not in a file
dbmasker-cli profile init crm.plan.json --out q1.profile.json --name telecom-refresh --scope 2026-q1 \
             --key-ref env:DBMASKER_SHARED_KEY
dbmasker-cli run $C crm.plan.json --execute --confirm-database crmcopy --mapping-profile q1.profile.json
```

The file holds a reference to the key, never the key: see the synthetic
[shared-policy.json](docs/examples/shared-policy.json). A profile never changes; a new version is a new file.
Whoever holds the key can link pseudonyms to candidate values, so this is pseudonymization, not anonymization.

### Telecom and Azerbaijan

`--profile az_telecom` (or the profile on the scan page) also finds MSISDN in national, international, text and
numeric form, IMSI, ICCID, IMEI, EID, FIN, VOEN, contract keys and locations. One subscriber gets one new number
in every notation. Technical keys and an ambiguous `PIN` are never masked without a decision.

Your own rules (names, value shapes, check functions) are managed under **Classification Rules**. They are data
in `rules.json` and cannot run code or SQL.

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
- A stopped or crashed job appears under **Active Jobs**; **Resume** continues where it stopped.
  The recovery key of a job is kept in the credential store of the operating system, or is derived from
  your passphrase; it is never written to a file. See [recovery](docs/recovery.md).
- Tables are processed in parallel; one failing table does not stop the others.
- Without a unique key the whole table is one transaction: size undo/WAL for it.

Tables from 500,000 rows are divided into key ranges for several workers (`--split-rows`). Measured on a laptop
with local Docker databases, 1 to 8 workers: PostgreSQL 43,900 to 186,200 rows/s, MySQL 27,100 to 101,100,
SQL Server (emulated) 8,500 to 32,800, Oracle about 15,000 to 16,000. Your numbers will differ.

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
export DBMASKER_PASSPHRASE=...      # optional: used instead of the credential store, for example on servers
C="--engine postgresql --host db1 --database appcopy --user masker"
dbmasker-cli test $C
dbmasker-cli target show $C                              # identity and fingerprint of the server
dbmasker-cli target approve $C --alias app-copy --environment isolated_clone --approved-by "your name" \
             --confirm FINGERPRINT --isolation "links and jobs removed, network closed"
dbmasker-cli scan $C --schema app --plan app.plan.json --report findings.html
dbmasker-cli run  $C app.plan.json                       # dry run
dbmasker-cli run  $C app.plan.json --execute --confirm-database appcopy --strict-verify --report run.html
dbmasker-cli run  $C --resume JOB_ID --execute --confirm-database appcopy
dbmasker-cli revalidate $C app.plan.json                 # after editing a plan, or for a plan of version 1.x
```

| Exit code | Meaning |
|---:|---|
| 0 | done, within the stated scope |
| 1 | runtime error |
| 2 | wrong arguments |
| 3 | incomplete discovery |
| 4 | verification failed |
| 5 | plan, policy or key does not fit |
| 6 | target not approved or not safe |
| 130 | cancelled |

A dry run hides original values unless you pass `--show-originals`. Reports, logs and history hold names, counts
and decisions, never values, passwords or keys. Driver errors are reduced to their type and code. Example:
[scan report](docs/examples/scan-report.html) of a synthetic database.

## After masking

A finished job is not yet proof. **Sampled** verification compares up to 1000 rows of a table. **Strict**
verification records the expected result of every row first and compares every row afterwards; only then can the
release status become *ready*. Skipped checks, open findings or suspended constraints keep it closed.

An `UPDATE` cannot clean these places. Each needs a control of its own:

| Place | Control |
|---|---|
| Backups, exports, snapshots of the copy | delete them, or treat them like production |
| Dead rows, undo, WAL, redo, binary log, flashback | `VACUUM FULL`, switch and purge logs, or export the masked copy into a new database |
| Temporal history, CDC, change tracking, audit tables | remove on the copy before masking |
| Replicas and subscribers | cut them off before masking |
| Statistics and histograms | gather them again |
| Outbound SMS, email, jobs, database links | disable on the copy: a masked number can belong to a real person |

Then scan again and test the application.

## Upgrading from 1.x

- Register each copy once (`target approve`), otherwise nothing is written (exit code 6).
- Plans of 1.x open for reading. `revalidate` scans again and approves them for execution.
- Unfinished jobs of 1.x can be resumed. Their plain key moves to the credential store when that works.
- If you relied on one passphrase for equal values in several databases: this never worked. Use a mapping profile.

## Limitations

- Binary and array columns are not scanned; they can only be set to NULL.
- JSON / XML: fields are found by sampling; a field that only appears in unsampled rows is masked
  only if its text holds an email, IBAN, card or phone number. Key, element and attribute *names*
  are never changed. XML with entity declarations is refused.
- The scanner samples rows and uses heuristics. It can miss data: review the schema yourself.
- Foreign key masking needs a method that keeps values distinct (keyed hash, fake email, format
  preserving, phone, Turkish ID) and columns of the same data type.
- A unique column is refused when format preserving masking would collide with existing values, multi-column
  keys included; this is common for short or dense keys. Unique indexes on expressions block the job.
- Sampled verification is evidence, not proof. A complete scan of samples is not proof of a clean database.
- Foreign keys that are already disabled are not followed.
- Oracle: waits on rows locked by another session are not time limited. Mask an idle copy.
- SQL Server: the driver (pymssql) cannot verify the server certificate. `--tls verify` is refused instead of
  silently downgraded; use a trusted network. Windows authentication is implemented but not tested.
- Oracle GoldenGate, external capture and jobs outside of the database are invisible to SQL: the approval of a
  target has to record who confirmed the isolation.
- The Windows executables are built and tested by CI, not by a person on a Windows desktop, and are not signed.
- MariaDB is not tested. Tested: PostgreSQL 14 to 18, MySQL 8.0 and 8.4, SQL Server 2017, 2019
  and 2022; details in [critical-validation.md](docs/critical-validation.md).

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

Tested: 11.2.0.2 XE (through Instant Client 19), 18c XE and 23ai Free. **9i, 10g, 11.1, 11.2.0.4, 12c, 19c and 21c have
not been tested**; `tests/version_matrix.py` produces the evidence on a disposable server of yours.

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

A check the database user is not allowed to run is reported as `UNKNOWN`. Copies under unrelated names are not
found.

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
ruff check src tests tools && pytest tests/test_masking.py tests/test_critical.py tests/test_gui.py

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

More: [interface architecture](docs/gui-architecture.md), [Windows build](docs/windows-build.md),
[recovery](docs/recovery.md).
Interface texts are translated in `tools/translations/*.json`; `python tools/translations.py build` writes the
catalogs, and a test fails when a text is missing.

The `.exe` bundles Qt for Python (LGPLv3), psycopg (LGPLv3), pymssql/FreeTDS (LGPL),
python-oracledb (Apache-2.0/UPL), PyMySQL (MIT), cryptography (Apache-2.0/BSD),
keyring (MIT) and icons from Lucide (ISC).
