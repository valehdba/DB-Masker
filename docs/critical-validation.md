# Evidence for the safety requirements

What was run for version 2.0.0, on which server, and what was not. A test with a stub adapter proves the logic of the
program, never compatibility with a database: such tests are marked *stub*.

- Starting point: `ac0546d` (v1.4.0)
- Client: macOS arm64, Python 3.12.13; Linux x86-64 container for Oracle 11.2
- Drivers: psycopg 3.3.11, PyMySQL 1.2.4, pymssql 2.5.0, python-oracledb 3.4.2, cryptography 51.0.1, PySide6 6.12.1
- All data is synthetic. All servers were disposable containers.

## Baseline

The three reproductions of the brief were confirmed on v1.4.0 before the change:

| ID | v1.4.0 | Now | Test |
|---|---|---|---|
| R1 | failed sample counted as scanned, exit 0 | failure recorded, exit 3, draft only | `test_r1_failed_sample_is_not_a_clean_scan` |
| R2 | one passphrase gave different values per job | shared mapping profile, equal in separate processes | `test_r2_separate_processes_share_one_mapping` |
| R3 | bare and numeric MSISDN and text in JSON missed | found by the telecom profile, with evidence | `test_r3_numbers_under_a_meaningless_name` |

## Requirements

Tests are in `tests/test_critical.py` (*stub*) and, on real databases, in `tests/test_safety.py`,
`test_relations.py`, `test_split.py` and `test_integration.py`.

| ID | Status | Evidence | Not covered |
|---|---|---|---|
| P0-01 coverage | PASS | R1, `test_inventory_denied_and_missing_schema_are_reported`, `test_column_states_and_one_bad_column`, `test_editing_a_plan_cannot_establish_coverage`, `test_failed_scan_leaves_no_old_plan_in_place`; GUI: blocked Execute, partial scan | |
| P0-02 target | PASS | *stub:* `test_unapproved_targets_are_never_written`, `test_approved_clone_and_second_cluster_node_match`; real: `test_rerouted_reconnect_stops_the_job`, `test_resume_refuses_a_changed_schema`, `test_claim_of_another_computer_blocks` | RAC failover only with a stub |
| P0-03 visibility | PASS | `test_engine_specific_block`, `test_row_filters_and_read_masks_are_seen_by_the_real_account`, `test_missing_catalog_rights_are_unknown_not_fine`, `test_ordinary_table_passes_every_check` | GoldenGate and jobs outside of the database cannot be seen by SQL |
| P0-04 mapping | PASS | R2, `test_mapping_profile_refuses_whatever_changes_the_result`, `test_missing_profile_never_falls_back_to_an_isolated_key`, `test_shared_mapping_gives_the_same_tokens_on_every_engine`; same token digest on all servers below | |
| P0-05 secrets | PASS | `test_no_value_reaches_state_logs_or_reports`, `test_job_file_holds_neither_key_nor_row_keys`, `test_sql_server_refuses_certificate_checks_it_cannot_do`, `test_without_a_credential_store_a_passphrase_is_required` | Windows Credential Manager (CI uses a passphrase) |
| P0-06 telecom | PASS | R3, `test_technical_numbers_are_not_phones`, `test_ambiguous_and_blocked_categories`, `test_keys_that_look_like_phones_are_never_planned` | real operator data |
| P0-07 limits | PASS | `test_value_after_the_sample_needs_deep_inspection`, `test_phone_behind_character_2000_is_found`, `test_long_documents_and_many_paths_are_reported_as_limits`, `test_every_partition_is_sampled` | |
| P0-08 integrity | PASS | `test_composite_keys_collide_before_dml_or_not_at_all`, `test_original_constraint_states_survive`, `test_resume_restores_the_constraints`, `test_crash_and_resume_masks_exactly_once`, `test_crash_in_several_ranges_then_resume` | |
| P0-09 release | PASS | `test_strict_verification_fails`, `test_strict_verification_certifies_a_clean_copy`, `test_disabled_verification_is_unverified`, `test_evidence_survives_an_interruption` | |
| P0-10 versions | BLOCKED in part | table below | the versions listed as NOT RUN |

## Versions

`tests/version_matrix.py`: a table of 4,000 rows with phone, email and free text; scan, dry run, execution with strict
verification, and a job that is stopped and resumed.

| Server | Edition | Driver, mode | Scan | Dry run | Execution | Strict verification | Stop and resume |
|---|---|---|---|---|---|---|---|
| PostgreSQL 14.25 | community | psycopg 3.3.11 | PASS | PASS | PASS | PASS | PASS |
| PostgreSQL 15.20 | community | psycopg 3.3.11 | PASS | PASS | PASS | PASS | PASS |
| PostgreSQL 16.16 | community | psycopg 3.3.11 | PASS | PASS | PASS | PASS | PASS |
| PostgreSQL 17.12 | community | psycopg 3.3.11 | PASS | PASS | PASS | PASS | PASS |
| PostgreSQL 18.7 | community | psycopg 3.3.11 | PASS | PASS | PASS | PASS | PASS |
| MySQL 8.0.46 | community | PyMySQL 1.2.4 | PASS | PASS | PASS | PASS | PASS |
| MySQL 8.4.13 | community | PyMySQL 1.2.4 | PASS | PASS | PASS | PASS | PASS |
| SQL Server 14.0.3580.5 | Developer | pymssql 2.5.0 | PASS | PASS | PASS | PASS | PASS |
| SQL Server 15.0.4520.7 | Developer | pymssql 2.5.0 | PASS | PASS | PASS | PASS | PASS |
| SQL Server 16.0.4325.4 | Developer | pymssql 2.5.0 | PASS | PASS | PASS | PASS | PASS |
| Oracle 11.2.0.2.0 | 11g XE | oracledb 3.4.2, Thick, Client 19.24 | PASS | PASS | PASS | PASS | PASS |
| Oracle 18.0.0.0.0 | 18c XE | oracledb 3.4.2, Thin | PASS | PASS | PASS | PASS | PASS |
| Oracle 23.26.3.0.0 | 23ai Free (reports itself as 26ai) | oracledb 3.4.2, Thin | PASS | PASS | PASS | PASS | PASS |

Every passing server produced the same token digest `ec360fb038e4`: one mapping profile gives equal values in all four
engines.

**NOT RUN** (no licensed or available server): Oracle 9.2.0.8, 10.1, 10.2, 11.1, 11.2.0.4, 12.1, 12.2, 19c, 21c, Enterprise
Edition features and RAC; MariaDB; managed cloud services. Nothing is claimed for them.

## Test results

Runs on 2026-12-29, from a macOS client unless stated. Failures: 0 in every row but the Oracle 11.2 one.

| Tests | Passed | Skipped | Failed |
|---|---:|---:|---:|
| without a database (engine logic, masking, interface) | 127 | 0 | 0 |
| PostgreSQL 14 | 74 | 3 | 0 |
| MySQL 8.0 | 67 | 6 | 0 |
| SQL Server 2022 | 69 | 4 | 0 |
| Oracle 23ai | 70 | 9 | 0 |
| Oracle 11.2.0.2 XE | 71 | 12 | 2 |

The two failures on 11.2 were `ORA-00439: feature not enabled`: the XE edition has neither partitioning nor row level
policies. Those tests are now skipped when the server gives that answer, so **both features are untested on 11.2**.

GitHub repeats the unit tests on Python 3.10 and 3.12, the four databases with PostgreSQL 14 and 17, and Oracle 11.2 for
each pull request. On `windows-latest` it builds both executables, starts them, and uses the command line one on a real
PostgreSQL: refusal of an unapproved database, strict masking, foreign keys, JSON and XML
([run](https://github.com/valehdba/DB-Masker/actions/runs/52484247510)).

Skipped tests do not apply to the engine (for example Oracle SYSDBA on PostgreSQL).

```bash
ruff check src tests tools packaging
pytest -q -ra tests/test_masking.py tests/test_critical.py tests/test_gui.py       # no database
docker compose -f docker-compose.test.yml up -d
pytest -q -ra                                                                       # four databases
docker compose -f docker-compose.oracle11.yml run --rm --build tests                # Oracle 11.2
```

## Remaining risks

- Windows: only the automated checks above. Nobody has worked with the interface on a Windows desktop yet: scaling, several
  monitors and high contrast are unchecked. The files are not signed.
- The interface translations have not been reviewed by a native speaker.
- Oracle hardly gains from several workers in our container; the cause is not known.
- The speed figures come from one laptop with emulated SQL Server and local databases.
- Masking is pseudonymization. Whoever holds a shared key can test candidate values against the results.
