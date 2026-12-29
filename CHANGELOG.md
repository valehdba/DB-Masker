# Changelog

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
