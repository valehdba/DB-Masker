# Recovery

Masking cannot be undone. What can be recovered is an **interrupted job**: it continues where it stopped and no
row is masked twice. To get original values back, create the copy again.

## What is stored

| Where | What | Removed |
|---|---|---|
| `dbmasker_checkpoint` in the database (or a local journal without `CREATE TABLE`) | position of each key range, keyed | when the job completes |
| `jobs/<job>.json` in the application data folder | plan, options, progress; no values, no key | kept while unfinished |
| credential store of the operating system | recovery key of the job (unless you use a passphrase) | when the job completes |
| `jobs/<job>.restore.sql` | statements that restore suspended constraints | kept |

Data and checkpoint are committed in one transaction.

## Walkthrough (synthetic example)

A job on the copy `crmcopy` lost its connection:

```text
$ dbmasker-cli run $C crm.plan.json --execute --confirm-database crmcopy --mask-foreign-keys --strict-verify
crm.contracts: failed, OperationalError (57P01)
Release: not ready: tables are not finished
```

1. **Look.** `dbmasker-cli jobs`, or the page *Active Jobs*. The status is *Interrupted*, *Partially Completed*
   or *Recovery Required* (constraints are still suspended).
2. **Leave the tables alone.** Do not change their definition or key, and do not start another job on them. Both
   are refused, and a changed table cannot be resumed.
3. **Remove the cause**: network, disk space, lock, privilege.
4. **Resume** with the same database and, if you used one, the same passphrase or mapping profile:

   ```bash
   dbmasker-cli run $C --resume 20260101-101500-ab12cd --execute --confirm-database crmcopy
   ```

   The identity of the server, the plan, the table definitions and the profile are checked again. Constraints are
   restored at the end.
5. **Check** that the exit code is 0 and *Verification* shows *ready for approved use*.

## When a job cannot be resumed

| Situation | What to do |
|---|---|
| Passphrase or credential store lost | create the copy again |
| Mapping profile or its key is gone | restore the profile; the job never falls back to another key |
| Table definition changed | change it back, then resume |
| Constraints cannot be restored | run `jobs/<job>.restore.sql` by hand. It fails while linked columns are only partly masked: create the copy again |
| Job is not wanted any more | `dbmasker-cli discard JOB_ID`. **The tables stay partly masked**: create the copy again |

Restoring constraints does not restore data.
