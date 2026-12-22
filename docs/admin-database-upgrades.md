# Administrator Database Upgrades

Pull and start the new Kaya image normally; routine upgrades do not require manual Alembic commands. Kaya upgrades its database automatically before user traffic or background services start. For a pre-Alembic SQLite database, Kaya confirms that SQLite can open and parse the schema, then creates and verifies a backup before the first migration write. Backups are stored by default in `/app/data/backups`, which is inside the existing persistent data mount, with names such as `pre-migration-20260730_01-20260730-062300-000000.sqlite3`. A matching JSON file records the source and target revision without record contents or credentials.

Migration time depends on database size and storage speed. SQLite schema changes may hold an exclusive write lock; plan a maintenance window for large installations. Kaya logs concise transition milestones, bounded backup progress, and one revision summary at info level. Per-operation validation timing and compatibility-object detail are available at debug level.

Startup validation opens a read-only SQLite connection, waits at most 15 seconds for a database lock, and limits targeted schema statements to 30 seconds each. Routine startup does not run `PRAGMA quick_check` or `PRAGMA foreign_key_check`: their full-database scans can be materially slower than targeted migration validation on large installations. A pre-Alembic transition instead requires a readable schema catalogue, a verified SQLite API backup, compatibility migration, full model-object/type/constraint validation, and a valid baseline revision before startup succeeds. A migration backup has a separate 600-second limit and logs periodic progress. Lock expiry, unreadable storage, targeted-validation timeout, and unexpected SQLite failures remain distinct fatal conditions.

`PRAGMA quick_check` remains available as an explicit strict maintenance diagnostic with a 120-second default limit:

```bash
python -m app.db.cli --quick-check
python -m app.db.cli --quick-check --quick-check-timeout 300
```

A strict diagnostic timeout means the scan did not finish; it is not reported as corruption. An actual non-`ok` result remains a corruption failure.

If an upgrade is recorded as `FAILED` before PostgreSQL migration begins, use
the explicit pre-target retry command below. Kaya requires a null migration ID,
SQLite authority, matching source and snapshot identities, a verified retained
backup, and an empty PostgreSQL target before it changes the marker back to
`PRECHECK`:

```bash
KAYA_IMAGE=ghcr.io/antybubbs/kaya:v0.28.0-rc.6 \
docker compose -f docker-compose.yml -f docker-compose.upgrade.yml \
  run --rm sqlite-postgres-upgrade --retry-failed-pretarget
```

The existing `--clean-failed-target --migration-id --source-fingerprint`
workflow remains mandatory when PostgreSQL target migration has started. Kaya
never accepts a generic force flag and never requires manual editing of the
state JSON. Any failed identity or target check stops the retry and retains
the source and recovery artifacts.

Before creating a backup, a historical conversion copy, or migration temp
files, the capacity preflight accounts for the source, verified backup,
historical conversion copy when required, SQLite temp workspace, expected WAL
and SHM growth, and explicit safety headroom. The log reports the filesystem,
available bytes, estimated requirement, and named workspace components. Failed
historical conversion copies are disposable and are removed, including their
WAL/SHM sidecars; verified backups and required recovery artifacts are retained.

The explicit SQLite-to-PostgreSQL upgrade also runs this strict preflight before
creating a backup or changing the source. It logs the source path, database
size, start and completion, and an INFO-level heartbeat approximately every 30
seconds while `quick_check` is executing. A large database can therefore remain
quiet for a while without being assumed stuck. If the process is interrupted
during PRECHECK, the durable state remains `PRECHECK`; rerun the same explicit
upgrade command to resume. Normal Kaya startup remains fail-closed for
`PRECHECK` and every other incomplete migration state.

Bind mounts do not change SQLite's validation algorithm, but their storage stack can materially change elapsed time. Windows Docker Desktop file sharing and synchronisation-backed directories such as Nextcloud can add metadata, antivirus, virtualisation, and sync latency. Keep the active SQLite database on local, container-supported storage where possible; exclude the live database, `-wal`, and `-shm` files from active synchronisation. Do not remove WAL sidecars to speed up validation; Kaya reads them as part of a WAL-mode database.

### Historical SQLite type compatibility

Schema validation follows SQLite's documented INTEGER, TEXT, BLOB, REAL, and NUMERIC affinities, but affinity alone is not treated as proof that unrelated semantic types are interchangeable. Dangerous conversions remain fatal. Kaya explicitly accepts the following historical declarations after confirming that every non-null stored value has SQLite storage class `integer` or `real`:

| Table | Column | Historical declaration | Canonical declaration | Action |
| --- | --- | --- | --- | --- |
| `network_monitors` | `last_latency_ms` | `INTEGER` | `FLOAT` | Approved historical compatibility |
| `network_monitor_checks` | `latency_ms` | `INTEGER` | `FLOAT` | Approved historical compatibility |
| `network_monitor_checks` | `response_time_ms` | `INTEGER` | `FLOAT` | Approved historical compatibility |
| `network_monitor_statistics` | `avg_latency_ms` | `INTEGER` | `FLOAT` | Approved historical compatibility |
| `network_monitor_statistics` | `max_latency_ms` | `INTEGER` | `FLOAT` | Approved historical compatibility |

These declarations came from the original network-monitor schema and were changed to SQLAlchemy `Float` in commit `ec21740` without rebuilding populated SQLite tables. SQLite safely stores fractional values in an INTEGER-affinity column using the REAL storage class. Fresh databases and the static Alembic baseline use canonical `FLOAT` declarations. Text or blob content in any approved historical numeric column is rejected.

Verified migration-backup metadata includes a source database/WAL fingerprint and a digest of the backup. When an unchanged failed transition restarts with the same source and target revisions, Kaya revalidates and references that backup instead of creating unlimited duplicates. A changed source still receives a new pre-migration backup.

If backup creation, compatibility, Alembic, or targeted final validation fails, Kaya exits startup. Do not delete or edit the original database. Preserve the log and backup filenames, but redact host paths or other deployment details before posting publicly.

## Inspect and diagnose

Inside the container:

```bash
alembic -c /app/alembic.ini current
alembic -c /app/alembic.ini history
python -m app.db.cli
python -m app.db.cli --quick-check
```

## Restore

1. Stop both Kaya and the Secure Send gateway.
2. Copy the failed database, WAL, and SHM files aside for diagnosis.
3. Verify the selected backup and its JSON metadata correspond to the attempted upgrade.
4. Restore the `.sqlite3` backup as `/app/data/kaya.db`, preserving owner and mode expected by the container.
5. Preserve `kaya.db-wal` and `kaya.db-shm` alongside the failed database for diagnosis. Do not delete them automatically; an operator may remove confirmed-stale sidecars only while every Kaya process is stopped and after retaining a recoverable copy.
6. Run `python -m app.db.cli --require-security-centre-revalidation` against the restored database. SQLite can't show that a restore happened, so this makes Security Centre pause with **Needs revalidation** until an administrator tests its integrations and activates it again. See [Security Centre after a restore](deployment.md#postgresql-backups-and-restore).
7. Start Kaya and inspect migration logs before allowing normal use.

Test restoration first on a disposable copy. Automatic retention keeps the newest configured number of backup pairs (default 10) and never removes the only backup. Settings are `MIGRATION_BACKUP_DIR`, `MIGRATION_BACKUPS_ENABLED`, and `MIGRATION_BACKUP_RETENTION_COUNT`; automatic SQLite migration backups are enabled by default. Disabling them removes an important recovery control.
