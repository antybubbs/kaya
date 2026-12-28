# PostgreSQL 16 patch upgrades

Kaya production is pinned to `postgres:16.16`. A reviewed, newer PostgreSQL
16.x patch image may be used after the Phase 11 readiness validation and a
verified backup. A patch upgrade is distinct from a legacy SQLite migration and a
PostgreSQL major upgrade.

**Most installations do not need this page.** For stable installations the
[upgrade helper](deployment.md#upgrade-a-stable-installation) makes the same-major
image change alongside the application upgrade.
It checks the effective pin, verifies a fresh dump listing inside the database
container and runs the existing read-only schema verification in Kaya. An
explicit administrator pin stays in effect. The following independent procedure
also applies to a manually managed or DEV installation.

## Prerequisites

- a maintenance window and access to the host running Docker Compose;
- a tested Kaya application image;
- enough storage for a custom-format PostgreSQL backup;
- the current PostgreSQL image pin and proposed explicit `postgres:16.x` tag;
- a local administrator recovery method;
- a recent verified backup including the encryption-key material required by
  Kaya and the files documented in the deployment backup section.

Create a pre-upgrade backup with the PostgreSQL backup worker. The worker's Compose
file is only in a repository checkout. Otherwise make and check a dump as in step 2
of the [manual upgrade](deployment.md#manual-upgrade-from-older-layouts). With the worker,
set the purpose to `pre_postgres_upgrade`; the metadata records the PostgreSQL
server version, Kaya build, Alembic revision, archive size, SHA-256 digest,
purpose and verification state.

```bash
KAYA_POSTGRES_BACKUP_PURPOSE=pre_postgres_upgrade \
  docker compose -f docker-compose.yml -f ci/compose/docker-compose.phase8-ops.yml \
  --profile postgres-ops run --rm postgres-backup backup
docker compose -f docker-compose.yml -f ci/compose/docker-compose.phase8-ops.yml \
  --profile postgres-ops run --rm postgres-backup verify
```

Run the read-only check inside the Kaya container. It fails if the target is not an
explicit PostgreSQL 16.x image, the database schema is not current, or PostgreSQL is
unreachable. It never prints a DSN or password and does not change the database.
Continue only if the output contains `"result": "PASS"`:

```bash
docker compose exec -T --user kaya kaya sh -c \
  'set -a; . /app/data/.runtime.env; set +a; exec python -m scripts.kaya_postgres_upgrade "$@"' \
  sh verify --target-image postgres:16.16
```

This check does not look for a backup. The stricter `preflight` command does, but it
needs the worker's backup folder and metadata inside the Kaya container. The
supplied Compose file does not mount that folder there.

## Upgrade procedure

1. Confirm the verified backup and record the check output.
2. Pull the explicitly reviewed PostgreSQL 16.x image.
3. Stop Kaya and PostgreSQL cleanly during the maintenance window.
4. Change only the PostgreSQL image pin to the reviewed patch version.
5. Start PostgreSQL and wait for its health check.
6. Start Kaya and wait for `/healthz` plus a database-backed authenticated
   page.
7. Run the same check again and create a fresh verified
   backup.
8. Confirm application data, workers, diagnostics and backup/restore health.

The same PostgreSQL data volume may be reused for a supported same-major patch
upgrade after a clean stop and verified backup. Do not use `docker compose
down -v` during this operation. Keep the previous image reference until the
new deployment is accepted.

## Rollback and failure recovery

Application-image rollback is limited by Alembic schema compatibility. A
PostgreSQL data directory that has been started by a newer PostgreSQL binary
must not be assumed safe with an older binary. The authoritative rollback
mechanism is the verified pre-upgrade backup restored to a disposable or
replacement PostgreSQL 16 deployment after validation. Kaya does not automate
binary downgrade or destructive volume replacement.

If the check fails, no image or database change has occurred. If the new image
fails after replacement, preserve the data volume and pre-upgrade backup,
restore the reviewed image only when PostgreSQL itself supports the state, or
perform the documented backup restore procedure. Do not mount a PostgreSQL 16
data directory into PostgreSQL 17.

## Expected downtime and verification

The maintenance window includes backup verification, clean stop, PostgreSQL
startup, Kaya recovery and smoke checks. CI timings are reference measurements
only; hardware, archive size and storage speed determine production duration.

## Troubleshooting

- Unsupported major: restore the reviewed PostgreSQL 16 image and do not
  continue with the proposed target.
- Missing or stale backup: create and verify a new backup; do not use an
  unverified archive.
- Schema mismatch: keep the database untouched and use a compatible Kaya
  image or verified restore.
- Application unhealthy: inspect Kaya logs and PostgreSQL readiness without
  deleting the data volume; retain the pre-upgrade backup for recovery.
