# Deployment

**Kaya version:** `dev`  
**Documentation version:** `dev`

Kaya's supported production architecture is Docker Compose with PostgreSQL
16.16 as the only production database authority. SQLite remains available for
controlled legacy/recovery operations and local development; it cannot be a
fresh-install database or a runtime fallback. See [SQLite lifecycle policy](sqlite-lifecycle-policy.md).
The supported platform, PostgreSQL major-version guard, patch-update policy,
backup compatibility metadata, and fail-closed schema rules are documented in
[Database platform policy](database-platform-policy.md).

## Database integration validation in CI

The repository provides `.github/workflows/database.yml` for the
expensive production-Compose acceptance matrix. It runs manually through
`workflow_dispatch`, and automatically when database, migration, deployment,
Compose, Docker entrypoint, or database validation files change on `main`,
`dev`, `Kaya`, or a pull request. Documentation-only changes do not trigger
this matrix.

The workflow builds two local synthetic images and validates fresh PostgreSQL,
legacy SQLite conversion through the primary Compose topology, existing
PostgreSQL startup, authenticated HTTP reads/writes, down/up persistence,
image replacement, bounded PostgreSQL outage, native backup/restore,
credential persistence, and migration artifact retention. Every Compose
project and volume is derived from the workflow run and is removed by an
always-run cleanup trap. It never uses production secrets or global Docker
prune commands.

The workflow uploads only redacted service status and logs for diagnosis; it
does not upload passwords, encryption keys, cookies, DSNs, or database files.
A green CI execution is required before Phase 7 can be recommended READY.

## New installation

Install the latest stable release with the release-aware helper:

```bash
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/antybubbs/kaya/main/install-kaya.sh | bash
```

To install a specific stable release, pass its tag or set `KAYA_VERSION`:

```bash
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/antybubbs/kaya/main/install-kaya.sh | \
  KAYA_VERSION=vX.Y.Z bash
```

The helper writes the matching Compose files and `.env`; users do not edit
either file. A clean checkout is intended for development and must have an
explicit stable `KAYA_VERSION` in its environment before running Compose.

The Stage 3A flow collector is a standard service and starts with the default
stack. It remains idle with minimal resource use until flow collection is
enabled and a NetFlow v9 or Cisco NSEL source has an exact exporter IP
allowlist. No additional Compose profile or startup argument is required.

When the NetFlow v9/Cisco NSEL protocol implementation changes, refresh the
main Kaya image and the `flow-collector` image from the same release
tag before restarting either service. Both services use the shared application
code and must not be run at different protocol revisions.

The collector binds loopback on the host by default. Set
`KAYA_FLOW_COLLECTOR_HOST_BIND` deliberately when an exporter must reach a
remote host, and keep the application container's bind address on the private
Compose network. Its health probe reports disabled-idle or database-backed
listener readiness; it does not expose a public HTTP endpoint. The default
host bind remains loopback-only.

The stack starts Kaya, PostgreSQL, the secure-send gateway and guacd, waits for
PostgreSQL health, and then runs Kaya's normal Alembic preparation. PostgreSQL
is private to the Compose network and is pinned to `postgres:16.16`; port 5432
is not published on the host. Complete the setup wizard at
`http://SERVER-IP:8080/setup`.

When the database has no administrator, Kaya logs the one-time setup token
and directs the operator to `/setup`. The token is shown only during normal
startup while setup is incomplete; it is not logged by migration, recovery,
secure-send, or database tooling.

Before PostgreSQL starts, Compose runs the shared password initializer. It
creates `${KAYA_POSTGRES_PASSWORD_DIR:-./data/secrets}/postgres_password`
automatically when absent, using cryptographically secure randomness and mode
`0600`, and reuses it unchanged on later starts. No manual password-file
creation is required. Do not put credentials in `DATABASE_URL`, shell
arguments, logs, or committed files. Existing deployments that use the legacy
`KAYA_POSTGRES_PASSWORD_FILE` setting should set
`KAYA_POSTGRES_PASSWORD_DIR` to that file's containing directory when moving
to the automatic bootstrap topology.

The initializer also probes the PostgreSQL data volume read-only. If the
cluster already contains `PG_VERSION` but the password file is missing,
startup fails closed without generating a replacement or changing the
database. Restore the original secret from an authorized backup or surviving
deployment mount, then start the stack normally. If the original secret is
unavailable, stop and use the separately approved credential-recovery
procedure; do not delete the PostgreSQL volume or generate a replacement
secret. An existing but incorrect secret is never silently rotated; database
authentication must fail until the authorized secret is restored.

## Existing SQLite to PostgreSQL upgrade

Existing SQLite installations use the explicit upgrade override. Stop Kaya
first and preserve the existing data directory and a separate backup:

```bash
docker compose down
cp -a ./data ./data.sqlite-before-kaya-upgrade
```

Run the migration explicitly; do not use the upgrade file for ordinary startup:

```bash
docker compose -f docker-compose.yml -f docker-compose.upgrade.yml run --rm sqlite-postgres-upgrade
```

The runner validates SQLite, creates or reuses a verified backup under
`/app/data/backups`, migrates through the existing SQLite-to-PostgreSQL engine,
validates the target, and records PostgreSQL as authoritative only after
success. The original SQLite database, verified backup, and migration report
remain retained.

During this one-time operation Kaya is unavailable and normal writers are not
started. After cutover, PostgreSQL remains authoritative across restarts and
Kaya refuses SQLite fallback if PostgreSQL is unavailable. A failed or partial
upgrade is recorded durably and requires the explicit Phase 6 recovery/retry
procedure; do not delete the source database or use ad-hoc SQL.

After successful conversion, use only the normal deployment:

```bash
docker compose up -d
```

Historical phase-specific Compose files used by CI remain under
`ci/compose/`; they are not documented deployment entry points.

## High Availability and flow collection

The standard Compose deployment contains one Flow Collector per Kaya
deployment. It does not change Kaya HA replication or provider failover. The
collector binds to loopback on the host by default, so exporters should be
directed to the active ingestion host or an explicitly managed virtual IP;
do not publish the same UDP listener from multiple HA nodes unless the
network design intentionally routes traffic to only one active collector.
Keep `KAYA_FLOW_COLLECTOR_ENABLED=false` on a standby that must not ingest
traffic. Existing enabled collectors are preserved by the upgrade helper.

## Docker Service

- Image: `ghcr.io/antybubbs/kaya:${KAYA_VERSION}`. `KAYA_VERSION` is required
  and must be an exact stable release tag; `KAYA_IMAGE` remains available for
  an explicitly pinned private mirror or digest.
- Container port: `8080`
- Host port: `${KAYA_PORT:-8080}`
- Docker health probe: `http://127.0.0.1:8080/healthz`, checked every 15 seconds with a 5-second timeout, five retries, and a 120-second startup grace period for database preparation. Dependent services remain gated on a successful probe.
- Entrypoint: `docker-entrypoint.sh`
- Runtime: Uvicorn serving `app.main:app`
- Filesystem: read-only container with writable volumes and tmpfs
- Capability: `NET_RAW` for ping support
- Security option: `no-new-privileges`

## Compose Services

- `kaya`
- `postgres` using `postgres:16.16`
- `secure-send-gateway`
- `guacd` using `guacamole/guacd:1.6.0`

## Persistent Volumes

- `./data:/app/data` (application state, legacy SQLite source, runtime secrets and migration backups)
- `./uploads:/app/uploads`
- `./data/remote-recordings:/app/data/remote-recordings`
- Docker volume `kaya_postgres_data` (production PostgreSQL data)
- `${KAYA_POSTGRES_PASSWORD_DIR:-./data/secrets}/postgres_password` (persistent
  PostgreSQL password, created automatically before PostgreSQL starts)

Important persistent files:

- `/app/data/kaya.db` (legacy/recovery source; not the normal production database)
- `/app/data/.runtime.env`
- `/app/uploads`
- `/app/data/remote-recordings`
- `/app/data/backups/pre-migration-*.sqlite3` and matching revision metadata when an existing database requires migration
- `/app/data/kaya-database-upgrade.json` and `/app/data/kaya-database-upgrade-report.json` during/after SQLite conversion

## Environment Settings

Important environment/configuration values include:

- `DATABASE_URL` (normally PostgreSQL in the primary Compose stack)
- `KAYA_POSTGRES_DATABASE_URL`
- `KAYA_POSTGRES_PASSWORD_DIR` (optional host directory for the persistent PostgreSQL password)
- `SECRET_KEY`
- `ENCRYPTION_KEY`
- `BASE_URL`
- `ALLOWED_HOSTS`
- `FORWARDED_ALLOW_IPS` (trusted reverse-proxy IPs or CIDR networks; defaults to `127.0.0.1`)
- `KAYA_VERSION` (required exact stable release tag used by every Kaya service)
- `KAYA_IMAGE` (optional complete image override; an image digest may be used
  when stronger provenance is required)
- `SECURITY_CONTACT` (optional RFC 9116 `mailto:` or HTTPS contact URI; the
  security.txt endpoint remains inactive when unset)
- `SESSION_COOKIE_SECURE`
- Guacamole-related settings
- Upload and recording size settings

## Startup Behaviour

The entrypoint:

- Creates persistent data/upload/recording directories.
- Generates and preserves runtime secrets in `/app/data/.runtime.env` when not supplied.
- Does not search for or migrate SQLite databases.
- Runs the safe `app.db` Alembic preparation lifecycle.
- Starts Uvicorn.

## Installation and upgrade

For a new production installation, download the installer from the release
being installed and run it as an operator with Docker access:

```bash
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/antybubbs/kaya/main/install-kaya.sh | bash
```

The installer resolves the latest stable GitHub release, downloads the
matching Compose bundle, creates the PostgreSQL password with restrictive
permissions, writes `.env`, validates the rendered configuration, pulls the
exact application image and starts the stack. Pin a release explicitly with
`KAYA_VERSION=vX.Y.Z` or by passing `vX.Y.Z`; prerelease images are not valid
for this production installer.

For a managed installation, run the matching release's upgrade helper from a
trusted checkout or download it from the repository, optionally passing an
exact target tag:

```bash
sudo APP_DIR=/opt/kaya bash ./upgrade-kaya.sh
```

To upgrade to a specific stable release:

```bash
sudo APP_DIR=/opt/kaya bash ./upgrade-kaya.sh vX.Y.Z
```

Use the **updated helper**, even when the application already has the target
version. Pulling an application image alone leaves the local Compose defaults
unchanged. The helper reads the stable tag from the existing single
`KAYA_VERSION=vX.Y.Z` line in `.env` and takes managed image defaults from
the target tag’s `docker-compose.yml`. For example, the managed PostgreSQL
16.14 default advances to 16.16 for this release. An unchanged installation
exits before a backup, pull or restart. The installer is for new installations.

- Keep the base Compose file, migration overlay and `.env` together. Only
  recognised image defaults and the release line are edited. The SQLite
  migration overlay stays intact and is never run during this upgrade.
- Explicit `KAYA_IMAGE`, `KAYA_POSTGRES_IMAGE` and `KAYA_GUACD_IMAGE` values
  take precedence. The helper reports mismatches without printing private
  image paths. Literal guacd image references from older deployments count as
  administrator pins. To opt in, review and adopt the guacd image expression
  from the target release. Use the same environment for every Compose command.
- Unrecognised layouts, alternate Compose files, missing managed files,
  non-stable tags, unreadable server versions, major changes and database
  downgrades need manual review. For DEV, update the checkout or review the
  managed default against the chosen source revision during a maintenance
  window. Never run the stable helper to switch a DEV deployment implicitly.
- Before any deployment changes, the running PostgreSQL service must produce
  a custom dump that passes `pg_restore --list`. For a patch change, the
  running Kaya image also checks server compatibility and schema revision.
  Follow [PostgreSQL patch safeguards](postgresql-patch-upgrade.md), including
  independent recovery material. Plan for a database restart.
- Each dump gets its own `kaya-upgrade-<timestamp>-<pid>` directory inside the
  PostgreSQL backup directory. The directory is created with mode 0700 and the
  dump with mode 0600. Backup retention does not remove these directories, so
  delete old ones yourself once an upgrade is accepted.
- A private `.kaya-upgrade-backup-<timestamp>-<pid>` directory retains all
  three previous files. Validation or pull failure restores the edited files.
  Once startup begins, the helper waits for service readiness and confirms the
  actual server patch. If guacd is recreated, allow about five minutes, because
  its image checks its own health only at that interval. Check About, application data and backup health before
  accepting the upgrade. Entrypoint migrations still apply.

Do not use `latest`, manually copy a Compose file from another release (except
in the [manual upgrade](#manual-upgrade-from-older-layouts) below), or run
`docker compose down -v` during an upgrade.

### Tighten existing backup permissions

Dumps made by earlier helpers may be readable by every user on the host, and
they contain password hashes. Kaya reports nothing and changes nothing here.
To restrict them, use your own path if you set `KAYA_POSTGRES_BACKUP_DIR`:

```bash
sudo chmod 700 /opt/kaya/postgres-backups
sudo find /opt/kaya/postgres-backups -type d -exec chmod 700 {} +
sudo find /opt/kaya/postgres-backups -type f -exec chmod 600 {} +
```

Restores still work, because they run inside the PostgreSQL container. If
another account collects these files, give that account access deliberately.

### Manual upgrade from older layouts

The helper needs `.env`, `docker-compose.yml` and `docker-compose.upgrade.yml`,
with one stable `KAYA_VERSION` line in `.env`. It refuses anything else without
changing it. It also refuses any installation whose Kaya services would stay on a
`latest` or untagged image, including one set through `KAYA_IMAGE`. In that case
remove `KAYA_IMAGE` or give it an exact version.

| How Kaya was installed | Upgrade |
| --- | --- |
| `install-kaya.sh` from v0.40.1 or later | Helper |
| Repository Compose file from v0.28.2 or later, with all three files and the running version in `.env` | Helper |
| Repository Compose file without `.env` | Manual. Without `KAYA_VERSION` these files run v0.28.0 |
| Repository Compose file from v0.28.0 or v0.28.1 | Manual. These files run the `latest` image and ignore `KAYA_VERSION` |
| `install-kaya.sh` from v0.28.0 to v0.40.0 | Manual, PostgreSQL |
| `install-kaya.sh` from v0.21.0 to v0.27.4 | Manual, SQLite |

The v0.28.0 to v0.40.0 installers never supplied the database password to
PostgreSQL, so those installations do not start unless someone repaired them.
If yours never started there is nothing to back up. Skip step 2.

1. Create a private directory and keep the current files:

   ```bash
   sudo -i
   cd /opt/kaya
   umask 077
   TARGET=vX.Y.Z
   KEEP="manual-upgrade-$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir "$KEEP"
   cp docker-compose.yml "$KEEP/"
   [ ! -f .env ] || cp .env "$KEEP/"
   ```

2. PostgreSQL only. Create a verified dump and confirm that the saved password
   is the one in use. Continue only if this prints `safe to continue`:

   ```bash
   cp -a data/secrets data/.runtime.env "$KEEP/"
   docker compose exec -T postgres pg_dump -U kaya -d kaya --format=custom --no-owner > "$KEEP/kaya.dump" &&
   docker compose exec -T postgres pg_restore --list < "$KEEP/kaya.dump" > /dev/null &&
   docker compose exec -T postgres cat /run/kaya-secrets/postgres_password | cmp - data/secrets/postgres_password &&
   echo "safe to continue"
   ```

3. Stop Kaya and adopt the target release's files. Never add `-v`:

   ```bash
   docker compose down
   for file in docker-compose.yml docker-compose.upgrade.yml; do
     curl --fail --silent --show-error --location --proto '=https' \
       "https://raw.githubusercontent.com/antybubbs/kaya/$TARGET/$file" -o "$file"
   done
   mkdir -p postgres-backups
   ```

4. Set exactly one `KAYA_VERSION=vX.Y.Z` line in `.env`. Add any settings you
   used to pass another way, such as `KAYA_PORT`, and reapply local Compose
   changes from the copy in `$KEEP`.

5. SQLite only. Copy the data, then run the
   [migration](#existing-sqlite-to-postgresql-upgrade):

   ```bash
   cp -a data "$KEEP/data"
   docker compose -f docker-compose.yml -f docker-compose.upgrade.yml run --rm sqlite-postgres-upgrade
   ```

6. Start Kaya, then check About Kaya and your records:

   ```bash
   docker compose config --quiet && docker compose pull && docker compose up -d
   docker compose ps
   ```

To return to the old PostgreSQL version, run `docker compose down`, restore the
files from `$KEEP`, remove the new `docker-compose.upgrade.yml`, and start only
`postgres`. Recreate the empty `kaya` database, restore `kaya.dump` into it with
`pg_restore --exit-on-error --no-owner`, and only then start the old Kaya image.
Later upgrades can use the helper.

The helper refuses semantic-version downgrades. If startup or migration fails,
leave the new image and database in place, retain the helper's deployment-file
backup, and follow the application-specific recovery procedure. Do not restore
the old Compose files and start an older image against a database that may have
been migrated. For PostgreSQL, restore a verified compatible database backup
to a disposable target first; for legacy SQLite conversion, use the durable
Phase 6 recovery commands below.

To recover a failed deployment-file update before containers are changed:

```bash
sudo cp /opt/kaya/.kaya-upgrade-backup-<timestamp>-<pid>/docker-compose.yml /opt/kaya/
sudo cp /opt/kaya/.kaya-upgrade-backup-<timestamp>-<pid>/docker-compose.upgrade.yml /opt/kaya/
sudo cp /opt/kaya/.kaya-upgrade-backup-<timestamp>-<pid>/.env /opt/kaya/
```

Only perform this file restore when `docker compose up` has not migrated the
database. Otherwise use a verified database restore and a compatible image.

## Upgrade Considerations

- For a routine managed upgrade, use the release helper above; Kaya performs any required backup and Alembic upgrade automatically.
- Back up `data`, `uploads`, and recordings before upgrading.
- The first start after upgrading to the release that records Security Centre's database pauses a configured Security Centre once with **Needs revalidation**: test each integration's connection again, then activate it. A disabled Security Centre stays disabled, and an installation where it was never set up isn't affected. Later restarts don't pause it again. See [Security Centre after a restore](#postgresql-backups-and-restore).
- Preserve `.runtime.env`; losing the encryption key can make encrypted secrets unrecoverable.
- Normal startup runs the Alembic lifecycle automatically before application services.
- Pre-Alembic installations use the retained compatibility bridge and are stamped only after full validation.
- RDP certificate verification is strict after the security migration. Inventory RDP hosts before upgrade. Public/system-CA certificates require no trusted certificate when guacd trusts the CA; self-signed hosts require an administrator to discover and explicitly trust the host's certificate (compared via another channel first where practical) under Remote Manager's RDP certificate trust settings. Do not restore connectivity by enabling certificate bypass or TOFU.
- The supported guacd/FreeRDP 2.x boundary receives pins as `sha256:<colon-separated bytes>`; Kaya performs this conversion from its validated canonical storage form. Do not hand-edit connection tokens or substitute unvalidated fingerprint algorithms.
- The minimum safe RDP rollback boundary is database revision `20260804_02` plus application/bridge code enforcing NLA, `ignore-cert=false` and `cert-tofu=false`. Supported downgrade below that revision is blocked because older code universally accepts certificates. If rollback would cross the boundary, disable RDP and roll forward instead.
- Restoring a database backup from before `20260804_02` with the secure application is supported: startup upgrades it, creates no pins automatically and uses strict system-CA validation. Never pair a pre-fix backup with an older insecure image. Preserve the upgraded database and its endpoint-trust invalidation evidence in subsequent backups.

## Reverse proxies and real client IPs

Kaya uses `FORWARDED_ALLOW_IPS` as its trust boundary for proxy headers. It
accepts `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, and
`X-Forwarded-Proto` only when the immediate socket connection is from a listed
IP address or CIDR network. Direct clients cannot spoof their recorded address
with these headers.

Create a `.env` beside `docker-compose.yml`:

```env
FORWARDED_ALLOW_IPS=172.20.0.0/16
```

Use the narrowest value that includes the proxy connecting directly to Kaya:

- Direct LAN access without a reverse proxy: keep `127.0.0.1`.
- Nginx Proxy Manager, Traefik, Caddy, or another Docker proxy: use its stable
  container IP or the dedicated Docker network CIDR.
- A reverse proxy connecting over NetBird: use its NetBird IP, or
  `100.64.0.0/10` when every NetBird peer on that range is trusted to proxy.
- Cloudflare Tunnel: trust only the local `cloudflared` container IP or its
  Docker network. Do not add all Cloudflare public ranges.

Multiple entries are comma-separated. Never use `*` for an installation that
can be reached directly. Recreate the container after changing the environment:

```bash
docker compose up -d --force-recreate kaya
```

In **Site Administration → Security**, the client-IP panel shows the effective
client IP, immediate peer, forwarded value, and whether the peer matched the
trusted-proxy configuration.

`ALLOWED_HOSTS` is unrelated: it restricts browser hostnames, while
`FORWARDED_ALLOW_IPS` identifies machines allowed to make forwarding claims.

## Backup Considerations

The application's own persistent state is not fully captured by the Backup Manager module.

Operational backups should include:

- SQLite database
- Runtime secrets
- Uploads
- Remote recordings

If using remote backup targets, verify credentials and mount/access behaviour outside Kaya as well.

## PostgreSQL operations

Kaya's PostgreSQL deployment includes an opt-in native backup worker in
`ci/compose/docker-compose.phase8-ops.yml`. It uses the pinned `postgres:16.16` client,
writes custom-format `pg_dump` archives to the persistent
`KAYA_POSTGRES_BACKUP_DIR`, verifies each archive with `pg_restore --list` and
a SHA-256 sidecar, and applies a count-based retention policy. The worker reads
the database password only from the mounted secret file; passwords are not
placed in command arguments, filenames, metadata, or logs.

Enable the scheduled worker explicitly with the `postgres-ops` profile:

```bash
docker compose -f docker-compose.yml -f ci/compose/docker-compose.phase8-ops.yml --profile postgres-ops up -d postgres-backup
```

Set `KAYA_POSTGRES_BACKUP_INTERVAL_SECONDS`, `KAYA_POSTGRES_BACKUP_RETENTION`,
and `KAYA_POSTGRES_BACKUP_DIR` in the deployment environment. The worker is
separate from Kaya's request process and does not change the active database.
For a one-shot backup, verification, diagnostics, or restore drill, invoke the
same disposable service with `backup`, `verify`, `diagnostics`, or
`restore-drill`. A restore drill always targets a named disposable database;
never point it at the production database.

**What the backup leaves out.** The worker keeps the structure of eight tables
but not their rows: `security_vulnerabilities`, `security_vulnerability_aliases`,
`security_advisories`, `security_vendor_notices`, `security_package_sources`, `security_packages`,
`security_subject_packages` and `security_package_matches`. They hold public
vulnerability data and what Kaya works out from it and the PatchMon evidence, all
of which Kaya downloads or works out again after a restore. Each backup's
metadata lists them as `excluded_table_data`. Everything else is backed up,
including users, permissions, settings, encrypted credentials, asset mappings,
PatchMon package evidence and History, vulnerability findings with their
first-seen and resolved times, and the audit log. See
[Vulnerability intelligence: backup and restore](modules/vulnerability-intelligence.md#backup-and-restore).

The admin-only About page reports PostgreSQL version, database size, active
connections, deadlocks, SQLAlchemy pool status, and the latest verified backup.
It deliberately excludes connection strings, usernames, passwords, backup
contents, and query values. `/healthz` remains a liveness check; database
readiness is exercised by the existing DB-backed application smoke path.

### PostgreSQL 16 patch upgrades

PostgreSQL patch upgrades are a separate operation from Kaya application
updates, legacy SQLite migration and future PostgreSQL major upgrades. The
production image is explicitly pinned to `postgres:16.16`. Follow the
[PostgreSQL 16 patch-upgrade runbook](postgresql-patch-upgrade.md), create and
verify a `pre_postgres_upgrade` backup, and run the read-only preflight before
changing the image. Do not use `docker compose down -v`, do not mount a
PostgreSQL 16 data directory into PostgreSQL 17, and do not assume that
changing back to an older PostgreSQL binary is a safe rollback. A verified
backup is the authoritative database rollback mechanism.

The supported architecture is:

```text
Kaya -> PostgreSQL 16.16 container -> kaya_postgres_data volume
```

The equivalent shell helper is `scripts/init-postgres-secret.sh`. The password
file is generated cryptographically, reused across restarts, ignored by Git,
and never printed by Kaya. Losing it prevents reconnection to that PostgreSQL
installation; protect it with the deployment backup.

PostgreSQL is not published on a host port. Kaya reaches it through the
private Compose network, and the service has a native `pg_isready` health
check. Kaya waits for that health check and uses SQLAlchemy pre-ping with a
conservative pool of five connections plus five overflow connections.

The bundled `kaya` role owns only the bundled `kaya` database and is not a
PostgreSQL superuser. It has the ownership needed for Alembic schema creation,
migrations, and normal application DDL; it is not granted access to other
databases.

`docker compose down` preserves `kaya_postgres_data`; `docker compose down -v`
is destructive and is not a routine upgrade command. PostgreSQL major version
16 is pinned to `postgres:16.16`, the current supported PostgreSQL 16 minor at
the time of this Phase 3 implementation. PostgreSQL major versions receive
five years of upstream support; PostgreSQL 16 is scheduled for support through
9 November 2028. Minor updates may be applied deliberately within major 16;
major upgrades require a backup, restore, and compatibility procedure.

### PostgreSQL backups and restore

PostgreSQL backups use the PostgreSQL 16 tools inside the pinned database
container, not SQLite file copying:

```bash
docker compose -f docker-compose.yml exec -T postgres \
  pg_dump -U kaya -d kaya --format=custom --no-owner \
  --file=/var/backups/kaya-postgres/kaya-postgresql-$(date -u +%Y%m%dT%H%M%SZ)-20260818_02.dump
```

Backups are timestamped under `/var/backups/kaya-postgres`, backed by the host
directory `./postgres-backups` by default. Restore is explicit and must target
a new or disposable empty database:

```bash
docker compose -f docker-compose.yml exec -T postgres \
  createdb -U kaya kaya_restore
docker compose -f docker-compose.yml exec -T postgres \
  pg_restore -U kaya -d kaya_restore --exit-on-error --no-owner \
  /var/backups/kaya-postgres/kaya-postgresql-YYYYMMDDTHHMMSSZ.dump
```

The database-container commands use its local PostgreSQL socket and do not put
the password in command arguments or logs. `pg_restore` targets the explicitly
created disposable database; it never drops or cleans a live target
automatically. Validate the restored Alembic revision and start Kaya against
the disposable target before accepting the backup.

**Security Centre after a restore.** Every supported restore ends with one more
step, before Kaya starts against the restored database. Stop every Kaya process
that uses the database, including other high-availability nodes, then run:

```bash
docker compose -f docker-compose.yml run --rm kaya \
  python -m app.db.cli --require-security-centre-revalidation
```

The command brings the database to the current schema with Kaya's own database
role, then marks it so that Security Centre pauses with **Needs revalidation** when
Kaya next starts. Restored leases and queued work are discarded, every integration
must be tested again (credentials stay stored, encrypted), and an administrator
must activate the module before anything is polled or downloaded. A disabled
Security Centre stays disabled. Existing findings and their history are kept. If
Security Centre was never set up, the command says so and changes nothing.

Kaya also checks by itself, but the check can't see every restore. It records
the PostgreSQL cluster's system identifier and the database's OID, and compares
them at startup and before each Security Centre background cycle:

| What happened | Noticed without the command |
|---|---|
| `pg_restore` into a newly created database, as above | Yes: the database has a new OID |
| A database copied to another PostgreSQL server | Yes: the server has another system identifier |
| A backup made before Kaya recorded its database | Yes: there is no record, so it is treated like the first start after upgrading |
| `pg_restore --clean` into the database Kaya last used, which keeps its OID | No (not a supported procedure) |
| Physical recovery of the same cluster, such as a volume snapshot or point-in-time recovery | No: both values are unchanged |
| A SQLite database file put back in place | No: SQLite has no equivalent identity |

Ordinary restarts, PostgreSQL patch upgrades and failover to the same database keep
both values, so they don't pause anything. A future PostgreSQL major upgrade, which
restores into a new cluster, will count as a restore. If the check itself can't run,
Security Centre's background work waits and Kaya logs
`security_centre.identity_check_failed`; the rest of Kaya keeps working. The
check needs no extra database privileges.

The manual `pg_dump` above makes a complete backup. To leave out the same data as
the worker, add `--exclude-table-data=public.<table>` for each of the seven
tables.

Do not point an existing SQLite installation at an empty PostgreSQL database
outside the controlled Phase 6 path. Do not begin Phase 6 follow-on retirement
work as part of this deployment change.

## Downgrade boundary

PostgreSQL is the supported production architecture from this phase onward.
Downgrading an existing PostgreSQL installation to SQLite is not an automatic
or supported rollback: it can lose writes and would cross the proven migration
boundary. Roll back the application image only when its migrations are
compatible with the current PostgreSQL revision. If a PostgreSQL restore is
needed, restore a verified dump to a disposable database first, validate the
Alembic revision and application startup, and preserve the original database
until the replacement is accepted.

Kaya uses SQLite WAL mode. A running database can have `kaya.db-wal` and
`kaya.db-shm` beside `kaya.db`; these are live database state, not disposable
temporary files. Prefer Kaya's online backup workflow. If taking a raw
filesystem copy, stop Kaya cleanly first and copy the database directory as one
consistent unit rather than copying only `kaya.db`.
# Existing SQLite to PostgreSQL upgrade

Phase 6 upgrades an existing SQLite installation through a separate Compose
override. The base Compose file is PostgreSQL-first; the override is retained
for controlled legacy upgrade validation and operator recovery.

Before upgrading, ensure the existing `/app/data` storage is persistent. If a
PostgreSQL password file already exists, keep it private; otherwise the
upgrade bootstrap creates it securely. Run the supported upgrade stack with:

```text
docker compose -f docker-compose.yml -f docker-compose.upgrade.yml run --rm sqlite-postgres-upgrade
```

On a clean legacy installation, the upgrade bootstrap creates a strong
PostgreSQL password at `./data/secrets/postgres_password` before PostgreSQL
starts. If that file already exists, it is reused and never replaced. The
same host file is consumed by the normal Compose stack after the upgrade; no
manual password-file creation is required for the default path. Keep the
directory private and do not print or commit the file.

The migration runner uses Kaya's normal entrypoint bootstrap to load the
existing `/app/data/.runtime.env` before handing off to the explicit offline
migration command. It does not start Uvicorn or run the ordinary application
database migration command, and it never generates replacement application
secrets for an existing installation.

The runner invokes the durable upgrade state machine directly. It validates
the source, creates or reuses a
verified backup under `/app/data/backups`, migrates through the existing
SQLite-to-PostgreSQL engine, validates the target, and only then records
PostgreSQL as authoritative. The PostgreSQL service must be healthy before
copying begins.

During the upgrade, Kaya is not available for normal requests and database
writers are not started. Logs report stage and table progress without row
contents, credentials, hashes or filesystem paths intended for operators.

After success, PostgreSQL remains authoritative across restarts. Kaya does
not fall back to SQLite if PostgreSQL is unavailable. The original
`/app/data/kaya.db`, its verified migration backup, and the safe migration
report are retained for recovery. Do not delete or rename them as part of the
upgrade.

If the upgrade fails, Kaya records `FAILED`, leaves SQLite and its backup
preserved, and refuses an ambiguous retry. Review the logs and use the
explicit Phase 6 retry/target-cleanup procedure after confirming the failed
target is not active. Do not delete a database or use ad-hoc SQL against a
production target.

The normal Compose entrypoint remains fail-closed while the marker is
`FAILED`. Recovery must use the explicit upgrade runner so the persistent
upgrade secret file and PostgreSQL password-file mount are loaded.
After obtaining the non-secret `migration_id` and original
`source_fingerprint` from the failed marker, run this exact command with the
values replaced:

```text
docker compose -f docker-compose.yml -f docker-compose.upgrade.yml run --rm --no-deps sqlite-postgres-upgrade --clean-failed-target --migration-id <migration-id> --source-fingerprint <source-fingerprint>
```

The explicit upgrade CLI requires the complete recovery arguments. The
provided fingerprint is the legacy-compatible original source identity; Kaya
validates it against a canonical logical snapshot of the retained verified
backup, so legitimate WAL/checkpoint representation changes do not invalidate
recovery. Historical conversion-working-copy identity is derived and
validated from retained migration artifacts. It does
not bypass recovery checks for normal startup, arbitrary Python commands, or
incomplete recovery arguments. The recovery CLI then requires the target
marker to be `FAILED` with the exact migration ID and source fingerprint, and
requires the source marker to match before cleaning the failed target. If any
check fails, no target cleanup occurs. Start Kaya normally afterward and
confirm `/healthz` and the marker state are healthy/`POSTGRES_ACTIVE`.

## PostgreSQL role topology upgrades

Historical PostgreSQL deployments may use two identities. `kaya_bootstrap` is
the private setup/backup identity and `kaya` is the constrained application
identity. The normal fresh-install Compose file uses `kaya` directly and does
not run the historical role-topology migration services.

The role-topology helper and verified-backup worker remain in the repository
for historical PostgreSQL upgrades, CI, and operator recovery. They are not
part of ordinary `docker compose up -d`; the normal stack has no one-shot
migration services or legacy SQLite mounts.

The two secret files are `postgres_password` and
`postgres_bootstrap_password` under the configured secret directory. They are
created once with mode `0600` and are not printed or placed in command-line
arguments. Losing the bootstrap secret requires the documented operator
secret-recovery procedure; routinely making `kaya` superuser is not a
supported recovery action. Database archives do not recreate cluster roles,
so a restore must run the normal role-topology bootstrap before Kaya starts.

### Validation cleanup isolation and the deleted Phase 6 secret volume

Disposable Phase 12 validation resources use a run-scoped
`kaya_phase12...` project name, rendered-Compose preflight, Docker project and
validation labels, and a recorded resource manifest. Cleanup first removes
the project containers without `-v`, then removes only manifest entries whose
names and labels prove current-run ownership. Fixed names such as
`kaya_phase6_postgres_secret`, `kaya_postgres_data`, and
`kaya_postgres_secret` are rejected before startup. Unknown or label-mismatched
resources are left in place and reported.

The earlier Phase 12 incident removed `kaya_phase6_postgres_secret` because an
early CI overlay left the base fixed-name secret mount active and a project
cleanup used `docker compose ... down -v`. That volume was the deployment/
Phase 6 secret store for `postgres_password` (and, in the current topology,
the bootstrap secret file); it was not a database volume. No secret value is
reconstructed here. If an actual supported deployment still needs the volume,
an operator must retrieve the original secret from an authorized surviving
mount or backup, or perform the documented credential-rotation procedure with
explicit approval. Regenerating a random file may invalidate PostgreSQL
authentication and is not an automatic recovery action. The current running
local Kaya container was verified not to mount that volume.
