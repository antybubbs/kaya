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

Install the latest stable release:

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

The installer writes the matching Compose files and `.env`; users do not edit
either file. A clean checkout is intended for development and must have an
explicit stable `KAYA_VERSION` in its environment before running Compose.

The Stage 3A flow collector is a standard service and starts with the default
stack. It remains idle with minimal resource use until flow collection is
enabled and a NetFlow v9 or Cisco NSEL source has an exact exporter IP
allowlist. No additional Compose profile or startup argument is required.

Exporting session recordings as MP4 needs Linux 6.2 or later on the Docker host,
with Landlock turned on. Check the version with `uname -r`. Everything else works
on older kernels, and recordings can still be downloaded as WebM.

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
traffic. The upgrade script keeps a collector that is in use, and updates it with Kaya.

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
- Capability: `NET_RAW` for ping support. Network Scan needs no extra privilege and no host networking
- Security option: `no-new-privileges`

## Compose Services

- `kaya`
- `flow-collector`, idle until it is enabled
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
- `KAYA_PORT`, `KAYA_SECURE_SEND_PORT` (host ports, by default `8080` and `8999`)
- `KAYA_DATA_DIR`, `KAYA_UPLOAD_DIR`, `KAYA_POSTGRES_BACKUP_DIR` (host folders)
- `KAYA_FLOW_COLLECTOR_ENABLED`, `KAYA_FLOW_COLLECTOR_HOST_BIND`, `KAYA_FLOW_COLLECTOR_PORT`,
  `KAYA_FLOW_COLLECTOR_WORKERS`, `KAYA_FLOW_COLLECTOR_QUEUE_SIZE`,
  `KAYA_FLOW_COLLECTOR_MAX_PACKETS_PER_SECOND`
- `KAYA_VERSION` (exact stable release tag used by every Kaya service, or `dev`. Set by the
  installer and the upgrade script)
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

For a new installation, use the [installer](#new-installation). To upgrade, use
`sudo kaya-upgrade`. Kaya still runs on standard Docker Compose, but you do not need to
download or edit Compose files or image versions yourself.

| Installation | Follow |
| --- | --- |
| Stable release, v0.28.0 or later | [Upgrade a stable installation](#upgrade-a-stable-installation) |
| DEV build | [Upgrade a DEV installation](#upgrade-a-dev-installation) |
| Older than v0.28.0, or a set-up that the script refuses | [Manual upgrade](#manual-upgrade-from-older-layouts) |

Never run `docker compose down -v` or delete the `kaya_postgres_data` volume. Both
destroy the database.

### Upgrade a stable installation

On the server that runs Kaya:

```bash
sudo kaya-upgrade
```

That is the whole upgrade. If the command is not found, do the
[one-time setup](#set-up-the-upgrade-command) first.

| Command | Result |
| --- | --- |
| `sudo kaya-upgrade` | Upgrades to the latest stable release. A DEV installation gets the latest DEV build instead |
| `sudo kaya-upgrade --check` | Shows what would happen, and changes nothing |
| `sudo kaya-upgrade vX.Y.Z` | Upgrades to one release, from v0.41.0 |
| `sudo kaya-upgrade --dev` | Upgrades to the latest [DEV build](#upgrade-a-dev-installation) |
| `sudo kaya-upgrade --dev --commit SHA` | Upgrades to one DEV build |

#### Set up the upgrade command

Do this once on each server. Copy the whole block:

```bash
(
  cd "$(mktemp -d)" &&
  curl -fsSLO --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/antybubbs/kaya/main/kaya-launcher.sh &&
  echo "670b78dfbd8c8a882db3417224b232f77940cad2061de60db8c4cf231f7a806d  kaya-launcher.sh" | sha256sum -c - &&
  sudo bash kaya-launcher.sh --setup
)
```

It finds the folder of your running Kaya. If it cannot, or if you want to choose, add the
folder: `--setup /home/homelab`. Use the same option if you move Kaya later:
`sudo kaya-upgrade --setup /new/folder`.

- **What it installs:** the command `/usr/local/sbin/kaya-upgrade`, and
  `/etc/kaya-upgrade.conf` with Kaya's folder. Both belong to root, and only root can change
  them. If other users can, the command refuses to run.
- **How it is checked:** `sudo` runs the download only if it matches the SHA-256 shown here.
  A partly downloaded or changed file does not match.
- **To remove it:** `sudo rm /usr/local/sbin/kaya-upgrade /etc/kaya-upgrade.conf`. Kaya
  itself is not affected.

You can delete a saved copy of `upgrade-kaya.sh`. Do not use it any more.

#### What happens when you run it

The command contains no upgrade steps. Every time, before it changes anything, it:

1. Downloads the newest version of itself and of Kaya's upgrade script to a temporary folder.
2. Compares both with GitHub's record of the Kaya repository. The record holds a hash of each
   file, so a damaged, incomplete or changed file does not match. It also checks that Bash can
   read them. That finds broken syntax only.
3. Installs the newer version of itself, if there is one. With `--check` it only tells you.
4. Starts the upgrade script. That finds the commit of the target version, and hands over to
   that commit's own script. It checks the script and the Compose files in the same way, and
   refuses a Kaya image that was built from another commit.

If a download or check fails, it stops. It never falls back to an older script.

These checks trust GitHub, HTTPS and the Kaya repository. The scripts are not signed, so the
checks cannot detect a change made by someone who controls the repository.

**The channel is kept.** The command reads from your installation whether it is stable or DEV.
It never moves a DEV installation to stable by itself.

**What the upgrade does**

1. Checks your settings, the database, free disk space and that no other upgrade is running.
2. Downloads the new images while Kaya keeps running, and checks that they can use your
   database.
3. Backs up the database, your settings and Kaya's keys.
4. Updates the Compose file and image versions, restarts what changed, and waits until Kaya
   is healthy.
5. Checks that every Kaya container runs the new version.

Each stage is numbered on screen. During slow work, a `WAIT` line appears at least every 15
seconds, or Docker shows its own progress. Do not interrupt it while those continue. `OK`
marks finished work, and `FAILED` or `STOPPED` says where it ended. The last lines show the
version, the time taken and where the backups are. To keep a log as well, add
`2>&1 | tee kaya-upgrade.log` to the command.

If something is wrong before step 4, it says why and changes nothing. If it is
interrupted later, run the same command again and it finishes the upgrade.

**Before you start**

- You need Bash, `curl`, `python3`, Docker with Compose v2, and HTTPS access to GitHub,
  `ghcr.io` and Docker Hub. Kaya and PostgreSQL must be running.
- Allow a short interruption, usually under a minute. Larger databases take longer. Remote
  sessions end.
- **Uploads and recordings are not in the automatic backup,** because they can be large. The
  upgrade does not change them. To copy them as well:

  ```bash
  sudo sh -c 'umask 077; tar -C /opt/kaya -czf /root/kaya-files-$(date -u +%Y%m%dT%H%M%SZ).tar.gz data uploads'
  ```

- Tested on single servers with Docker Engine on Linux. **Not tested for High Availability
  pairs,** Podman or an external PostgreSQL server.

**Afterwards,** check **System Settings → About Kaya**. If anything failed, see
[Roll back or recover](#roll-back-or-recover).

### Bundled component versions

Each Kaya release names exact versions of PostgreSQL and guacd, not `latest`. Kaya
is tested with those versions, and an exact version cannot change unexpectedly
when a container is recreated.

The versions are defaults in your own `docker-compose.yml`. For example, Kaya
v0.31.0 shipped with this line:

```yaml
image: ${KAYA_POSTGRES_IMAGE:-postgres:16.14}
```

`docker compose pull` downloads the versions that your file names. It never edits
the file, so PostgreSQL would stay on 16.14 even after you change `KAYA_VERSION`. The
upgrade script moves it to the new release's version (`postgres:16.16`) and confirms the
running version afterwards. Your data stays in the same volume.

| In your installation | What the script does |
| --- | --- |
| Kaya's own PostgreSQL 16 default | Updates it to the new release's version |
| Kaya's own guacd default, `${KAYA_GUACD_IMAGE:-guacamole/guacd:…}` | Updates it to the new release's version |
| guacd without `KAYA_GUACD_IMAGE`, in a file with your own changes | Leaves it alone, and reports it if it differs |
| `KAYA_POSTGRES_IMAGE` or `KAYA_GUACD_IMAGE` set in `.env` | Keeps your version, and reports it if it differs |
| `KAYA_IMAGE` set to a digest, or to an exact version in your own registry | Keeps your image and says so. **You then choose Kaya's version yourself** |
| Kaya's official image fixed to another version | Stops, because Kaya would not be upgraded |

To return to Kaya's version, remove the override from `.env` and run the script
again.

**Do not change the PostgreSQL major version.** Kaya supports PostgreSQL 16 only.
PostgreSQL 17 cannot open a version 16 data volume. The script stops if the
running or configured version is not 16, and never moves to an older 16.x version.

### Custom settings and unsupported layouts

| File | Who owns it | What the upgrade does |
| --- | --- | --- |
| `docker-compose.yml` | Kaya | Replaced with the new release's file, if you have not changed it |
| `.env` | You | Keeps every setting. Sets Kaya's version, and adds a missing Flow Collector setting |
| `docker-compose.override.yml` | You | Never changed. Docker Compose adds it to Kaya's file by itself |

**Use `.env` for settings** such as ports, folders and proxy addresses. The
[supported settings](#environment-settings) are listed above.

**Use `docker-compose.override.yml` for anything else,** such as labels, extra mounts,
networks or MTU. For example:

```yaml
services:
  kaya:
    labels:
      example.label: "value"
networks:
  default:
    driver_opts:
      com.docker.network.driver.mtu: "1450"
```

After changing it, run `docker compose up -d`. A changed network needs
`docker compose down` first, without `-v`.

**If you changed `docker-compose.yml` itself,** the script keeps your file and changes only
the image versions in it. First it compares your file with the new release's file. Your own
additions, ports, folders and addresses are fine. If your file lacks something that Kaya's
file has, the script lists what is missing and stops without changing anything.

To continue, go back to Kaya's own file. You then get every later change automatically:

1. Keep a copy, and see what you changed. Replace `vX.Y.Z` with your installed release. For a
   DEV build, use its full commit:

   ```bash
   sudo -i
   cd /opt/kaya
   cp docker-compose.yml my-docker-compose.txt
   curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
     https://raw.githubusercontent.com/antybubbs/kaya/vX.Y.Z/docker-compose.yml -o kaya-docker-compose.txt
   diff kaya-docker-compose.txt my-docker-compose.txt
   ```

2. Move your own changes to `.env` or `docker-compose.override.yml`. To remove something
   that Kaya's file has, such as its ports, use `ports: !reset []` in the override file.
3. Put Kaya's file in place with `cp kaya-docker-compose.txt docker-compose.yml`, and run
   `sudo kaya-upgrade` again. It restarts Kaya for you.

**Flow Collector before v0.40.1.** Older files started it only with
`--profile flow-collector`, so a plain `docker compose up -d` left it on an old version, and
it could then restart endlessly. The script finds a running collector, keeps it enabled with
its address and port, and updates it with Kaya.

**`KAYA_VERSION=latest` in `.env`.** This older setting does not say which version is
installed, so the script reads it from the image of the running Kaya container and checks a
release against its GitHub tag. The upgrade then writes the exact version to `.env`. Kaya
must be running. This needs v0.41.1 or later as the target. To upgrade to v0.41.0, first set
`KAYA_VERSION` to the exact version that About Kaya shows, for example `v0.40.1`.

The script stops, without changing anything, when it finds:

- `COMPOSE_FILE`, or an extra Compose file other than `docker-compose.override.yml`
- an installed version that it cannot establish
- a `latest` or untagged Kaya image in a file with your own changes, or set through `KAYA_IMAGE`
- a `docker-compose.yml` with your own changes that lacks something the new release needs
- a service layout or PostgreSQL image that it does not recognise
- another program on the Flow Collector's UDP port. Set `KAYA_FLOW_COLLECTOR_PORT`
- a downgrade, or any PostgreSQL major version other than 16

For a set-up that the script refuses, follow the manual steps below.

### Manual upgrade from older layouts

These steps are for set-ups that the script refuses. They replace the Compose file with the
release's own, so reapply your changes in step 4. Set `TARGET` to a stable release.

| How Kaya was installed | Upgrade |
| --- | --- |
| v0.28.0 or later, and running | Upgrade script |
| `install-kaya.sh` from v0.28.0 to v0.40.0, and Kaya never started | Manual, PostgreSQL |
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
Later upgrades can use the script.

### Upgrade backups

The script creates two private folders for each upgrade:

| Folder in `/opt/kaya` | Contents |
| --- | --- |
| `postgres-backups/kaya-upgrade-<timestamp>-<pid>/` | A complete database dump. If you set `KAYA_POSTGRES_BACKUP_DIR`, look there |
| `.kaya-upgrade-backup-<timestamp>-<pid>/` | The previous Compose files and `.env`, Kaya's encryption key (`runtime.env`), the database password, and a list of the images |

If the dump fails, the upgrade stops before any other change.

**What "verified" means.** The script checks that PostgreSQL can read the dump's
list of contents. It does not restore the dump, so this cannot prove that every row
is recoverable. For stronger evidence, restore it into a
[separate test database](#postgresql-backups-and-restore). The dump is on the same
host as the database, so copy it elsewhere to protect against a disk failure. It
contains password hashes, and the other folder contains the key that decrypts your saved
credentials. Keep every copy private.

**Not included:** uploads, recordings and other files in `data`.

**Cleaning up.** Kaya's backup retention does not remove these folders. Keep the
newest pair until you have checked the upgrade and have another verified backup.
List them, newest first:

```bash
sudo sh -c 'ls -dt /opt/kaya/postgres-backups/kaya-upgrade-* /opt/kaya/.kaya-upgrade-backup-*'
```

Then delete an older one by its exact name, for example
`sudo rm -r /opt/kaya/postgres-backups/kaya-upgrade-<timestamp>-<pid>`. Do not use
wildcards with `rm`, and do not delete `postgres-backups` itself or a Docker volume.

### Tighten existing backup permissions

Dumps made by earlier versions of the script may be readable by every user on the host, and
they contain password hashes. Kaya reports nothing and changes nothing here.
To restrict them, use your own path if you set `KAYA_POSTGRES_BACKUP_DIR`:

```bash
sudo chmod 700 /opt/kaya/postgres-backups
sudo find /opt/kaya/postgres-backups -type d -exec chmod 700 {} +
sudo find /opt/kaya/postgres-backups -type f -exec chmod 600 {} +
```

Restores still work, because they run inside the PostgreSQL container. If
another account collects these files, give that account access deliberately.

### Roll back or recover

First find out how far the upgrade got:

| What happened | State | What to do |
| --- | --- | --- |
| The backup, a check or a download failed | Nothing was changed | Fix the reported problem and run the command again |
| `Interrupted`, or `Upgrade did not complete` | The new version may have started | Check `sudo docker compose logs kaya`, then run the same command again. Roll back if that does not help |
| The upgrade finished, but you want the old version | The new version is running | Roll back |

**Rolling back.** Kaya does not undo database schema changes, and an older version
cannot use a newer schema. So first compare the current schema with the one in the
dump. Use one root shell for all of these steps:

```bash
sudo -i
cd /opt/kaya
FILES=$(ls -dt .kaya-upgrade-backup-* | head -n 1)
DUMP=$(cd postgres-backups && ls -t kaya-upgrade-*/*.dump kaya-application-upgrade-*.dump 2>/dev/null | head -n 1)
echo "$FILES  $DUMP"
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U kaya -d kaya -Atc 'SELECT version_num FROM alembic_version'
docker compose exec -T postgres pg_restore --data-only --table=alembic_version --file=- \
  "/var/backups/kaya-postgres/$DUMP" | grep -A1 '^COPY'
PG=$(docker compose exec -T postgres psql -U kaya -d kaya -Atc 'SHOW server_version' | cut -d' ' -f1)
```

Check that both names belong to the upgrade you want to undo. The two commands before
the last each print a schema revision.

*Same revision:* only the application needs to go back. Current data is kept. Skip the
next block and start the old version.

*Different revision:* restore the database too. **Everything recorded since the
upgrade is lost from the restored copy.** These commands keep the current database
under another name instead of deleting it:

```bash
docker compose stop
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U kaya -d postgres -c 'ALTER DATABASE kaya RENAME TO kaya_before_restore'
docker compose exec -T postgres createdb -U kaya kaya
docker compose exec -T postgres pg_restore -U kaya -d kaya --exit-on-error --no-owner \
  "/var/backups/kaya-postgres/$DUMP" && echo restored
```

Continue only if that prints `restored`.

*Start the old version,* in both cases. The `sed` line keeps PostgreSQL on its current
version:

```bash
cp "$FILES/.env" "$FILES/docker-compose.yml" .
sed -i "s/postgres:16\.[0-9]*}/postgres:$PG}/" docker-compose.yml
docker compose up -d
docker compose ps
```

If the version you return to is later than v0.40.1, run the
[Security Centre step](#postgresql-backups-and-restore) before starting it.

Both paths leave PostgreSQL on its newer 16.x version, which avoids starting an
older PostgreSQL on files that a newer one has used. Once you have checked your
data, remove the renamed database with
`docker compose exec -T postgres dropdb -U kaya kaya_before_restore`.

If you upgraded with the manual steps, use the rollback instructions in that
section. For a SQLite migration, use the [recovery steps](#existing-sqlite-to-postgresql-upgrade).

### Upgrade a DEV installation

> For testing only. DEV builds are unreleased and can contain faults. Do not use
> these steps for a normal installation.

```bash
sudo kaya-upgrade --dev
```

If the command is not found, do this setup once. It is the same as the
[stable setup](#set-up-the-upgrade-command), but from the `dev` branch:

```bash
(
  cd "$(mktemp -d)" &&
  curl -fsSLO --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/antybubbs/kaya/dev/kaya-launcher.sh &&
  echo "670b78dfbd8c8a882db3417224b232f77940cad2061de60db8c4cf231f7a806d  kaya-launcher.sh" | sha256sum -c - &&
  sudo bash kaya-launcher.sh --setup
)
```

It works like a stable upgrade, with the same checks, backups and
[rollback](#roll-back-or-recover). It chooses the newest DEV build that is really published,
and pins that exact image instead of the moving `dev` tag.

- **See what would happen:** add `--check`.
- **Choose one build:** add `--commit` with at least the first 12 characters of the commit.
- **Published does not mean tested.** Check the commit's results on
  [GitHub](https://github.com/antybubbs/kaya/commits/dev) first.

**Install a DEV build** on an empty server:

```bash
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/antybubbs/kaya/dev/install-kaya.sh | bash -s -- --dev
```

**Move between stable and DEV.** The command never does this by itself. Use `--dev` on a stable
installation, or name a stable release such as `vX.Y.Z` on a DEV installation, and confirm
when it asks. It refuses a release that is too old for your database.

### Security maintenance

Kaya's maintainers keep its bundled software up to date: Python and JavaScript
libraries, the Kaya container, and the PostgreSQL and guacd versions. You normally
receive security fixes by installing Kaya releases. Do not update packages inside
the containers, because those changes are lost when a container is recreated.

**About Kaya → Components & Security** lists known advisories and who can act on
each one. Most need a Kaya release, an updated image or an upstream fix. Only
**Administrator action required** needs you. See
[Security status](modules/site-administration.md#security-status).

The host is yours to maintain. Kaya does not update its operating system, Docker
Engine, firewall, reverse proxy or other containers. Patch those separately, and
back up Kaya first if the host needs a restart.

## Upgrade Considerations

- For a routine upgrade, use the [upgrade script](#upgrade-a-stable-installation). It backs up the database, your settings and keys, and Kaya then upgrades the schema when it starts.
- Back up uploads and recordings yourself before upgrading. The script does not.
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

### Proxy logs

Some of Kaya's addresses contain a secret token: RDP and VNC sessions, password reset links,
single sign-on, shared Wallboards and Secure Send links. Kaya keeps these tokens out of its own
logs, but your proxy may record the full address. In Nginx, add this to the `http` section. It
leaves out everything after `?`, and the token in shared Wallboard and Secure Send links:

```nginx
map $uri $kaya_path {
    ~^/monitoring/ip-wan-monitor/wallboard/shared/  /monitoring/ip-wan-monitor/wallboard/shared/[redacted];
    "~^/[A-Za-z0-9_-]{64}(/|$)"                     /[redacted];
    default                                         $uri;
}
log_format kaya '$remote_addr [$time_local] "$request_method $kaya_path" $status $body_bytes_sent';
access_log /var/log/nginx/kaya.log kaya;
```

Nginx's error log can still contain the full address when a connection fails. Keep proxy logs
private, and check them before you share them.

### Logs from v0.40.1 and earlier

Kaya v0.40.1 wrote some of these tokens to its own log, and earlier versions may have too.
Upgrading stops this, but it cannot remove what was already written.

| Token in the log | What someone could do with it |
| --- | --- |
| RDP or VNC session | Read the remote user name and password, but only with Kaya's encryption key |
| Password reset link | Nothing once it has been used, replaced by a newer link, or is an hour old |
| Shared Wallboard link | Open the Wallboard's sign-in page. They still need its PIN or passcode. The link works until you replace it |

1. **Find the copies.** The upgrade replaces Kaya's container, and Docker deletes the old
   container's log with it. Copies stay in the system journal, a log server, backups, saved
   files, support requests and your proxy's logs.
2. **Check a file** for tokens without showing them. This counts the affected lines:

   ```bash
   grep -cE '/((rdp|vnc)/ws|reset-password)/?\?.*token=|/wallboard/shared/[A-Za-z0-9_-]{20}' kaya.log
   ```

3. **Delete the copies you do not need,** and keep the others private.
4. **Change the passwords of the remote computers** if someone else may have both a log and
   Kaya's encryption key, for example from a backup of the `data` folder. The key is what makes
   the passwords readable. A token alone stops working after 10 minutes by default, and works
   only for the user who opened the session.
5. **Replace the shared Wallboard link** if someone else may have seen a log. Choose
   **Re-generate URL** under **Site Administration > Module Settings > Uptime**, then open the
   new link on your displays.

A Secure Send link was recorded only if someone opened it on Kaya's own address instead of the
Secure Send address. It also needs the PIN and passphrase. Revoke the package if you are unsure.
Such a link can also be in Kaya's audit log, and so can a shared Wallboard link if a request
failed with an internal error. Both stay there until your audit retention period ends.

## Backup Considerations

The application's own persistent state is not fully captured by the Backup Manager module.

Operational backups should include:

- PostgreSQL database (see [PostgreSQL backups and restore](#postgresql-backups-and-restore))
- Runtime secrets, including `data/.runtime.env` and `data/secrets`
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

The [upgrade script](#bundled-component-versions) moves PostgreSQL to the 16.x
version that a Kaya release supports. You do not need a separate patch upgrade. The
production image is explicitly pinned to `postgres:16.16`. To change it by hand,
follow the [PostgreSQL 16 patch-upgrade runbook](postgresql-patch-upgrade.md). Do not use `docker compose down -v`, do not mount a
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
the worker, add `--exclude-table-data=public.<table>` for each of the eight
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
