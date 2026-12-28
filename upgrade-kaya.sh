#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="${APP_DIR:-/opt/kaya}"
REPOSITORY="${KAYA_REPOSITORY:-antybubbs/kaya}"
TARGET_VERSION="${KAYA_VERSION:-${1:-}}"

die() { echo "Kaya upgrade failed: $*" >&2; exit 1; }
version_number() { printf '%s\n' "$1" | sed 's/^v//' | awk -F. '{ printf "%d%06d%06d\n", $1, $2, $3 }'; }
command -v docker >/dev/null 2>&1 || die "docker is required."
command -v curl >/dev/null 2>&1 || die "curl is required."
command -v python3 >/dev/null 2>&1 || die "python3 is required."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required."
[ -f "$APP_DIR/docker-compose.yml" ] || die "No managed Kaya installation found in $APP_DIR."
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Invalid KAYA_REPOSITORY."

umask 077
cd "$APP_DIR"
APP_DIR="$PWD"
for file in .env docker-compose.yml docker-compose.upgrade.yml; do
  [[ -f "$file" && ! -L "$file" ]] || die "Expected regular managed files. Review legacy or custom deployment manually."
done
[[ -z "${COMPOSE_FILE:-}" ]] || die "Review custom COMPOSE_FILE manually."
current="$(sed -n 's/^KAYA_VERSION=//p' .env | head -n 1)"
unset KAYA_VERSION
[[ "$current" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Installed Kaya version is not a stable release tag; review it before upgrading."
if [ -z "$TARGET_VERSION" ]; then
  TARGET_VERSION="$(curl --connect-timeout 10 --max-time 60 --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' -H 'User-Agent: Kaya-upgrader' "https://api.github.com/repos/$REPOSITORY/releases/latest" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name", ""))')"
fi
[[ "$TARGET_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Target must be an exact stable release tag."
if [ "$(version_number "$TARGET_VERSION")" -lt "$(version_number "$current")" ]; then
  die "Refusing to downgrade Kaya from $current to $TARGET_VERSION. Restore a compatible database backup before any rollback."
fi

tmp_dir="$(mktemp -d)"
backup_dir="$APP_DIR/.kaya-upgrade-backup-$(date -u +%Y%m%dT%H%M%SZ)-$$"
trap 'rm -rf "$tmp_dir"' EXIT
file=docker-compose.yml
curl --connect-timeout 10 --max-time 60 --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'User-Agent: Kaya-upgrader' "https://raw.githubusercontent.com/$REPOSITORY/$TARGET_VERSION/$file" -o "$tmp_dir/$file" || die "Could not download $file for $TARGET_VERSION."

# Use only the release's managed image defaults. Never execute downloaded code.
python3 - "$tmp_dir" "$TARGET_VERSION" <<'PY'
import json
import re
import subprocess
import sys
from pathlib import Path

tmp, target = Path(sys.argv[1]), sys.argv[2]


def stop(reason):
    raise SystemExit("Kaya upgrade stopped: " + reason)


def read(path):
    return path.read_bytes().decode("utf-8")


def image(text, service):
    sections = list(
        re.finditer(
            r"(?m)^  " + service + r":[ \t]*(?:#.*)?\r?\n((?:    .*\n|[ \t]*\r?\n)*)",
            text + "\n",
        )
    )
    if len(sections) != 1:
        stop("Unrecognised service layout. Review manually.")
    matches = list(re.finditer(r"(?m)^    image:[ \t]*([^#\s]+)", text))
    matches = [
        m for m in matches if sections[0].start(1) <= m.start() < sections[0].end(1)
    ]
    if len(matches) != 1:
        stop("Expected one simple service image.")
    return matches[0]


compose = Path("docker-compose.yml")
local, release = read(compose), read(tmp / compose)
pattern = r"\$\{KAYA_POSTGRES_IMAGE:-postgres:16\.(\d{1,4})\}"
baseline = image(release, "postgres").group(1)
wanted = re.fullmatch(pattern, baseline)
if not wanted:
    stop("Unsupported release database baseline. Major upgrades require migration.")
old = image(local, "postgres")
managed = re.fullmatch(pattern, old.group(1))
if managed:
    if int(managed[1]) > int(wanted[1]):
        stop("Refusing PostgreSQL downgrade.")
    local = local[: old.start(1)] + baseline + local[old.end(1) :]
else:
    if "KAYA_POSTGRES_IMAGE" in old.group(1):
        stop("Unsupported PostgreSQL default. Review major version and image syntax.")
    print(
        "Preserving custom PostgreSQL image. Supported baseline postgres:16."
        + wanted[1]
    )
# New installations mark guacd defaults explicitly. Leave literal pins alone.
guacd_default = image(release, "guacd").group(1)
proxy_pattern = r"\$\{KAYA_GUACD_IMAGE:-(guacamole/guacd:\d+\.\d+\.\d+)\}"
proxy = re.fullmatch(proxy_pattern, guacd_default)
guacd = proxy[1] if proxy else guacd_default
if not re.fullmatch(r"guacamole/guacd:\d+\.\d+\.\d+", guacd):
    stop("Unsupported guacd baseline.")
old_proxy = image(local, "guacd")
if proxy and re.fullmatch(proxy_pattern, old_proxy.group(1)):
    local = local[: old_proxy.start(1)] + guacd_default + local[old_proxy.end(1) :]
env = read(Path(".env"))
if re.search(r"(?m)^\s*(?:export\s+)?COMPOSE_FILE\s*=", env):
    stop("Custom Compose file selection requires manual review.")
env, count = re.subn(r"(?m)^KAYA_VERSION=[^\r\n]*", "KAYA_VERSION=" + target, env)
if (
    count != 1
    or len(re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?KAYA_VERSION[ \t]*=", env)) != 1
):
    stop("Expected one release tag.")
(tmp / "candidate.yml").write_bytes(local.encode())
(tmp / "candidate.env").write_bytes(env.encode())


# Resolve overrides without printing or saving expanded configuration.
def config(*args):
    result = subprocess.run(
        ["docker", "compose", *args, "config", "--format", "json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode:
        stop("Compose validation failed.")
    return json.loads(result.stdout)["services"]


if any(
    Path(name).exists()
    for name in (
        "compose.yml",
        "compose.yaml",
        "docker-compose.yaml",
        "docker-compose.override.yml",
        "docker-compose.override.yaml",
        "compose.override.yml",
        "compose.override.yaml",
    )
):
    stop("Review additional Compose files manually.")
before = config()
after = config(
    "--project-directory",
    str(Path.cwd()),
    "--env-file",
    str(tmp / "candidate.env"),
    "-f",
    str(tmp / "candidate.yml"),
)
if set(before) != set(after) or "kaya" not in after or "postgres" not in after:
    stop("Unexpected services or override files.")
for name, service in before.items():
    old_image = service.pop("image", None)
    new_image = after[name].pop("image", None)
    if service != after[name]:
        stop("Unexpected changes outside image settings. Review overrides manually.")
    if name == "postgres":
        match = re.fullmatch(r"postgres:16\.(\d{1,4})", new_image or "")
        if not match or not re.fullmatch(r"postgres:16\.\d{1,4}", old_image or ""):
            stop(
                "Custom or unsupported PostgreSQL pin. Review manually against postgres:16."
                + wanted[1]
            )
        if new_image != "postgres:16." + wanted[1]:
            print(
                "Administrator pin "
                + new_image
                + " differs from supported postgres:16."
                + wanted[1]
            )
        (tmp / "postgres").write_text(new_image)
    elif name == "guacd":
        if new_image != guacd:
            print("Administrator guacd pin differs from supported " + guacd)
    elif name in (
        "kaya",
        "postgres-secret-init",
        "flow-collector",
        "secure-send-gateway",
    ):
        # No digest and no tag other than latest: the release would not be pinned.
        name_tag = (new_image or "").rsplit("/", 1)[-1]
        if "@" not in name_tag and name_tag.partition(":")[2] in ("", "latest"):
            stop(
                "This installation runs Kaya's 'latest' image, so "
                + target
                + " would not be used. Nothing was changed. Follow 'Manual upgrade"
                " from older layouts' in docs/deployment.md. If you set KAYA_IMAGE"
                " yourself, remove it or use an exact version."
            )
        if new_image != "ghcr.io/antybubbs/kaya:" + target:
            print(
                "Preserving administrator image for "
                + name
                + "; differs from Kaya "
                + target
            )
    elif old_image != new_image:
        stop("Unexpected custom image change.")
PY

target_pg="$(cat "$tmp_dir/postgres")"
running="$(docker compose exec -T postgres psql -U kaya -d kaya -Atqc 'SHOW server_version_num')" || die "Cannot verify running database."
[[ "$running" =~ ^16[0-9]{4}$ ]] || die "Only running PostgreSQL 16 is supported."
patch="${target_pg##*.}"
(( 10#$patch >= running - 160000 )) || die "Refusing PostgreSQL downgrade."
if cmp -s docker-compose.yml "$tmp_dir/candidate.yml" && cmp -s .env "$tmp_dir/candidate.env" && (( 10#$patch == running - 160000 )); then
  echo "Kaya release and managed defaults already match."
  exit 0
fi
# The host umask does not reach the container. Set it there, before anything is
# created, and use a new directory so an existing open one never exposes the dump.
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_name="kaya-upgrade-$stamp-$$/kaya-application-upgrade-$stamp.dump"
if ! docker compose exec -T postgres sh -eu -c "umask 077; cd /var/backups/kaya-postgres; mkdir ${backup_name%/*}; pg_dump -U kaya -d kaya --format=custom --no-owner --file=$backup_name; pg_restore --list $backup_name >/dev/null"; then
  die "Verified PostgreSQL backup failed; no deployment files or images were changed."
fi
echo "Verified pre-upgrade PostgreSQL backup created: $backup_name"
# The fresh verified dump is in the postgres container. The running
# application may not mount that directory. Verify connectivity and schema
# with its existing read-only verification command after the dump succeeds.
if (( 10#$patch != running - 160000 )); then
  docker compose exec -T --user kaya kaya python -c '
from dotenv import dotenv_values
import os
values = dotenv_values("/app/data/.runtime.env", interpolate=False)
for name in ("SECRET_KEY", "ENCRYPTION_KEY"):
    if values.get(name):
        os.environ[name] = values[name]
from scripts.kaya_postgres_upgrade import main
raise SystemExit(main())
' verify --target-image "$target_pg" >/dev/null 2>&1 || die "PostgreSQL preflight failed. Check schema and database connectivity (docs/postgresql-patch-upgrade.md)."
fi

mkdir "$backup_dir"
cp docker-compose.yml docker-compose.upgrade.yml .env "$backup_dir/"
restore_files() {
  cp "$backup_dir/docker-compose.yml" "$backup_dir/.env" .
}
trap restore_files ERR
cp "$tmp_dir/candidate.yml" docker-compose.yml
cp "$tmp_dir/candidate.env" .env
if ! docker compose config --quiet || ! docker compose pull; then
  restore_files
  die "Validation or pull failed. Previous files restored."
fi
trap - ERR
if ! docker compose up -d --wait; then
  echo "Upgrade did not complete. Existing data and secrets were preserved." >&2
  echo "Recovery: retain $backup_dir and the verified dump. Check migration state before restoring any files or starting older images." >&2
  exit 1
fi
observed="$(docker compose exec -T postgres psql -U kaya -d kaya -Atqc 'SHOW server_version_num')" || die "Verify PostgreSQL manually. Recovery files: $backup_dir"
[[ "$observed" =~ ^16[0-9]{4}$ ]] && (( observed == 160000 + 10#$patch )) || die "Unexpected PostgreSQL version. Recovery files: $backup_dir"
echo "Kaya upgraded from $current to $TARGET_VERSION. Backup: $backup_dir"
