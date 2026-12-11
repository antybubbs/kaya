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

current=""
legacy_flow_enabled="false"
[ -f "$APP_DIR/.env" ] && current="$(sed -n 's/^KAYA_VERSION=//p' "$APP_DIR/.env" | head -n 1)"
if grep -q 'KAYA_FLOW_COLLECTOR_ENABLED:[[:space:]]*"true"' "$APP_DIR/docker-compose.yml" \
  && docker ps --format '{{.Names}}' | grep -qx 'kaya-flow-collector'; then
  legacy_flow_enabled="true"
fi
if [ -z "$current" ]; then
  current="$(sed -n 's#.*ghcr.io/antybubbs/kaya:\(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*#\1#p' "$APP_DIR/docker-compose.yml" | head -n 1)"
  [[ "$current" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Could not determine the installed Kaya release; set KAYA_VERSION explicitly after reviewing the deployment."
  printf 'KAYA_VERSION=%s\n' "$current" > "$APP_DIR/.env"
fi
if [ "$legacy_flow_enabled" = "true" ] && ! grep -q '^KAYA_FLOW_COLLECTOR_ENABLED=' "$APP_DIR/.env"; then
  printf 'KAYA_FLOW_COLLECTOR_ENABLED=true\n' >> "$APP_DIR/.env"
fi
[[ "$current" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Installed Kaya version is not a stable release tag; review it before upgrading."
if [ -z "$TARGET_VERSION" ]; then
  TARGET_VERSION="$(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' -H 'User-Agent: Kaya-upgrader' "https://api.github.com/repos/$REPOSITORY/releases/latest" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name", ""))')"
fi
[[ "$TARGET_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Target must be an exact stable release tag."
[ "$TARGET_VERSION" != "$current" ] || { echo "Kaya is already at $current."; exit 0; }
if [ "$(version_number "$TARGET_VERSION")" -lt "$(version_number "$current")" ]; then
  die "Refusing to downgrade Kaya from $current to $TARGET_VERSION. Restore a compatible database backup before any rollback."
fi

tmp_dir="$(mktemp -d)"
backup_dir="$APP_DIR/.kaya-upgrade-backup-$(date -u +%Y%m%dT%H%M%SZ)"
trap 'rm -rf "$tmp_dir"' EXIT
for file in docker-compose.yml docker-compose.upgrade.yml; do
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'User-Agent: Kaya-upgrader' "https://raw.githubusercontent.com/$REPOSITORY/$TARGET_VERSION/$file" -o "$tmp_dir/$file" || die "Could not download $file for $TARGET_VERSION."
done

cd "$APP_DIR"
if docker compose config --services | grep -qx 'postgres'; then
  backup_name="kaya-application-upgrade-$(date -u +%Y%m%dT%H%M%SZ).dump"
  if ! docker compose exec -T postgres sh -eu -c "pg_dump -U kaya -d kaya --format=custom --no-owner --file=/var/backups/kaya-postgres/$backup_name && pg_restore --list /var/backups/kaya-postgres/$backup_name >/dev/null"; then
    die "Verified PostgreSQL backup failed; no deployment files or images were changed."
  fi
  echo "Verified pre-upgrade PostgreSQL backup created: $backup_name"
fi

mkdir "$backup_dir"
cp "$APP_DIR/docker-compose.yml" "$APP_DIR/docker-compose.upgrade.yml" "$APP_DIR/.env" "$backup_dir/"
cp "$tmp_dir/docker-compose.yml" "$APP_DIR/docker-compose.yml"
cp "$tmp_dir/docker-compose.upgrade.yml" "$APP_DIR/docker-compose.upgrade.yml"
sed -i "s/^KAYA_VERSION=.*/KAYA_VERSION=$TARGET_VERSION/" "$APP_DIR/.env"

if ! docker compose config --quiet; then
  cp "$backup_dir/docker-compose.yml" "$backup_dir/docker-compose.upgrade.yml" "$backup_dir/.env" .
  die "New Compose configuration did not validate; the previous files were restored."
fi
if ! docker compose pull || ! docker compose up -d; then
  echo "Upgrade did not complete. Existing data and secrets were preserved." >&2
  echo "Recovery: inspect '$backup_dir', restore its files if required, then run docker compose up -d." >&2
  exit 1
fi
echo "Kaya upgraded from $current to $TARGET_VERSION. Backup: $backup_dir"
