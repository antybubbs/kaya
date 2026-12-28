#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="${APP_DIR:-/opt/kaya}"
REPOSITORY="${KAYA_REPOSITORY:-antybubbs/kaya}"
REQUESTED_VERSION="${KAYA_VERSION:-${1:-}}"
RAW_BASE="https://raw.githubusercontent.com/${REPOSITORY}"
API_URL="https://api.github.com/repos/${REPOSITORY}/releases/latest"

die() { echo "Kaya installation failed: $*" >&2; exit 1; }
require_command() { command -v "$1" >/dev/null 2>&1 || die "$1 is required."; }
require_command docker; require_command curl; require_command python3
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required."

if [ -z "$REQUESTED_VERSION" ]; then
  REQUESTED_VERSION="$(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' -H 'User-Agent: Kaya-installer' "$API_URL" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name", ""))')"
fi
[[ "$REQUESTED_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "KAYA_VERSION must be an exact stable tag such as v0.28.0."
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Invalid KAYA_REPOSITORY."

[ ! -e "$APP_DIR/docker-compose.yml" ] || die "Installation already exists. Use upgrade-kaya.sh to preserve local settings."
umask 077
sudo mkdir -p "$APP_DIR/data/remote-recordings" "$APP_DIR/data/secrets" "$APP_DIR/uploads" "$APP_DIR/postgres-backups"
if [ ! -f "$APP_DIR/data/secrets/postgres_password" ]; then
  python3 -c 'import secrets; print(secrets.token_urlsafe(64))' | sudo tee "$APP_DIR/data/secrets/postgres_password" >/dev/null
  sudo chmod 600 "$APP_DIR/data/secrets/postgres_password"
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
for file in docker-compose.yml docker-compose.upgrade.yml; do
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'User-Agent: Kaya-installer' "$RAW_BASE/$REQUESTED_VERSION/$file" -o "$tmp_dir/$file" || die "Could not download $file for $REQUESTED_VERSION."
done
sudo cp "$tmp_dir/docker-compose.yml" "$APP_DIR/docker-compose.yml"
sudo cp "$tmp_dir/docker-compose.upgrade.yml" "$APP_DIR/docker-compose.upgrade.yml"
if [ -f "$APP_DIR/.env" ]; then
  cp "$APP_DIR/.env" "$tmp_dir/.env"
else
  : > "$tmp_dir/.env"
fi
if grep -q '^KAYA_VERSION=' "$tmp_dir/.env"; then
  sed -i "s/^KAYA_VERSION=.*/KAYA_VERSION=$REQUESTED_VERSION/" "$tmp_dir/.env"
else
  printf 'KAYA_VERSION=%s\n' "$REQUESTED_VERSION" >> "$tmp_dir/.env"
fi
sudo cp "$tmp_dir/.env" "$APP_DIR/.env"
sudo chown -R "$(id -u):$(id -g)" "$APP_DIR"
chmod 600 "$APP_DIR/.env" "$APP_DIR/data/secrets/postgres_password"

cd "$APP_DIR"
docker compose config --quiet || die "Downloaded Compose configuration did not validate."
docker compose pull
docker compose up -d
echo "Kaya $REQUESTED_VERSION has been installed in $APP_DIR."
echo "Open http://SERVER-IP:${KAYA_PORT:-8080}/setup to create the first administrator."
