#!/usr/bin/env bash
# Installs the newest stable release, or the release named as vX.Y.Z.
# --dev installs the newest DEV build instead. DEV builds are for testing only.
#
# Bash reads everything between the outer braces before it runs any of it, so an
# incomplete download never runs.
{
set -Eeuo pipefail

APP_DIR="${APP_DIR:-/opt/kaya}"
REPOSITORY="${KAYA_REPOSITORY:-antybubbs/kaya}"
REQUESTED_VERSION="${KAYA_VERSION:-${1:-}}"
DEV_IMAGE=""
RAW_BASE="https://raw.githubusercontent.com/${REPOSITORY}"
API_URL="https://api.github.com/repos/${REPOSITORY}/releases/latest"

die() { echo "Kaya installation failed: $*" >&2; exit 1; }
# Progress messages. Plain lines, so that they also read well in a log file.
stage=""; number=0; doing=""; ticker=""; started=0
elapsed() { printf '%dm %02ds' $(($1 / 60)) $(($1 % 60)); }
step() { number=$((number + 1)); stage="step $number of 4 ($1)"; printf '\n[%d/4] %s\n' "$number" "$1"; }
quiet() { [ -z "$ticker" ] || kill "$ticker" 2>/dev/null || true; ticker=""; }
# Announces slow work, then repeats every 15 seconds that it is still running. Add
# "docker" when Docker draws its own live progress in a terminal.
busy() {
  doing="${1%%. *}"; started=$SECONDS
  echo "  WAIT  $1..."
  [[ "${2:-}" != docker || ! -t 2 ]] || return 0
  while sleep 15 >/dev/null 2>&1 9>&- && kill -0 $$ 2>/dev/null; do
    echo "  WAIT  Still working after $(elapsed $((SECONDS - started))): $doing"
  done </dev/null 9>&- &
  ticker=$!
}
ok() { quiet; echo "  OK    ${1:-$doing} ($(elapsed $((SECONDS - started))))"; }
finish() {
  local status=$? result=FAILED
  quiet
  [ -z "${tmp_dir:-}" ] || rm -rf "$tmp_dir"
  [ "$status" != 130 ] || result=STOPPED
  if [[ "$status" != 0 && -n "$stage" ]]; then
    printf '\n%s  Kaya installation, in %s, after %s.\n' "$result" "$stage" "$(elapsed $SECONDS)" >&2
  fi
}
trap finish EXIT
trap 'exit 130' INT TERM
require_command() { command -v "$1" >/dev/null 2>&1 || die "$1 is required."; }
require_command docker; require_command curl; require_command python3
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required."

[ ! -e "$APP_DIR/docker-compose.yml" ] || die "Installation already exists. Use upgrade-kaya.sh to preserve local settings."
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Invalid KAYA_REPOSITORY."

step "Find the version to install"
if [ "${1:-}" = "--dev" ]; then
  # Use the exact build, not the moving "dev" tag. The image names its own commit.
  image="ghcr.io/antybubbs/kaya"
  busy "Downloading the newest DEV build. This can take several minutes on a slow connection" docker
  docker pull "$image:dev" || die "Could not download the DEV build."
  SOURCE_REF="$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image:dev")"
  digest="$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$image:dev" | sed -n "s#^$image@##p" | head -n 1)"
  [[ "$SOURCE_REF" =~ ^[0-9a-f]{40}$ && "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Could not identify the DEV build."
  REQUESTED_VERSION=dev
  DEV_IMAGE="$image:dev-${SOURCE_REF:0:12}@$digest"
elif [ -z "$REQUESTED_VERSION" ]; then
  busy "Looking up the newest stable release"
  REQUESTED_VERSION="$(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' -H 'User-Agent: Kaya-installer' "$API_URL" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name", ""))')"
fi
[[ -n "$DEV_IMAGE" || "$REQUESTED_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "KAYA_VERSION must be an exact stable tag such as v0.28.0."
SOURCE_REF="${SOURCE_REF:-$REQUESTED_VERSION}"
version_name="$REQUESTED_VERSION"
[ -z "$DEV_IMAGE" ] || version_name="DEV build ${SOURCE_REF:0:12}"
ok "Version to install: $version_name"
step "Prepare $APP_DIR"
echo "This may ask for your password, to create the folder with sudo."
umask 077
sudo mkdir -p "$APP_DIR/data/remote-recordings" "$APP_DIR/data/secrets" "$APP_DIR/uploads" "$APP_DIR/postgres-backups"
if [ ! -f "$APP_DIR/data/secrets/postgres_password" ]; then
  python3 -c 'import secrets; print(secrets.token_urlsafe(64))' | sudo tee "$APP_DIR/data/secrets/postgres_password" >/dev/null
  sudo chmod 600 "$APP_DIR/data/secrets/postgres_password"
fi

tmp_dir="$(mktemp -d)"
busy "Downloading Kaya's Compose files"
for file in docker-compose.yml docker-compose.upgrade.yml; do
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'User-Agent: Kaya-installer' "$RAW_BASE/$SOURCE_REF/$file" -o "$tmp_dir/$file" || die "Could not download $file for $REQUESTED_VERSION."
done
ok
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
[ -z "$DEV_IMAGE" ] || printf 'KAYA_IMAGE=%s\n' "$DEV_IMAGE" >> "$tmp_dir/.env"
sudo cp "$tmp_dir/.env" "$APP_DIR/.env"
sudo chown -R "$(id -u):$(id -g)" "$APP_DIR"
chmod 600 "$APP_DIR/.env" "$APP_DIR/data/secrets/postgres_password"

cd "$APP_DIR"
docker compose config --quiet || die "Downloaded Compose configuration did not validate."
step "Download the images"
busy "Downloading. This can take several minutes on a slow connection" docker
# Docker draws live progress in a terminal. Keep its many lines out of a log file.
[ -t 2 ] || export COMPOSE_PROGRESS=quiet
docker compose pull || die "Download failed. Run 'docker compose pull' and then 'docker compose up -d' in $APP_DIR to continue."
ok "Downloaded"
step "Start Kaya"
echo "Please wait and do not interrupt this step."
busy "Starting, and waiting until Kaya is healthy. The first start prepares the database"
export COMPOSE_PROGRESS=quiet
docker compose up -d || die "Kaya did not start. Check 'docker compose logs kaya' in $APP_DIR."
ok "Kaya is healthy"
printf '\nDONE\n'
echo "Kaya $version_name has been installed in $APP_DIR."
echo "  Time taken:  $(elapsed $SECONDS)"
echo "Open http://SERVER-IP:${KAYA_PORT:-8080}/setup to create the first administrator."
exit 0
}
