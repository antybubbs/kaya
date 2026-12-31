#!/usr/bin/env bash
# The "kaya-upgrade" command, installed as /usr/local/sbin/kaya-upgrade.
#   sudo kaya-upgrade                     newest release of the kind that is installed
#   sudo kaya-upgrade vX.Y.Z              one stable release
#   sudo kaya-upgrade --dev               newest published DEV build, for testing only
#   sudo kaya-upgrade --dev --commit SHA  one DEV build
#   sudo kaya-upgrade --setup [FOLDER]    install this command, or change Kaya's folder
#   Add --check to see what would happen without changing anything.
#
# It downloads, checks and starts the newest upgrade-kaya.sh. That script does the whole
# upgrade, so do not add upgrade steps here. It also updates itself. When you change this
# file, raise VERSION, and update its SHA-256 in the guides. A test checks both.
#
# Bash reads everything between the outer braces before it runs any of it. So replacing
# this file cannot affect a running upgrade.
{
set -Eeuo pipefail

VERSION=1
COMMAND=/usr/local/sbin/kaya-upgrade
CONFIG=/etc/kaya-upgrade.conf
API=https://api.github.com/repos/antybubbs/kaya

die() { echo "Kaya upgrade failed: $* Nothing was changed." >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Start this command with sudo."

if [ "${1:-}" = --setup ]; then
  folder="${2:-}"
  [ -n "$folder" ] || folder="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' kaya 2>/dev/null)" ||
    die "Could not find Kaya. Add its folder after --setup, for example /opt/kaya."
  [[ "$folder" != *$'\n'* && -f "$folder/docker-compose.yml" ]] || die "There is no Kaya installation in '$folder'."
  folder="$(cd "$folder" && pwd -P)"
  # Only root can change either file. Each one is replaced in a single step.
  umask 022
  install -m 755 "$0" "$COMMAND.$$"
  printf '# Written by kaya-upgrade --setup.\nAPP_DIR=%s\n' "$folder" > "$CONFIG.$$"
  mv -f "$CONFIG.$$" "$CONFIG"
  mv -f "$COMMAND.$$" "$COMMAND"
  echo "The command is ready, for Kaya in $folder. To upgrade: sudo kaya-upgrade"
  command -v kaya-upgrade >/dev/null || echo "If sudo cannot find it, use: sudo $COMMAND"
  exit 0
fi

for file in "$COMMAND" "$CONFIG"; do
  [ -e "$file" ] || die "$file is missing. Follow the one-time setup in Kaya's upgrade guide."
  [[ ! -L "$file" && "$(stat -c '%u %A' "$file")" =~ ^0\ -....-..-. ]] ||
    die "$file does not belong to root, or other users can change it. Follow the one-time setup in Kaya's upgrade guide."
done
folder="$(sed -n 's/^APP_DIR=//p' "$CONFIG" | head -n 1)"
[[ "$folder" == /* && -f "$folder/docker-compose.yml" ]] ||
  die "Kaya is not in '$folder' any more. Run: sudo kaya-upgrade --setup NEW_FOLDER."

# The installation itself says whether it is stable or DEV, so that is never out of date.
branch=main; chosen=false; check=false
for argument; do
  case "$argument" in
    --dev) branch=dev; chosen=true ;;
    --commit | v*) chosen=true ;;
    --check) check=true ;;
  esac
done
if ! "$chosen" && [ "$(sed -n 's/^KAYA_VERSION=//p' "$folder/.env" 2>/dev/null | head -n 1)" = dev ]; then
  echo "This is a DEV installation, so it stays on DEV builds."
  branch=dev; set -- --dev "$@"
fi

echo "  WAIT  Getting Kaya's newest upgrade script..."
tmp_dir="$(mktemp -d)"
while sleep 15 >/dev/null 2>&1 && kill -0 $$ 2>/dev/null; do
  echo "  WAIT  Still working after ${SECONDS}s: Getting Kaya's newest upgrade script"
done </dev/null &
ticker=$!
finish() { kill "$ticker" 2>/dev/null || true; rm -rf "$tmp_dir"; }
trap finish EXIT
trap 'exit 130' INT TERM
fetch() { curl --connect-timeout 10 --max-time 60 --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'User-Agent: Kaya-upgrader' "$@"; }
# GitHub's record holds the Git ID of every file, a hash of its contents. This is not a
# signature: it trusts GitHub, HTTPS and the Kaya repository.
record="$(fetch "$API/git/trees/$branch")" || die "Could not reach GitHub."
download() {
  local id file="$tmp_dir/$1"
  id="$(python3 -c 'import json, sys; print(*[f["sha"] for f in json.load(sys.stdin)["tree"] if f["path"] == sys.argv[1]])' "$1" <<<"$record" 2>/dev/null)" ||
    die "Could not read GitHub's record of Kaya's files. Try again."
  [[ "$id" =~ ^[0-9a-f]{40}$ ]] || die "The published version of Kaya does not support this command yet."
  fetch -H 'Accept: application/vnd.github.raw+json' "$API/git/blobs/$id" -o "$file" || die "Could not download $1."
  [ "$({ printf 'blob %s\0' "$(wc -c < "$file")"; cat "$file"; } | sha1sum | cut -d ' ' -f 1)" = "$id" ] ||
    die "$1 does not match GitHub's record. Try again."
  bash -n "$file" 2>/dev/null || die "$1 is damaged."
}
download kaya-launcher.sh
download upgrade-kaya.sh
echo "  OK    Downloaded and checked (${SECONDS}s)"

# Update this command first. The version only goes up, because stable and DEV can differ.
newest="$(sed -n 's/^VERSION=//p' "$tmp_dir/kaya-launcher.sh")"
[[ "$newest" =~ ^[0-9]{1,6}$ ]] || die "The new kaya-upgrade command is damaged."
if (( newest > VERSION )); then
  if "$check"; then
    echo "  NOTE  A newer kaya-upgrade command is available. The next upgrade installs it."
  else
    bash "$tmp_dir/kaya-launcher.sh" --setup "$folder" >/dev/null || die "Could not update the kaya-upgrade command."
    echo "  OK    Updated the kaya-upgrade command. Starting again with it."
    finish
    exec "$COMMAND" "$@"
  fi
fi

script="$(cat "$tmp_dir/upgrade-kaya.sh")"
finish
export APP_DIR="$folder"
exec bash -c "$script" upgrade-kaya.sh "$@"
exit 0
}
