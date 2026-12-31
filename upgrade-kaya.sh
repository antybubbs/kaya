#!/usr/bin/env bash
# Upgrades Kaya in place. Run it again to finish an interrupted upgrade.
#   upgrade-kaya.sh                     newest stable release
#   upgrade-kaya.sh vX.Y.Z              one stable release
#   upgrade-kaya.sh --dev               newest published DEV build, for testing only
#   upgrade-kaya.sh --dev --commit SHA  one DEV build
#   Add --check to see what would happen without changing anything.
# Whichever copy you start, the target version's own script does the upgrade.
#
# Bash reads everything between the outer braces before it runs any of it. So an
# incomplete download never runs, and replacing this file cannot affect a running upgrade.
{
set -Eeuo pipefail

APP_DIR="${APP_DIR:-/opt/kaya}"
REPOSITORY="${KAYA_REPOSITORY:-antybubbs/kaya}"
TARGET_VERSION="${KAYA_VERSION:-}"
channel=stable; check=false; commit=""; target_image=""

die() { echo "Kaya upgrade failed: $*" >&2; exit 1; }
version_number() { printf '%s\n' "$1" | sed 's/^v//' | awk -F. '{ printf "%d%06d%06d\n", $1, $2, $3 }'; }
# Progress messages. Plain lines, so that they also read well in a log file.
stage=""; number=0; doing=""; ticker=""; started=0
elapsed() { printf '%dm %02ds' $(($1 / 60)) $(($1 % 60)); }
step() { number=$((number + 1)); stage="step $number of 5 ($1)"; printf '\n[%d/5] %s\n' "$number" "$1"; }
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
    printf '\n%s  Kaya upgrade, in %s, after %s.\n' "$result" "$stage" "$(elapsed $SECONDS)" >&2
    [ "$number" -ge 4 ] || echo "Your Kaya installation was not changed." >&2
  fi
}
trap finish EXIT
trap 'exit 130' INT TERM
while [ $# -gt 0 ]; do
  case "$1" in
    --dev) channel=dev ;;
    --check) check=true ;;
    --commit) chosen="${KAYA_UPGRADE_CHOSEN-true}"; commit="${2:-}"; [[ "$commit" =~ ^[0-9a-f]{12,40}$ ]] || die "--commit needs at least the first 12 characters of the commit."; shift ;;
    v*) TARGET_VERSION="${TARGET_VERSION:-$1}"; explicit=true ;;
    *) die "Unknown option $1. Use vX.Y.Z, --dev, --commit SHA or --check." ;;
  esac
  shift
done
[[ -z "$commit" || "$channel" == dev ]] || die "Use --commit together with --dev."
[[ "$channel" == stable || -z "${explicit:-}" ]] || die "Choose either --dev or a stable release."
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
  [[ ! -L "$file" && ( ! -e "$file" || -f "$file" ) ]] || die "Expected regular managed files. Review legacy or custom deployment manually."
done
[[ -z "${COMPOSE_FILE:-}" ]] || die "Review custom COMPOSE_FILE manually."
unset KAYA_VERSION
if ! "$check" && command -v flock >/dev/null; then
  exec 9<"$APP_DIR"
  flock -n 9 || die "Another upgrade is running."
fi
if [ -n "${KAYA_UPGRADE_SCRIPT:-}" ]; then
  step "Check this installation"
else
  stage="the preparation"; printf '\nPreparing the upgrade\n'
fi
busy "Checking your settings and finding the target version"
docker compose config --quiet || die "The current settings are not valid. Nothing was changed."
container="$(docker compose ps -aq kaya)"
[ -n "$container" ] || die "No Kaya container found in $APP_DIR."
label() { docker inspect -f "{{index .Config.Labels \"$1\"}}" "$container"; }
project="$(label com.docker.compose.project)"
current=""; [ ! -f .env ] || current="$(sed -n 's/^KAYA_VERSION=//p' .env | head -n 1)"
fetch() { curl --connect-timeout 10 --max-time 60 --fail --silent --show-error --location --proto '=https' --tlsv1.2 -H 'User-Agent: Kaya-upgrader' "$@"; }
api="https://api.github.com/repos/$REPOSITORY"
release_commit() { fetch -H 'Accept: application/vnd.github.sha' "$api/commits/tags/$1"; }
if [[ ! "$current" =~ ^(dev|v[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  # A setting such as "latest" does not say what is installed. The image of the running
  # container does. A release must also have been built from the commit of its own tag.
  unknown="Could not establish which Kaya version is installed, because KAYA_VERSION in .env is '${current:-not set}'"
  advice="Set KAYA_VERSION in .env to the exact version that About Kaya shows, for example v0.40.1, then run this again."
  read -r state image_id <<<"$(docker inspect -f '{{.State.Status}} {{.Image}}' "$container")"
  [ "$state" == running ] || die "$unknown and Kaya is not running. Start Kaya, then run this again."
  read -r current revision <<<"$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image_id")"
  [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || die "$unknown and its image does not say. $advice"
  if [[ "$current" == dev ]]; then
    current="dev-${revision:0:12}"
  elif [[ "$current" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    built="$(release_commit "$current")" || die "Could not check the installed version with GitHub. Try again."
    [ "$built" == "$revision" ] || die "$unknown and its image was not built from release $current. $advice"
  else
    die "$unknown and its image is not a release or DEV build. $advice"
  fi
fi
installed=stable; [[ "$current" != dev* ]] || installed=dev
if [[ "$installed" == dev && "$channel" == stable && -z "$TARGET_VERSION" ]]; then
  die "This is a DEV installation. Use --dev, or name the stable release to move to."
fi
if [[ "$channel" == dev ]]; then
  # Only a published image can be chosen. The registry says which commit it was
  # built from, so an unfinished or failed build is never selected.
  build="$(python3 - "$commit" "$(docker version -f '{{.Server.Arch}}')" <<'PY'
import json
import re
import sys
import urllib.error
import urllib.request

commit, arch = sys.argv[1:]
image, api = "antybubbs/kaya", "https://ghcr.io/"
kinds = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json"


def get(path, headers):
    request = urllib.request.Request(api + path, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as reply:
        return reply.headers.get("Docker-Content-Digest"), json.load(reply)


try:
    _, reply = get(f"token?scope=repository:{image}:pull", {})
    headers = {"Authorization": "Bearer " + reply["token"], "Accept": kinds}
    tag = "dev-" + commit[:12] if commit else "dev"
    digest, index = get(f"v2/{image}/manifests/{tag}", headers)
    found = [m for m in index["manifests"] if m["platform"]["architecture"] == arch]
    if not found:
        raise SystemExit(f"Kaya upgrade failed: this DEV build has no {arch} image.")
    _, manifest = get(f"v2/{image}/manifests/{found[0]['digest']}", headers)
    _, config = get(f"v2/{image}/blobs/{manifest['config']['digest']}", headers)
    revision = config["config"]["Labels"]["org.opencontainers.image.revision"]
    pinned, _ = get(f"v2/{image}/manifests/dev-{revision[:12]}", headers)
except urllib.error.HTTPError as error:
    if error.code == 404:
        raise SystemExit("Kaya upgrade failed: no image is published for this DEV build.")
    raise SystemExit("Kaya upgrade failed: the image registry refused the request.")
except (OSError, KeyError, ValueError):
    raise SystemExit("Kaya upgrade failed: could not read the image registry.")
if (
    not re.fullmatch(r"[0-9a-f]{40}", revision)
    or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or "")
    or not revision.startswith(commit)
    or pinned != digest
):
    raise SystemExit("Kaya upgrade failed: the DEV image does not match its commit.")
print(revision, f"ghcr.io/{image}:dev-{revision[:12]}@{digest}")
PY
)"
  read -r commit target_image <<<"$build"
  TARGET_VERSION=dev; source_ref="$commit"
  target_name="DEV build ${commit:0:12}"
else
  if [ -z "$TARGET_VERSION" ]; then
    TARGET_VERSION="$(fetch -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$REPOSITORY/releases/latest" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name", ""))')"
  fi
  [[ "$TARGET_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Target must be an exact stable release tag."
  target_name="$TARGET_VERSION"
fi
current_name="$(label org.opencontainers.image.version)"
[[ "$current_name" != dev ]] || current_name="DEV build $(label org.opencontainers.image.revision | cut -c1-12)"
if [[ "$installed$channel" == stablestable ]] && [ "$(version_number "$TARGET_VERSION")" -lt "$(version_number "$current")" ]; then
  die "Refusing to downgrade Kaya from $current to $TARGET_VERSION. Restore a compatible database backup before any rollback."
fi

tmp_dir="$(mktemp -d)"
if [[ "$channel" == stable ]]; then
  # The commit that the release tag names. Everything must come from this commit.
  source_ref="$(release_commit "$TARGET_VERSION")" || die "Could not find release $TARGET_VERSION. Nothing was changed."
fi
[[ "$source_ref" =~ ^[0-9a-f]{40}$ ]] || die "Could not identify the commit of $target_name. Nothing was changed."
# Git's own ID for every file in that commit. A download with other contents is refused.
# This is not a signature: it trusts GitHub, HTTPS and the Kaya repository.
record="$(fetch "$api/git/trees/$source_ref")" || die "Could not get GitHub's record of the files for $target_name. Nothing was changed."
download() {
  fetch "https://raw.githubusercontent.com/$REPOSITORY/$source_ref/$1" -o "$tmp_dir/$1" || die "Could not download $1 for $target_name. Nothing was changed."
  python3 -c '
import hashlib, json, sys
data = open(sys.argv[1] + "/" + sys.argv[2], "rb").read()
wanted = [f["sha"] for f in json.load(sys.stdin)["tree"] if f["path"] == sys.argv[2]]
sys.exit(wanted != [hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()])
' "$tmp_dir" "$1" <<<"$record" 2>/dev/null || die "$1 does not match GitHub's record for $target_name. Nothing was changed. Try again."
}
# Every version is installed by its own script, so that the script, the Compose files
# and the image always belong together. There is no fallback to this copy.
if [ -z "${KAYA_UPGRADE_SCRIPT:-}" ]; then
  download upgrade-kaya.sh
  script="$(cat "$tmp_dir/upgrade-kaya.sh")"
  [[ "$script" == '#!/usr/bin/env bash'* ]] && bash -n "$tmp_dir/upgrade-kaya.sh" 2>/dev/null ||
    die "The upgrade script for $target_name is incomplete or damaged. Nothing was changed. Try again."
  # Older scripts would ignore --check and upgrade straight away.
  [[ "$script" == *"--check) check=true"* ]] ||
    die "$target_name is too old for this upgrade procedure. Nothing was changed. Choose v0.41.0 or later."
  arguments=("$TARGET_VERSION")
  [ "$channel" == stable ] || arguments=(--dev --commit "$commit")
  ! "$check" || arguments+=(--check)
  ok "Using the upgrade script of $target_name"
  rm -rf "$tmp_dir"
  export APP_DIR KAYA_UPGRADE_SCRIPT="$source_ref" KAYA_UPGRADE_CHOSEN="${chosen:-}"
  exec bash -c "$script" upgrade-kaya.sh "${arguments[@]}"
fi
[ "$KAYA_UPGRADE_SCRIPT" == "$source_ref" ] || die "This script does not belong to $target_name. Nothing was changed."
backup_dir="$APP_DIR/.kaya-upgrade-backup-$(date -u +%Y%m%dT%H%M%SZ)-$$"
for file in docker-compose.yml docker-compose.upgrade.yml; do
  download "$file"
done
ok
echo "Installed: ${current_name:-$current}"
echo "Target:    $target_name"
busy "Comparing your Compose settings with the target version"

# An unedited official Compose file is replaced by the new one. An edited file is
# kept, and only Kaya's own image defaults in it change. Downloads are never run.
python3 - "$tmp_dir" "$TARGET_VERSION" "$target_image" "$current" "$project" <<'PY'
import errno
import hashlib
import json
import re
import socket
import subprocess
import sys
from pathlib import Path

tmp, target, target_image, current, project = Path(sys.argv[1]), *sys.argv[2:]
# Every official docker-compose.yml since v0.28.0, without its image versions.
# Add the new value when that file changes. A test checks this.
OFFICIAL = {
    "7b922f35e9f52f28",  # v0.28.0
    "8878f4ae73e576d9",  # v0.28.2
    "2d1aefd04549d713",  # v0.30.0 to v0.40.0
    "34826d2281bedd00",  # DEV
    "bdfd38421108ce2f",  # DEV
    "be9df70749732e57",  # v0.40.1
    "babb0d8f020a91ee",  # v0.41.0
}
KAYA_SERVICES = ("kaya", "flow-collector", "secure-send-gateway")
DEV_IMAGE = r"ghcr\.io/antybubbs/kaya:dev(-[0-9a-f]{12})?(@sha256:[0-9a-f]{64})?"


def stop(reason):
    raise SystemExit("Kaya upgrade stopped: " + reason)


def read(path):
    return path.read_bytes().decode("utf-8")


def official(text):
    text = text.replace("\r\n", "\n")
    for name in ("KAYA_POSTGRES_IMAGE:-postgres:16", "KAYA_GUACD_IMAGE:-guacamole/guacd"):
        text = re.sub(r"(\$\{" + name + r")[.:][\d.]+\}", r"\1}", text)
    return hashlib.sha256(text.encode()).hexdigest()[:16] in OFFICIAL


def setting(text, key):
    found = re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?" + key + r"[ \t]*=(.*)$", text)
    if len(found) > 1:
        stop("Expected at most one " + key + " in .env.")
    return found[0].strip() if found else None


def put(text, key, value):
    if setting(text, key) is None:
        return text + ("" if not text or text.endswith("\n") else "\n") + f"{key}={value}\n"
    line = r"(?m)^[ \t]*(?:export[ \t]+)?" + key + r"[ \t]*=[^\r\n]*"
    return re.sub(line, lambda _: f"{key}={value}", text)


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
managed_file = official(local)
in_use = subprocess.run(
    ["docker", "ps", "--filter", "label=com.docker.compose.service=flow-collector"]
    + ["--filter", "label=com.docker.compose.project=" + project]
    + ["--format", "{{.ID}}"],
    capture_output=True,
    text=True,
).stdout.strip()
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
env = rollback_env = read(Path(".env")) if Path(".env").exists() else ""
if setting(env, "COMPOSE_FILE") is not None:
    stop("Custom Compose file selection requires manual review.")
own_image = (setting(env, "KAYA_IMAGE") or "").strip("\"'")
if target_image and own_image and not re.fullmatch(DEV_IMAGE, own_image):
    stop("KAYA_IMAGE in .env is your own image. Remove that line to use DEV builds.")
env = put(env, "KAYA_VERSION", target)
if target_image:
    env = put(env, "KAYA_IMAGE", target_image)
elif re.fullmatch(DEV_IMAGE, own_image):
    env = re.sub(r"(?m)^[ \t]*(?:export[ \t]+)?KAYA_IMAGE[ \t]*=.*(?:\n|$)", "", env)
# Up to v0.40.0 the Flow Collector was behind a profile, so a plain "docker compose
# up" left it on the old image. Keep a collector that is in use, and keep it current.
profile = in_use and re.search(r"(?m)^    profiles:.*flow-collector", local)
# "latest" would start the newer version on the older database.
if setting(rollback_env, "KAYA_VERSION") != current:
    rollback_env = put(rollback_env, "KAYA_VERSION", current)
if profile:
    names = (setting(env, "COMPOSE_PROFILES") or "").split(",")
    names = ",".join([n for n in names if n and n != "flow-collector"] + ["flow-collector"])
    rollback_env = put(rollback_env, "COMPOSE_PROFILES", names)
    if not managed_file:
        env = put(env, "COMPOSE_PROFILES", names)
    elif setting(env, "KAYA_FLOW_COLLECTOR_ENABLED") is None:
        env = put(env, "KAYA_FLOW_COLLECTOR_ENABLED", "true")
(tmp / "rollback.env").write_bytes(rollback_env.encode())
if managed_file:
    local = release
(tmp / "candidate.yml").write_bytes(local.encode())
(tmp / "candidate.env").write_bytes(env.encode())


# Resolve overrides without printing or saving expanded configuration.
def config(*args):
    result = subprocess.run(
        ["docker", "compose", "--profile", "*", *args, "config", "--format", "json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode:
        stop("Compose validation failed.")
    return json.loads(result.stdout)


OVERRIDE = "docker-compose.override.yml"


if any(
    Path(name).exists()
    for name in (
        "compose.yml",
        "compose.yaml",
        "docker-compose.yaml",
        "docker-compose.override.yaml",
        "compose.override.yml",
        "compose.override.yaml",
    )
):
    stop("Review additional Compose files manually.")
new = ["--project-directory", str(Path.cwd()), "--env-file", str(tmp / "candidate.env")]
extra = ["-f", OVERRIDE] if Path(OVERRIDE).exists() else []
before = config()["services"]
after = config(*new, "-f", str(tmp / "candidate.yml"), *extra)["services"]


# An edited file is kept, so it must already have everything that Kaya's file has.
# Additions, ports, folders and settings meant for .env may differ.
def compare(kaya, yours, path):
    for key, want in kaya.items():
        where, have = path + key, yours.get(key)
        if key in ("image", "build", "container_name", "restart"):
            continue
        if key not in yours:
            missing.append(where)
        elif isinstance(want, dict) and isinstance(have, dict):
            compare(want, have, where + ".")
        elif isinstance(want, list) and key not in ("command", "entrypoint", "test"):
            names = [
                {str(i["target"] if isinstance(i, dict) else i).split(":")[0] for i in items}
                for items in (want, have or [])
            ]
            missing.extend(where + " " + name for name in sorted(names[0] - names[1]))
        elif want is not None and want != have and path.startswith("services."):
            if not re.search(r"(?m)^      " + re.escape(key) + r": \$\{", release):
                missing.append(where)


if not managed_file:
    missing = []
    kaya_file = config(*new, "-f", str(tmp / compose))
    your_file = config(*new, "-f", str(tmp / "candidate.yml"))
    for part in ("services", "networks", "volumes"):
        compare(kaya_file.get(part, {}), your_file.get(part, {}), part + ".")
    if missing:
        stop(
            "your docker-compose.yml has your own changes, and these parts are"
            " missing or differ from what "
            + target
            + " needs:\n  "
            + "\n  ".join(missing)
            + "\nNothing was changed. Follow 'If you changed docker-compose.yml itself'"
            " in docs/deployment.md, then run this again."
        )
if "kaya" not in after or "postgres" not in after:
    stop("Unexpected services or override files.")
if not managed_file and set(before) != set(after):
    stop("Unexpected services or override files.")
for name, service in after.items():
    new_image = service.get("image")
    old_image = before.get(name, {}).get("image", new_image)
    if not managed_file and {**before[name], "image": 0} != {**service, "image": 0}:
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
        if target_image:
            if new_image != target_image:
                stop("KAYA_IMAGE is set outside .env. Remove it to use DEV builds.")
        elif new_image != "ghcr.io/antybubbs/kaya:" + target:
            if new_image.startswith("ghcr.io/antybubbs/kaya:") and "@" not in new_image:
                stop(
                    name
                    + " is fixed to another Kaya version, so it would not be upgraded."
                    " Nothing was changed. Remove that version from KAYA_IMAGE or"
                    " docker-compose.yml."
                )
            print(
                "Preserving administrator image for "
                + name
                + "; differs from Kaya "
                + target
            )
    elif old_image != new_image:
        stop("Unexpected custom image change.")
# The newer file always starts the collector, so its port must be free.
for port in after.get("flow-collector", {}).get("ports", []) if not in_use else []:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((port.get("host_ip", ""), int(port["published"])))
        except OSError as error:
            if error.errno == errno.EADDRINUSE and "flow-collector" not in before:
                stop(
                    "UDP port " + port["published"] + " is in use. Set another"
                    " KAYA_FLOW_COLLECTOR_PORT in .env."
                )
if len({after[n]["image"] for n in KAYA_SERVICES if n in after}) > 1:
    stop("Kaya's services would run different images. Nothing was changed.")
(tmp / "images").write_text(
    "".join(f"{n} {after[n]['image']}\n" for n in KAYA_SERVICES if n in after)
)
if managed_file:
    print("Compose:   Kaya's own file, kept in step with the target version")
    (tmp / "managed").touch()
else:
    print(
        "Compose:   your docker-compose.yml has your own changes, so it is kept. Only"
        " the image versions change. See 'Custom settings' in docs/deployment.md."
    )
PY

ok
target_pg="$(cat "$tmp_dir/postgres")"
running="$(docker compose exec -T postgres psql -U kaya -d kaya -Atqc 'SHOW server_version_num')" || die "Cannot verify running database."
[[ "$running" =~ ^16[0-9]{4}$ ]] || die "Only running PostgreSQL 16 is supported."
patch="${target_pg##*.}"
(( 10#$patch >= running - 160000 )) || die "Refusing PostgreSQL downgrade."
kaya_image="$(awk '$1 == "kaya" { print $2 }' "$tmp_dir/images")"
# Prints each running Kaya container that does not use the expected image.
outdated() {
  docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Label "com.docker.compose.service"}} {{.ID}}' |
    while read -r service id; do
      case "$service" in kaya | flow-collector | secure-send-gateway)
        grep -qxF "$service $(docker inspect -f '{{.Config.Image}}' "$id")" "$tmp_dir/images" || echo "$service" ;;
      esac
    done
}
# Prints each service that should run but does not, and Kaya itself if it is unhealthy.
stopped() {
  docker compose config --services | grep -vx postgres-secret-init | grep -vxFf <(docker compose ps --services --status running)
  docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=kaya --filter health=unhealthy
}
if cmp -s docker-compose.yml "$tmp_dir/candidate.yml" && cmp -s .env "$tmp_dir/candidate.env" && (( 10#$patch == running - 160000 )) && [ -z "$(outdated)$(stopped)" ]; then
  echo "Kaya release and managed defaults already match."
  exit 0
fi
if "$check"; then
  echo "Run this again without --check to bring Kaya up to date. Nothing was changed."
  exit 0
fi
if [[ "$installed" != "$channel" ]]; then
  echo "This moves Kaya from $installed to $channel. Going back may need the database backup."
  echo "Type $channel to continue:"
  { read -r answer </dev/tty; } 2>/dev/null || die "Changing between stable and DEV must be confirmed in a terminal."
  [[ "$answer" == "$channel" ]] || die "Not confirmed. Nothing was changed."
fi
# Room for the new images, and for a database dump beside the installation.
# Prints nothing where the folder is not visible, for example with Docker Desktop.
free_kb() { { df -Pk "$1" 2>/dev/null || true; } | awk 'NR == 2 { print $4 }'; }
free="$(free_kb "$(docker info -f '{{.DockerRootDir}}')")"
[ -z "$free" ] || (( free > 2500000 )) || die "At least 2.5 GB of free disk space is needed for the new images."
size="$(docker compose exec -T postgres psql -U kaya -d kaya -Atqc "SELECT pg_database_size('kaya') / 1024")"
free="$(free_kb .)"
[ -z "$free" ] || (( free > size )) || die "Not enough free disk space for the database backup."

# Download everything while the old version keeps running.
step "Download the new images"
echo "Kaya keeps running for now. You can stop safely with Ctrl+C until step 4."
busy "Downloading. This can take several minutes on a slow connection" docker
# Docker draws live progress in a terminal. Keep its many lines out of a log file.
[ -t 2 ] || export COMPOSE_PROGRESS=quiet
new=(docker compose --project-directory "$APP_DIR" --env-file "$tmp_dir/candidate.env" -f "$tmp_dir/candidate.yml")
[ ! -f docker-compose.override.yml ] || new+=(-f docker-compose.override.yml)
"${new[@]}" pull || die "Download failed. Nothing was changed."
ok "Downloaded"
export COMPOSE_PROGRESS=quiet
# A DEV image was matched to its commit when it was chosen. Check a release image here.
if [[ "$kaya_image" == "ghcr.io/antybubbs/kaya:$TARGET_VERSION" ]]; then
  [[ "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$kaya_image")" == "$source_ref" ]] ||
    die "The image for $target_name was not built from that release's commit. Nothing was changed."
fi
busy "Checking that the new version can use your database"
if [[ "$installed$channel" == devdev && -z "${chosen:-}" ]]; then
  created() { docker image inspect -f '{{.Created}}' "$1"; }
  [[ ! "$(created "$kaya_image")" < "$(created "$(docker inspect -f '{{.Image}}' "$container")")" ]] || die "The published DEV build is older than the installed one."
fi
revision="$(docker compose exec -T postgres psql -U kaya -d kaya -Atqc 'SELECT version_num FROM alembic_version')"
[[ "$revision" =~ ^[A-Za-z0-9_]+$ ]] || die "Cannot read the database schema version."
docker run --rm --network none --entrypoint grep "$kaya_image" -rqE "^revision[^=]*= *[\"']${revision}[\"']" migrations/versions ||
  die "$target_name is older than this database and cannot use it. Nothing was changed."

ok
step "Back up"
busy "Backing up the database, about $((size / 1024 + 1)) MB. Large databases can take several minutes"
# The host umask does not reach the container. Set it there, before anything is
# created, and use a new directory so an existing open one never exposes the dump.
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_name="kaya-upgrade-$stamp-$$/kaya-application-upgrade-$stamp.dump"
if ! docker compose exec -T postgres sh -eu -c "umask 077; cd /var/backups/kaya-postgres; mkdir ${backup_name%/*}; pg_dump -U kaya -d kaya --format=custom --no-owner --file=$backup_name; pg_restore --list $backup_name >/dev/null"; then
  die "Verified PostgreSQL backup failed; no deployment files or containers were changed."
fi
ok "Database backed up and verified"
dump_dir="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/backups/kaya-postgres"}}{{.Source}}{{end}}{{end}}' "$(docker compose ps -q postgres)")" || dump_dir=""
# The fresh verified dump is in the postgres container. The running
# application may not mount that directory. Verify connectivity and schema
# with its existing read-only verification command after the dump succeeds.
if (( 10#$patch != running - 160000 )); then
  busy "Checking the database before the PostgreSQL update"
  verify() {
  docker compose exec -T --user kaya kaya python -c '
from dotenv import dotenv_values
import os
values = dotenv_values("/app/data/.runtime.env", interpolate=False)
for name in ("SECRET_KEY", "ENCRYPTION_KEY"):
    if values.get(name):
        os.environ[name] = values[name]
from scripts.kaya_postgres_upgrade import main
raise SystemExit(main())
' verify --target-image "$target_pg" >/dev/null 2>&1
  }
  verify || die "PostgreSQL preflight failed. Check schema and database connectivity (docs/postgresql-patch-upgrade.md)."
  ok
fi

busy "Backing up your settings and keys"
mkdir "$backup_dir"
cp docker-compose.yml "$backup_dir/"
[ ! -f docker-compose.upgrade.yml ] || cp docker-compose.upgrade.yml "$backup_dir/"
[ ! -f docker-compose.override.yml ] || cp docker-compose.override.yml "$backup_dir/"
cp "$tmp_dir/rollback.env" "$backup_dir/.env"
if ! docker compose cp kaya:/app/data/.runtime.env "$backup_dir/runtime.env" ||
  ! docker compose cp postgres:/run/kaya-secrets/postgres_password "$backup_dir/postgres_password"; then
  die "Could not back up Kaya's encryption key and database password. Nothing was changed."
fi
docker compose images > "$backup_dir/images.txt"
ok

# The files change only now, just before the containers do.
step "Update and restart Kaya"
echo "Please wait and do not interrupt this step. Kaya is unavailable while it restarts."
trap '' INT TERM
cp "$tmp_dir/candidate.yml" docker-compose.yml
[ ! -f "$tmp_dir/managed" ] || cp "$tmp_dir/docker-compose.upgrade.yml" .
cp "$tmp_dir/candidate.env" .env
trap 'echo "Interrupted. Run the same command again to finish the upgrade." >&2; exit 130' INT TERM
# guacd reports its health only every five minutes, so do not wait for it.
busy "Restarting, and waiting until Kaya is healthy. A database update can take several minutes"
services="$(docker compose config --services | grep -vxE 'guacd|postgres-secret-init')"
# shellcheck disable=SC2086
if ! docker compose up -d || ! docker compose up -d --wait $services; then
  echo "Upgrade did not complete. Existing data and secrets were preserved." >&2
  echo "Check 'docker compose logs kaya', then run the same command again." >&2
  echo "Recovery: to go back, follow 'Roll back or recover' in docs/deployment.md with $backup_dir. Do not start the older version before that." >&2
  exit 1
fi
ok "Kaya is healthy"
step "Check the result"
busy "Checking the running versions"
left="$(outdated)"
[ -z "$left" ] || die "Still on another image: $left. Recovery files: $backup_dir"
observed="$(docker compose exec -T postgres psql -U kaya -d kaya -Atqc 'SHOW server_version_num')" || die "Verify PostgreSQL manually. Recovery files: $backup_dir"
[[ "$observed" =~ ^16[0-9]{4}$ ]] && (( observed == 160000 + 10#$patch )) || die "Unexpected PostgreSQL version. Recovery files: $backup_dir"
ok
printf '\nDONE\n'
if [[ "$channel" == stable && "$kaya_image" != "ghcr.io/antybubbs/kaya:$TARGET_VERSION" ]]; then
  echo "Settings updated for $target_name. Kaya runs the image you chose, $kaya_image, so its version is up to you."
else
  echo "Kaya upgraded from ${current_name:-$current} to $target_name."
fi
echo "  Time taken:         $(elapsed $SECONDS)"
echo "  Database backup:    ${dump_dir:-your PostgreSQL backup folder}/$backup_name"
echo "  Settings and keys:  $backup_dir"
echo "  Not in the backup:  uploads and recordings"
echo "Next, check System Settings > About Kaya."
exit 0
}
