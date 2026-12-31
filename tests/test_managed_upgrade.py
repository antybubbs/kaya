"""Exercise the single-file upgrade helper using only disposable deployment files."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def deployment(tmp_path):
    compose = (
        (ROOT / "docker-compose.yml")
        .read_text()
        .replace("16.16", "16.14")
        .replace("8080}:8080", "19090}:8080")
        .replace("./uploads", "./synthetic-files")
    )
    (tmp_path / "docker-compose.yml").write_text(compose)
    (tmp_path / "docker-compose.upgrade.yml").write_text("# custom overlay\n")
    (tmp_path / ".env").write_text("KAYA_VERSION=v1.0.0\n# synthetic\nCUSTOM=retain\n")
    return compose


SCRIPT = (ROOT / "upgrade-kaya.sh").read_text(encoding="utf-8")
PLAN = SCRIPT.split("<<'PY'\n")[2].split("\nPY\n")[0]
DEV = "ghcr.io/antybubbs/kaya:dev-" + "a" * 12 + "@sha256:" + "b" * 64
# Stands in for GitHub, with the files in $SOURCE. $FAULT replaces one kind of answer.
CURL = r"""
trap 'status=$?; test $status = 0 || echo "curl: ($status)" >&2' EXIT
url=""; out=/dev/stdout; last=""
for word in "$@"; do
  case "$word" in https:*) url="$word";; esac
  test "$last" != -o || out="$word"
  last="$word"
done
test -z "${CALLS:-}" || echo "$url" >> "$CALLS"
id() { { printf 'blob %s\0' "$(wc -c < "$1")"; cat "$1"; } | sha1sum | cut -c1-40; }
file="$SOURCE/$(basename "$url")"
case "$url" in
  */releases/latest) kind=latest;;
  */commits/tags/*) kind=commit;;
  */git/trees/*) kind=record;;
  */git/blobs/*)
    kind=file
    for f in "$SOURCE"/*.sh; do test "$(id "$f")" != "$(basename "$url")" || file="$f"; done;;
  *) kind=file;;
esac
case "${FAULT:-}" in "$kind "*) eval "${FAULT#* }";; esac
case "$url" in
  */releases/latest) echo '{"tag_name": "v1.2.0"}';;
  */commits/tags/*) printf %s "$(basename "$url")" | sha1sum | cut -c1-40;;
  */git/trees/*)
    rows=""
    for f in "$SOURCE"/*.yml "$SOURCE"/*.sh; do
      test ! -f "$f" || rows="$rows, {\"path\": \"$(basename "$f")\", \"sha\": \"$(id "$f")\"}"
    done
    echo "{\"tree\": [${rows#, }]}";;
  *) cp "$file" "$out";;
esac
"""


def commit_of(tag):
    return hashlib.sha1(tag.encode()).hexdigest()


# Each stops before anything downloaded can run.
CHANGED = 'sed "s/^set -.*/&; true/; s/TARGET/CHANGED/" "$file" > "$out"; exit 0'
FAULTS = {
    "file not found": "file exit 22",
    "file interrupted": 'file head -c 20 "$file" > "$out"; exit 18',
    "file cut short without an error": 'file head -c 20 "$file" > "$out"; exit 0',
    "file missing its last line": 'file head -n -1 "$file" > "$out"; exit 0',
    "file empty": 'file : > "$out"; exit 0',
    "file replaced by a sign-in page": 'file echo "<html>Sign in</html>" > "$out"; exit 0',
    "file changed, with valid syntax": "file " + CHANGED,
    "record not available": "record exit 22",
    "record interrupted": """record printf '{"tree": [{"pa'; exit 18""",
    "record cut short without an error": """record printf '{"sha": "ab'; exit 0""",
    "record empty": "record exit 0",
    "record without the file": """record echo '{"tree": []}'; exit 0""",
}
needs_compose = pytest.mark.skipif(
    not shutil.which("docker")
    or subprocess.run(["docker", "compose", "version"], capture_output=True).returncode,
    reason="Requires Docker Compose CLI only",
)


def legacy(compose):
    """The current file, changed back to the v0.40.0 way of starting the collector."""
    return compose.replace(
        "  flow-collector:\n",
        "  flow-collector:\n    container_name: kaya-flow-collector\n"
        '    profiles: ["flow-collector"]\n',
    ).replace("${KAYA_FLOW_COLLECTOR_ENABLED:-false}", '"true"')


def plan(folder, monkeypatch, compose, env, image="", in_use=False, known=True):
    """Run the script's planning step with real Compose and a stand-in `docker ps`."""
    for name in list(os.environ):
        if name.startswith(("COMPOSE_", "KAYA_")):
            monkeypatch.delenv(name)
    stage = folder / "stage"
    stage.mkdir(exist_ok=True)
    shutil.copy(ROOT / "docker-compose.yml", stage)
    (folder / "docker-compose.yml").write_text(compose)
    if env is not None:
        (folder / ".env").write_text(env)
    code = PLAN.replace('["docker", "ps",', '["echo",' if in_use else '["true",')
    if known:
        text = compose.replace("16.14}", "16}").replace("16.16}", "16}")
        text = text.replace("guacd:1.6.0}", "guacd}")
        value = hashlib.sha256(text.encode()).hexdigest()[:16]
        code = code.replace("OFFICIAL = {", f'OFFICIAL = {{\n    "{value}",')
    monkeypatch.chdir(folder)
    target = "dev" if image else "v1.0.1"
    result = subprocess.run(
        [sys.executable, "-", str(stage), target, image, "v1.0.0", "kaya"],
        input=code,
        text=True,
        capture_output=True,
    )

    def read(name):
        path = stage / name
        return path.read_text() if path.exists() else ""

    return result, read


def test_current_compose_file_is_known_to_the_upgrade_script():
    """Add the new value to OFFICIAL whenever docker-compose.yml changes."""
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    text = re.sub(r"(KAYA_POSTGRES_IMAGE:-postgres:16)\.\d+", r"\1", text)
    text = re.sub(r"(KAYA_GUACD_IMAGE:-guacamole/guacd):[\d.]+", r"\1", text)
    value = hashlib.sha256(text.encode()).hexdigest()[:16]
    assert f'"{value}"' in SCRIPT


@needs_compose
def test_official_legacy_file_is_replaced_and_keeps_the_collector(
    tmp_path, monkeypatch
):
    old = legacy((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    env = "KAYA_VERSION=v1.0.0\nFORWARDED_ALLOW_IPS=192.0.2.1\n# mine\n"
    result, read = plan(tmp_path, monkeypatch, old, env, in_use=True)
    assert result.returncode == 0, result.stderr
    assert read("candidate.yml") == (ROOT / "docker-compose.yml").read_text()
    assert read("candidate.env") == env.replace("1.0.0", "1.0.1") + (
        "KAYA_FLOW_COLLECTOR_ENABLED=true\n"
    )
    assert "flow-collector ghcr.io/antybubbs/kaya:v1.0.1" in read("images")
    # The old file starts the collector only with its profile.
    assert "COMPOSE_PROFILES=flow-collector" in read("rollback.env")


@needs_compose
def test_unused_legacy_collector_stays_off(tmp_path, monkeypatch):
    old = legacy((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    result, read = plan(tmp_path, monkeypatch, old, "KAYA_VERSION=v1.0.0\n")
    assert result.returncode == 0, result.stderr
    assert read("candidate.env") == "KAYA_VERSION=v1.0.1\n"


@needs_compose
@pytest.mark.parametrize("profiles", ["", "COMPOSE_PROFILES=mine\n"])
def test_edited_legacy_file_is_kept_and_its_collector_is_updated(
    tmp_path, monkeypatch, profiles
):
    old = legacy((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    old = old.replace('"${KAYA_PORT:-8080}:8080"', '"192.0.2.5:9090:8080"')
    env = "KAYA_VERSION=v1.0.0\n" + profiles
    result, read = plan(tmp_path, monkeypatch, old, env, in_use=True, known=False)
    assert result.returncode == 0, result.stderr
    assert "your own changes" in result.stdout
    assert read("candidate.yml") == old
    wanted = "mine,flow-collector" if profiles else "flow-collector"
    assert f"COMPOSE_PROFILES={wanted}\n" in read("candidate.env")


@needs_compose
@pytest.mark.parametrize(
    ("old", "new", "missing"),
    [
        ('      KAYA_GATEWAY_MODE: "true"\n', "", "KAYA_GATEWAY_MODE"),
        ("scripts.flow_collector_health", "scripts.old_health", "healthcheck.test"),
        ("      - ${KAYA_UPLOAD_DIR:-./uploads}:/app/uploads\n", "", "/app/uploads"),
        ("    read_only: true\n", "", "read_only"),
        ("  guacd:\n", "  old-guacd:\n", "Unrecognised service layout"),
        (
            "${KAYA_IMAGE:-ghcr.io/antybubbs/kaya:${KAYA_VERSION:?KAYA_VERSION must be"
            " set to a stable Kaya release tag}}",
            "ghcr.io/antybubbs/kaya:v1.0.0",
            "fixed to another Kaya version",
        ),
    ],
)
def test_edited_file_without_a_needed_change_is_refused(
    tmp_path, monkeypatch, old, new, missing
):
    current = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert old in current
    edited = current.replace(old, new)
    env = "KAYA_VERSION=v1.0.0\n"
    result, _ = plan(tmp_path, monkeypatch, edited, env, known=False)
    assert result.returncode != 0
    assert missing in result.stderr


@needs_compose
def test_edited_file_with_only_own_choices_is_accepted(tmp_path, monkeypatch):
    edited = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for old, new in {
        '"${KAYA_PORT:-8080}:8080"': '"192.0.2.5:9090:8080"',
        "- ${KAYA_UPLOAD_DIR:-./uploads}:": "- /srv/files:",
        "${KAYA_FLOW_COLLECTOR_WORKERS:-2}": '"4"',
        "/tmp:size=128m": "/tmp:size=512m",
        'mtu: "1280"': 'mtu: "1450"',
        "    container_name: kaya\n": "    container_name: kaya\n    labels:\n"
        "      my.label: mine\n    networks:\n      default:\n"
        "        aliases: [mine]\n",
    }.items():
        assert old in edited
        edited = edited.replace(old, new)
    env = "KAYA_VERSION=v1.0.0\n"
    result, read = plan(tmp_path, monkeypatch, edited, env, known=False)
    assert result.returncode == 0, result.stderr
    assert read("candidate.yml") == edited


@needs_compose
def test_missing_env_and_override_file(tmp_path, monkeypatch):
    current = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    old = current.replace(
        ":?KAYA_VERSION must be set to a stable Kaya release tag", ":-v1.0.0"
    )
    override = tmp_path / "docker-compose.override.yml"
    override.write_text("services:\n  kaya:\n    labels:\n      my.label: mine\n")
    result, read = plan(tmp_path, monkeypatch, old, None)
    assert result.returncode == 0, result.stderr
    assert read("candidate.env") == "KAYA_VERSION=v1.0.1\n"
    assert read("rollback.env") == "KAYA_VERSION=v1.0.0\n"
    override.write_text("services:\n  postgres:\n    image: postgres:17.1\n")
    assert plan(tmp_path, monkeypatch, old, None)[0].returncode != 0


@needs_compose
def test_dev_image_is_pinned_and_own_image_is_never_replaced(tmp_path, monkeypatch):
    current = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    result, read = plan(tmp_path, monkeypatch, current, "KAYA_VERSION=dev\n", DEV)
    assert result.returncode == 0, result.stderr
    assert read("candidate.env") == f"KAYA_VERSION=dev\nKAYA_IMAGE={DEV}\n"
    # Moving to a stable release removes Kaya's own DEV pin.
    result, read = plan(tmp_path, monkeypatch, current, read("candidate.env"))
    assert result.returncode == 0 and read("candidate.env") == "KAYA_VERSION=v1.0.1\n"
    own = "KAYA_VERSION=dev\nKAYA_IMAGE=registry.example/kaya:1\n"
    result, _ = plan(tmp_path, monkeypatch, current, own, DEV)
    assert result.returncode != 0 and "your own image" in result.stderr


@needs_compose
@pytest.mark.parametrize("extra", ["COMPOSE_FILE=x.yml\n", "KAYA_VERSION=v1.0.0\n"])
def test_unclear_settings_are_refused(tmp_path, monkeypatch, extra):
    current = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    env = "KAYA_VERSION=v1.0.0\n" + extra
    assert plan(tmp_path, monkeypatch, current, env)[0].returncode != 0


REGISTRY = """
import io, json, sys, urllib.error, urllib.request
state = json.loads({state!r})
class Reply(io.BytesIO):
    headers = {{}}
def urlopen(request, timeout):
    path = request.full_url.split("ghcr.io/")[1]
    if path.startswith("token"):
        return Reply(b'{{"token": "synthetic"}}')
    key = path.rsplit("/", 1)[1]
    if key not in state:
        raise urllib.error.HTTPError(path, 404, "missing", {{}}, None)
    reply = Reply(json.dumps(state[key][1]).encode())
    reply.headers = {{"Docker-Content-Digest": state[key][0]}}
    return reply
urllib.request.urlopen = urlopen
"""


@pytest.mark.parametrize(
    ("commit", "arch", "change", "error"),
    [
        ("", "amd64", None, None),
        ("a" * 40, "amd64", None, None),
        ("c" * 40, "amd64", None, "no image is published"),
        ("a" * 12 + "c" * 28, "amd64", None, "does not match"),
        ("", "arm64", None, "no arm64 image"),
        ("", "amd64", "moved", "does not match"),
    ],
)
def test_dev_build_comes_from_the_registry(commit, arch, change, error):
    digest, child, config = ("sha256:" + c * 64 for c in "bde")
    index = {"manifests": [{"digest": child, "platform": {"architecture": "amd64"}}]}
    labels = {"org.opencontainers.image.revision": "a" * 40}
    state = {
        "dev": [digest, index],
        "dev-" + "a" * 12: [child if change else digest, index],
        child: [child, {"config": {"digest": config}}],
        config: [config, {"config": {"Labels": labels}}],
    }
    code = SCRIPT.split("<<'PY'\n")[1].split("\nPY\n")[0]
    result = subprocess.run(
        [sys.executable, "-", commit, arch],
        input=REGISTRY.format(state=json.dumps(state)) + code,
        text=True,
        capture_output=True,
    )
    if error:
        assert result.returncode != 0 and error in result.stderr
    else:
        assert result.stdout.split() == ["a" * 40, DEV.replace("b" * 64, digest[7:])]


def test_installer_creates_private_backup_directory():
    script = (ROOT / "install-kaya.sh").read_text()
    create = next(line for line in script.splitlines() if "sudo mkdir -p" in line)
    assert '"$APP_DIR/postgres-backups"' in create
    assert script.index("umask 077") < script.index(create)


@pytest.mark.skipif(
    not shutil.which("docker"), reason="Requires Docker Compose CLI only"
)
def test_real_compose_resolution(tmp_path, monkeypatch):
    if subprocess.run(["docker", "compose", "version"], capture_output=True).returncode:
        pytest.skip("Compose v2 not installed")
    original = deployment(tmp_path)
    stage = tmp_path / "stage"
    stage.mkdir()
    shutil.copy(ROOT / "docker-compose.yml", stage)
    monkeypatch.chdir(tmp_path)
    for key in list(os.environ):
        if key.startswith(("COMPOSE_", "KAYA_")):
            monkeypatch.delenv(key)
    script = PLAN

    def plan():
        return subprocess.run(
            [sys.executable, "-", str(stage), "v1.0.1", "", "v1.0.0", "kaya"],
            input=script,
            text=True,
            capture_output=True,
        )

    result = plan()
    assert result.returncode == 0, result.stderr
    assert (stage / "candidate.yml").read_text() == original.replace("16.14", "16.16")
    assert (stage / "postgres").read_text() == "postgres:16.16"
    assert (
        stage / "candidate.env"
    ).read_text() == "KAYA_VERSION=v1.0.1\n# synthetic\nCUSTOM=retain\n"
    monkeypatch.setenv("KAYA_POSTGRES_IMAGE", "postgres:16.14")
    assert "Administrator pin" in plan().stdout
    assert (stage / "postgres").read_text() == "postgres:16.14"
    monkeypatch.setenv("KAYA_POSTGRES_IMAGE", "postgres:17.1")
    assert plan().returncode != 0
    assert (tmp_path / "docker-compose.yml").read_text() == original
    monkeypatch.delenv("KAYA_POSTGRES_IMAGE")
    env = tmp_path / ".env"
    env.write_text(
        env.read_text()
        + "KAYA_POSTGRES_IMAGE=postgres:16.15\nKAYA_GUACD_IMAGE=guacamole/guacd:1.5.5\n"
    )
    result = plan()
    assert result.returncode == 0 and "Administrator guacd pin" in result.stdout
    assert (stage / "postgres").read_text() == "postgres:16.15"
    assert "KAYA_POSTGRES_IMAGE=postgres:16.15" in (stage / "candidate.env").read_text()
    # v0.28.0 and v0.28.1 files ignore KAYA_VERSION and stay on latest.
    release_image = next(
        line.split("image: ")[1]
        for line in original.splitlines()
        if "image: ${KAYA_IMAGE:-" in line
    )
    for floating in ("ghcr.io/antybubbs/kaya:latest", "registry.example:5000/kaya"):
        (tmp_path / "docker-compose.yml").write_text(
            original.replace(release_image, "$" + "{KAYA_IMAGE:-" + floating + "}")
        )
        result = plan()
        assert result.returncode != 0
        assert "Manual upgrade from older layouts" in result.stderr
        assert "Nothing was changed" in result.stderr
        # An administrator's exact image is still respected.
        for exact in (":v1.0.0", "@sha256:" + "a" * 64):
            monkeypatch.setenv("KAYA_IMAGE", "registry.example:5000/kaya" + exact)
            assert plan().returncode == 0
        monkeypatch.delenv("KAYA_IMAGE")
    literal = original.replace(
        "$" + "{KAYA_POSTGRES_IMAGE:-postgres:16.14}", "postgres:16.14"
    )
    (tmp_path / "docker-compose.yml").write_text(literal)
    assert plan().returncode == 0
    assert (stage / "candidate.yml").read_text() == literal
    (stage / "docker-compose.yml").write_text(original.replace("16.14", "17.2"))
    assert plan().returncode != 0


@pytest.mark.skipif(os.name == "nt", reason="Linux deployment script")
@pytest.mark.parametrize(
    "failure",
    [
        "",
        "dump",
        "pull",
        "schema",
        "keys",
        "up",
        "major",
        "pin",
        "unsupported",
        "latest",
        "revision",
        # Not a failure: KAYA_VERSION=latest, while v0.9.0 is running.
        "moving",
    ],
)
def test_upgrade_transaction(tmp_path, failure):
    original = deployment(tmp_path)
    if failure == "moving":
        env = (tmp_path / ".env").read_text().replace("v1.0.0", "latest")
        (tmp_path / ".env").write_text(env)
    if failure == "unsupported":
        original = original.replace("postgres:16.14", "postgres:17.1")
        (tmp_path / "docker-compose.yml").write_text(original)
    for tool, script in {
        "curl": CURL,
        # The script repeats its progress message every 15 seconds. Do not wait here.
        "sleep": 'exec /bin/sleep "$(test "$1" = 15 && echo 0.1 || echo "$1")"',
        "docker": r"""
echo "$*" >> calls
case "$*" in
  *"config --format json"*)
    version=16.14
    if [[ "$*" == *candidate.yml* && "$FAIL" != pin ]]; then version=16.16; fi
    tag=v1.0.0; if [[ "$FAIL" == latest ]]; then tag=latest; fi
    echo '{"services":{"postgres":{"image":"postgres:'"$version"'"},"kaya":{"image":"ghcr.io/antybubbs/kaya:'"$tag"'"}}}'
    ;;
  *State.Status*) echo "running sha256:installed";;
  *"image inspect"*image.version*sha256:installed) echo "v0.9.0 $(printf v0.9.0 | sha1sum | cut -c1-40)";;
  *"image inspect"*revision*)
    if [[ "$FAIL" == revision ]]; then echo other; else printf v1.0.0 | sha1sum | cut -c1-40; fi;;
  *"ps -aq kaya"*) echo container;;
  *"ps --services"*) printf 'postgres\nguacd\n'; test "$FAIL" = stopped || echo kaya;;
  *health=unhealthy*) ;;
  *"ps --filter"*service=flow*) ;;
  *"ps --filter"*) echo "kaya container";;
  *compose.project*) echo kaya;;
  *Config.Image*) if test -f upgraded; then echo "ghcr.io/antybubbs/kaya:v1.0.0"; else echo old; fi;;
  *"config --services"*) printf 'kaya\npostgres\nguacd\n';;
  *alembic_version*) echo 20260101_01;;
  *pg_database_size*) echo 1;;
  *DockerRootDir*) echo /nonexistent;;
  *"run --rm"*) test "$FAIL" != schema;;
  *" cp "*) test "$FAIL" != keys && echo synthetic > "${@: -1}";;
  *server_version_num*) if [[ "$FAIL" == major ]]; then echo 170001; elif test -f upgraded && [[ $FAIL != pin ]]; then echo 160016; else echo 160014; fi;;
  *pg_dump*)
    # Run the real container script against a stand-in backup mount.
    script="${@: -1}"
    pg_dump() { /bin/sleep 0.5; test "$FAIL" != dump && echo fake > "${@: -1:1}"; }
    pg_restore() { test -s "$2"; }
    file="${script##*--file=}"; file="${file%%;*}"
    export -f pg_dump pg_restore
    export FAIL
    umask 022
    script="${script//\/var\/backups\/kaya-postgres/$PWD/dumps}"
    bash -eu -c "${script/--file=$file/$file}"
    ;;
  *pull*) test "$FAIL" != pull;;
  *"up -d"*) test "$FAIL" != up && touch upgraded;;
esac
""",
    }.items():
        path = tmp_path / tool
        path.write_text("#!/bin/bash\n" + script + "\n")
        path.chmod(0o700)

    # An existing world-readable backup must be left exactly as it was.
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    dumps.chmod(0o755)
    (dumps / "kaya-old.dump").write_text("old")
    (dumps / "kaya-old.dump").chmod(0o644)

    def mode(path):
        return path.stat().st_mode & 0o777

    def run(*arguments, failure=failure):
        return subprocess.run(
            ["bash", str(ROOT / "upgrade-kaya.sh"), "v1.0.0", *arguments],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            env=dict(
                APP_DIR=str(tmp_path),
                SOURCE=str(ROOT),
                FAIL=failure,
                PATH=str(tmp_path) + ":" + os.environ["PATH"],
            ),
        )

    if not failure:
        before = {f: f.read_bytes() for f in tmp_path.iterdir() if f.is_file()}
        check = run("--check")
        assert "Nothing was changed" in check.stdout, check.stderr
        before.pop(tmp_path / "calls", None)
        calls = (tmp_path / "calls").read_text()
        assert not any(w in calls for w in ("pull", "up -d", "pg_dump", " cp "))
        assert all(f.read_bytes() == data for f, data in before.items())
        assert not list(tmp_path.glob(".kaya-upgrade-backup-*"))
        for wrong in (
            ["--nonsense"],
            ["--commit", "a" * 40],
            ["--dev", "--commit", "x;y"],
        ):
            assert run(*wrong).returncode != 0
    result = run()
    assert (tmp_path / "docker-compose.upgrade.yml").read_text() == "# custom overlay\n"
    assert "CUSTOM=retain" in (tmp_path / ".env").read_text()
    if result.returncode:
        assert re.search(r"\nFAILED  Kaya upgrade, in step \d of 5 \(", result.stderr)
        assert ("installation was not changed" in result.stderr) == (failure != "up")
        assert "DONE" not in result.stdout
    calls = (tmp_path / "calls").read_text()
    assert mode(dumps) == 0o755 and mode(dumps / "kaya-old.dump") == 0o644
    created = list(dumps.glob("kaya-upgrade-*"))
    created += tmp_path.glob(".kaya-upgrade-backup-*")
    assert bool(created) == (
        failure not in ("major", "unsupported", "latest", "pull", "schema", "revision")
    )
    for directory in created:
        assert mode(directory) == 0o700
        assert all(mode(file) == 0o600 for file in directory.iterdir())
    # Private from creation: permissions are never tightened afterwards.
    assert "chmod" not in (ROOT / "upgrade-kaya.sh").read_text()
    if failure == "latest":
        # Refused before the database is read, backed up or restarted.
        assert "Manual upgrade from older layouts" in result.stderr
        assert "exec" not in calls and "pull" not in calls
        assert "KAYA_VERSION=v1.0.0\n" in (tmp_path / ".env").read_text()
    if failure in (
        "dump",
        "pull",
        "schema",
        "keys",
        "major",
        "unsupported",
        "latest",
        "revision",
    ):
        assert result.returncode != 0
        assert (tmp_path / "docker-compose.yml").read_text() == original
        assert "up -d" not in calls
        return
    assert "pg_restore --list" in calls
    assert (
        next(tmp_path.glob(".kaya-upgrade-backup-*/docker-compose.yml")).read_text()
        == original
    )
    if failure == "up":
        assert result.returncode != 0 and "Recovery" in result.stderr
        return
    assert result.returncode == 0, result.stderr
    if failure == "pin":
        assert "Administrator pin" in result.stdout
    assert "KAYA_VERSION=v1.0.0\n" in (tmp_path / ".env").read_text()
    if failure == "moving":
        # Going back must start the version that this database belongs to.
        saved = next(tmp_path.glob(".kaya-upgrade-backup-*/.env")).read_text()
        assert saved == "KAYA_VERSION=v0.9.0\n# synthetic\nCUSTOM=retain\n"
    # Numbered stages in order, a sign of life during slow work, and a summary.
    out = result.stdout
    assert re.findall(r"(?m)^\[(\d)/5\] ", out) == list("12345")
    assert out.index("do not interrupt") < out.index("WAIT  Restarting")
    assert re.search(r"WAIT  Still working after \d+m \d\ds: Backing up the data", out)
    assert "OK    Database backed up and verified" in out
    summary = out.split("\nDONE\n")[1]
    assert "to v1.0.0." in summary and "Time taken:" in summary
    assert ".kaya-upgrade-backup-" in summary and ".dump" in summary
    # Plain lines without colours, percentages or keys, so a log file stays readable.
    assert not re.search(r"[\x1b\r%]|synthetic", out + result.stderr)
    assert (tmp_path / "docker-compose.yml").read_text() == original.replace(
        "16.14", "16.16"
    )
    if not failure:
        assert run().returncode == 0
        # One start, and one wait for health. The second run does neither.
        assert (tmp_path / "calls").read_text().count("up -d") == 2
        # A service that is not running is never reported as nothing to do.
        assert "already match" in run("--check").stdout
        assert "already match" not in run("--check", failure="stopped").stdout


@pytest.mark.skipif(os.name == "nt", reason="Linux deployment script")
@pytest.mark.parametrize("failure", ["", "pull", "up"])
def test_installer_reports_progress(tmp_path, failure):
    tools = {
        "curl": 'cp "$SOURCE/docker-compose.yml" "$' + r'{@: -1}"',
        "sleep": 'exec /bin/sleep "$(test "$1" = 15 && echo 0.1 || echo "$1")"',
        "sudo": 'exec "$@"',
        "docker": 'case "$*" in *pull) test "$FAIL" != pull;;'
        ' *"up -d") sleep 0.5; test "$FAIL" != up;; esac',
    }
    for tool, script in tools.items():
        (tmp_path / tool).write_text("#!/bin/bash\n" + script + "\n")
        (tmp_path / tool).chmod(0o700)
    app = tmp_path / "kaya"
    result = subprocess.run(
        ["bash", str(ROOT / "install-kaya.sh"), "v1.0.0"],
        capture_output=True,
        text=True,
        env=dict(
            APP_DIR=str(app),
            SOURCE=str(ROOT),
            FAIL=failure,
            PATH=str(tmp_path) + ":" + os.environ["PATH"],
        ),
    )
    out = result.stdout
    assert (app / "data/secrets/postgres_password").read_text().strip() not in out
    if failure:
        assert result.returncode != 0 and "DONE" not in out
        assert "FAILED  Kaya installation, in step" in result.stderr
        return
    assert result.returncode == 0, result.stderr
    assert re.findall(r"(?m)^\[(\d)/4\] ", out) == list("1234")
    assert re.search(r"WAIT  Still working after \d+m \d\ds: Starting", out)
    assert "Kaya v1.0.0 has been installed" in out.split("\nDONE\n")[1]


linux = pytest.mark.skipif(os.name == "nt", reason="Linux deployment script")
TARGET_SCRIPT = """#!/usr/bin/env bash
{
# --check) check=true
echo "TARGET $* script=$KAYA_UPGRADE_SCRIPT chosen=$KAYA_UPGRADE_CHOSEN folder=$APP_DIR"
exit 7
}
"""


def start(
    tmp_path,
    *arguments,
    target=TARGET_SCRIPT,
    fault="",
    folder="kaya",
    setting="v1.0.0",
    **env,
):
    """Start the script from a file, with stand-ins for GitHub and Docker."""
    app, source = tmp_path / folder, tmp_path / "source"
    for path in (app, source, tmp_path / "bin", tmp_path / "tmp"):
        path.mkdir(parents=True, exist_ok=True)
    deployment(app)
    (app / ".env").write_text(f"KAYA_VERSION={setting}\n" if setting else "")
    (app / "upgrade-kaya.sh").write_text("echo OUTDATED COPY\n")
    (source / "upgrade-kaya.sh").write_text(target)
    real_python = sys.executable
    for tool, script in {
        "curl": CURL,
        # Only the registry lookup has two arguments after the dash.
        "python3": f'test "$#" = 3 || exec {real_python} "$@"\ncat >/dev/null\n'
        f'echo "{"a" * 40} {DEV}"',
        "docker": """echo "docker $*" >> "$CALLS"
case "$*" in
  *"ps -aq kaya"*) echo container;;
  *State.Status*) echo "${STATE:-running} sha256:installed";;
  *image.version*) echo "${INSTALLED-v1.0.0}";;
esac""",
    }.items():
        (tmp_path / "bin" / tool).write_text("#!/bin/bash\n" + script + "\n")
        (tmp_path / "bin" / tool).chmod(0o700)
    before = {f.name: f.read_bytes() for f in app.iterdir()}
    result = subprocess.run(
        ["bash", str(ROOT / "upgrade-kaya.sh"), *arguments],
        cwd=app,
        capture_output=True,
        text=True,
        env=dict(
            APP_DIR=str(app),
            SOURCE=str(source),
            CALLS=str(tmp_path / "calls"),
            FAULT=fault,
            TMPDIR=str(tmp_path / "tmp"),
            PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
            **env,
        ),
    )
    # Neither the installation, nor a script saved in it, is ever changed here.
    assert {f.name: f.read_bytes() for f in app.iterdir()} == before
    assert "OUTDATED" not in result.stdout
    assert not list((tmp_path / "tmp").iterdir())
    calls = (tmp_path / "calls").read_text()
    assert not re.search(r"docker .*(pull|up -d|pg_dump| cp )", calls)
    return result, calls, app


@linux
@pytest.mark.parametrize("folder", ["opt/kaya", "home/homelab", "my kaya"])
@pytest.mark.parametrize(
    ("arguments", "ref", "passed", "chosen"),
    [
        (["v1.0.1"], commit_of("v1.0.1"), "v1.0.1", ""),
        (["v1.0.1", "--check"], commit_of("v1.0.1"), "v1.0.1 --check", ""),
        (["--dev"], "a" * 40, "--dev --commit " + "a" * 40, ""),
        (
            ["--dev", "--check", "--commit", "a" * 12],
            "a" * 40,
            "--dev --commit " + "a" * 40 + " --check",
            "true",
        ),
    ],
)
def test_the_targets_own_script_does_the_upgrade(
    tmp_path, folder, arguments, ref, passed, chosen
):
    result, calls, app = start(tmp_path, *arguments, folder=folder)
    # The target's result is the result, also when it fails.
    assert result.returncode == 7, result.stderr
    line = f"TARGET {passed} script={ref} chosen={chosen} folder={app}\n"
    assert result.stdout.endswith(line)
    assert "OK    Using the upgrade script of" in result.stdout
    downloads = [c for c in calls.splitlines() if c.startswith("https://raw.")]
    base = "https://raw.githubusercontent.com/antybubbs/kaya/"
    assert downloads == [f"{base}{ref}/upgrade-kaya.sh"]


@linux
def test_newest_stable_release_uses_its_own_script(tmp_path):
    result, _, _ = start(tmp_path)
    expected = f"TARGET v1.2.0 script={commit_of('v1.2.0')} "
    assert expected in result.stdout, result.stderr


@linux
@pytest.mark.parametrize("arguments", [["v1.0.1"], ["--dev"]])
@pytest.mark.parametrize(
    ("target", "fault", "message"),
    [
        *[
            (TARGET_SCRIPT, fault, "Could not|does not match GitHub's record")
            for fault in FAULTS.values()
        ],
        # Published like this, so the record matches.
        (TARGET_SCRIPT[:-3], "", "incomplete or damaged"),
        ("", "", "incomplete or damaged"),
        # Up to v0.40.1, scripts ignore --check and would upgrade straight away.
        ("#!/usr/bin/env bash\necho TARGET\n", "", "too old for this upgrade"),
    ],
)
def test_an_unusable_script_stops_the_upgrade(
    tmp_path, arguments, target, fault, message
):
    result, _, _ = start(tmp_path, *arguments, "--check", target=target, fault=fault)
    assert result.returncode == 1
    assert re.search(message, result.stderr), result.stderr
    assert "TARGET" not in result.stdout and "CHANGED" not in result.stdout
    assert "FAILED  Kaya upgrade, in the preparation" in result.stderr
    assert "Your Kaya installation was not changed." in result.stderr


@linux
def test_a_script_for_another_version_stops(tmp_path):
    """The started script never works on a target that it was not fetched for."""
    result, _, _ = start(tmp_path, "v1.0.1", KAYA_UPGRADE_SCRIPT="v1.0.2")
    assert result.returncode == 1
    assert "does not belong to v1.0.1" in result.stderr


@linux
@pytest.mark.parametrize(
    "fault", ["commit exit 22", "commit exit 0", "commit echo main; exit 0"]
)
def test_a_release_without_a_known_commit_stops(tmp_path, fault):
    result, calls, _ = start(tmp_path, "v1.0.1", fault=fault)
    assert result.returncode == 1 and "Nothing was changed" in result.stderr
    assert "https://raw." not in calls


@linux
def test_refusals_come_before_any_script_is_downloaded(tmp_path):
    result, calls, _ = start(tmp_path, "v0.9.0")
    assert "Refusing to downgrade" in result.stderr and "https:" not in calls


RELEASE = "v1.0.0 " + commit_of("v1.0.0")
DEV_BUILD = "dev " + "c" * 40


@linux
@pytest.mark.parametrize(
    ("setting", "installed", "arguments", "expected"),
    [
        # The setting is exact, so the image is not asked.
        ("v1.0.0", "", [], "TARGET v1.2.0 "),
        ("dev", "", ["--dev"], "TARGET --dev "),
        ("dev", "", [], "This is a DEV installation"),
        # The running image says what is installed.
        ("latest", RELEASE, [], "TARGET v1.2.0 "),
        ("latest", RELEASE, ["v1.0.1", "--check"], "TARGET v1.0.1 --check "),
        ("latest", RELEASE, ["v0.9.0"], "Refusing to downgrade Kaya from v1.0.0"),
        ('"v1.0.0"', RELEASE, [], "TARGET v1.2.0 "),
        ("", RELEASE, [], "TARGET v1.2.0 "),
        # A DEV build stays on DEV, also behind "latest" or pinned to one build.
        ("latest", DEV_BUILD, [], "This is a DEV installation"),
        ("latest", DEV_BUILD, ["--dev"], "TARGET --dev "),
        ("dev-" + "c" * 12, DEV_BUILD, [], "This is a DEV installation"),
        ("dev-" + "c" * 12, DEV_BUILD, ["--dev"], "TARGET --dev "),
        # Never a guess.
        ("latest", "", [], "its image does not say"),
        ("latest", "v1.0.0", [], "its image does not say"),
        ("latest", commit_of("v1.0.0"), [], "its image does not say"),
        ("latest", "main " + "c" * 40, [], "not a release or DEV build"),
        ("latest", "v1.0.0-rc.1 " + "c" * 40, [], "not a release or DEV build"),
        ("latest", "v1.0.0 " + "c" * 40, [], "not built from release v1.0.0"),
    ],
)
def test_the_installed_version_is_established(
    tmp_path, setting, installed, arguments, expected
):
    result, calls, _ = start(tmp_path, *arguments, setting=setting, INSTALLED=installed)
    started = expected.startswith("TARGET")
    assert expected in (result.stdout if started else result.stderr), result.stderr
    assert ("TARGET" in result.stdout) == started
    if not started:
        assert result.returncode == 1 and "https://raw." not in calls
        assert "Your Kaya installation was not changed." in result.stderr


@linux
def test_an_unknown_version_needs_a_running_kaya_and_github(tmp_path):
    result, calls, _ = start(tmp_path, setting="latest", STATE="exited")
    assert "Kaya is not running" in result.stderr and "https:" not in calls
    result, _, _ = start(
        tmp_path, setting="latest", INSTALLED=RELEASE, fault="commit exit 22"
    )
    assert "Could not check the installed version" in result.stderr
    assert result.returncode == 1 and "TARGET" not in result.stdout


@linux
@pytest.mark.parametrize(
    "name", ["upgrade-kaya.sh", "install-kaya.sh", "kaya-launcher.sh"]
)
def test_an_incomplete_script_runs_nothing(tmp_path, name):
    """A second safeguard: the installer is piped, and a file could be cut short."""
    text = (ROOT / name).read_text(encoding="utf-8")
    first = text.index("\n{\n") + 3
    assert all(line.startswith("#") for line in text[: first - 3].splitlines())
    assert text.endswith("\nexit 0\n}\n")
    # No command can be found, so anything that did run would say so.
    for cut in [*range(first, len(text) - 2, 997), len(text) - 9, len(text) - 2]:
        result = subprocess.run(
            [shutil.which("bash")],
            input=text[:cut],
            capture_output=True,
            text=True,
            cwd=tmp_path,
            env={"PATH": "/nonexistent", "APP_DIR": str(tmp_path / "kaya")},
        )
        # Bash uses 1 instead of 2 when the cut is inside a list.
        assert result.returncode in (1, 2), (cut, result.stderr)
        assert not result.stdout and "Kaya " not in result.stderr, cut
        assert "syntax error" in result.stderr or "unexpected EOF" in result.stderr


LAUNCHER = (ROOT / "kaya-launcher.sh").read_text(encoding="utf-8")
# When you change kaya-launcher.sh, raise its VERSION and add a line here. Installed
# copies update themselves only when the version goes up. Never change a published line.
LAUNCHER_VERSIONS = {
    1: "670b78dfbd8c8a882db3417224b232f77940cad2061de60db8c4cf231f7a806d",
}


def test_a_changed_launcher_gets_a_new_version():
    version = int(re.search(r"(?m)^VERSION=(\d+)$", LAUNCHER)[1])
    assert version == max(LAUNCHER_VERSIONS)
    digest = hashlib.sha256(LAUNCHER.encode()).hexdigest()
    assert LAUNCHER_VERSIONS[version] == digest


def test_the_launcher_is_not_a_second_upgrade_engine():
    code = "\n".join(x for x in LAUNCHER.splitlines() if not x.lstrip().startswith("#"))
    for word in (
        "compose ",
        "docker pull",
        "pg_dump",
        "postgres:",
        "ghcr.io",
        "migrat",
    ):
        assert word not in code, word


def setup_block(path, ref="main"):
    """The one-time setup, exactly as a user copies it from a document."""
    text = (ROOT / path).read_text(encoding="utf-8")
    blocks = re.findall(r"```bash\n(\(\n.*?\n\)\n)```", text, re.S)
    found = [block for block in blocks if f"/{ref}/kaya-launcher.sh" in block]
    assert len(found) == 1, path
    return found[0]


def test_documents_use_the_mandatory_upgrade_command():
    block = setup_block("README.md")
    digest = hashlib.sha256(LAUNCHER.encode()).hexdigest()
    assert f'echo "{digest}  kaya-launcher.sh" | sha256sum -c' in block
    assert setup_block("docs/deployment.md") == block
    dev = block.replace("/main/", "/dev/")
    assert setup_block("docs/deployment.md", "dev") == dev
    standard = "Kaya_Engineering_Standards/standards/GIT_AND_RELEASE_STANDARD.md"
    for path in ("docs/deployment.md", standard):
        text = (ROOT / path).read_text(encoding="utf-8")
        for options in ("", " --dev", " --check", " --dev --commit SHA"):
            assert f"`sudo kaya-upgrade{options}`" in text, (path, options)
    notes = "docs/ReleaseNotes/RELEASE_NOTES_v0.41.0.md"
    for path in ("README.md", "docs/deployment.md", notes):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert "```bash\nsudo kaya-upgrade\n```" in text, path
        assert (
            "raw.githubusercontent.com/antybubbs/kaya/main/upgrade-kaya.sh" not in text
        )
        assert not re.search(r"\|[\s\\]*sudo\b[^\n]*\bbash\b", text), path


def run_setup(tmp_path, block, fault=""):
    """Paste the setup. The stand-in sudo records what it was asked to run."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "tmp").mkdir()
    ran = tmp_path / "ran"
    ran.write_text("")
    curl = CURL.replace("out=/dev/stdout", "out=kaya-launcher.sh")
    for tool, body in {"curl": curl, "sudo": 'echo "$*" >> "$RAN"'}.items():
        (tmp_path / "bin" / tool).write_text("#!/bin/bash\n" + body + "\n")
        (tmp_path / "bin" / tool).chmod(0o700)
    result = subprocess.run(
        ["bash"],
        input=block,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=dict(
            SOURCE=str(ROOT),
            FAULT=fault,
            RAN=str(ran),
            TMPDIR=str(tmp_path / "tmp"),
            PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        ),
    )
    return result, ran.read_text()


@linux
@pytest.mark.parametrize("ref", ["main", "dev"])
def test_the_documented_setup_runs_the_checked_launcher(tmp_path, ref):
    result, ran = run_setup(tmp_path, setup_block("docs/deployment.md", ref))
    assert result.returncode == 0, result.stderr
    assert ran == "bash kaya-launcher.sh --setup\n"


@linux
@pytest.mark.parametrize("name", [n for n in FAULTS if n.startswith("file")])
def test_the_documented_setup_never_uses_sudo_after_a_failure(tmp_path, name):
    result, ran = run_setup(tmp_path, setup_block("README.md"), FAULTS[name])
    assert result.returncode != 0 and ran == ""


@linux
@pytest.mark.parametrize("lines", range(1, 6))
def test_an_incompletely_pasted_setup_runs_nothing(tmp_path, lines):
    block = setup_block("README.md").splitlines(keepends=True)
    assert len(block) == 6
    assert run_setup(tmp_path, "".join(block[:lines]))[1] == ""


class Host:
    """A stand-in server: the real launcher, with its two system folders moved."""

    def __init__(self, tmp_path, env="KAYA_VERSION=v1.0.0\n", folder="home/homelab"):
        self.root = tmp_path
        self.kaya, self.source = tmp_path / folder, tmp_path / "source"
        for path in ("sbin", "etc", "bin", "tmp", "source", folder):
            (tmp_path / path).mkdir(parents=True)
        (self.kaya / "docker-compose.yml").write_text("services: {}\n")
        (self.kaya / ".env").write_text(env)
        self.command = tmp_path / "sbin/kaya-upgrade"
        self.config = tmp_path / "etc/kaya-upgrade.conf"
        self.publish(1)
        (self.source / "upgrade-kaya.sh").write_text(
            "#!/usr/bin/env bash\nset -e\n"
            'echo "TARGET $* folder=$APP_DIR" | tee -a "$RAN"\nexit 7\n'
        )
        real = shutil.which("stat")
        for tool, body in {
            "curl": CURL,
            "id": "echo ${FAKE_UID:-0}",
            # Files made by this test belong to the user that runs it.
            "stat": f'{real} "$@" | sed "s/^$({shutil.which("id")} -u) /${{OWNER:-0}} /"',
            "docker": f'test -n "${{NO_KAYA:-}}" && exit 1; echo "{self.kaya}"',
        }.items():
            (tmp_path / "bin" / tool).write_text("#!/bin/bash\n" + body + "\n")
            (tmp_path / "bin" / tool).chmod(0o700)

    def publish(self, version, extra=""):
        text = LAUNCHER.replace("/usr/local/sbin", str(self.root / "sbin"))
        text = text.replace("/etc/", f"{self.root}/etc/")
        text = re.sub(r"(?m)^VERSION=.*$", f"VERSION={version}{extra}", text)
        (self.source / "kaya-launcher.sh").write_text(text)

    def run(self, *arguments, script=None, fault="", **env):
        (self.root / "ran").write_text("")
        (self.root / "calls").write_text("")
        result = subprocess.run(
            ["bash", str(script or self.command), *arguments],
            cwd=self.root,
            umask=0o002,
            capture_output=True,
            text=True,
            env=dict(
                SOURCE=str(self.source),
                RAN=str(self.root / "ran"),
                CALLS=str(self.root / "calls"),
                FAULT=fault,
                TMPDIR=str(self.root / "tmp"),
                PATH=f"{self.root / 'bin'}:{os.environ['PATH']}",
                **env,
            ),
        )
        assert not list((self.root / "tmp").iterdir()), "temporary files were left"
        assert not list(self.root.glob("*/kaya-upgrade*.[0-9]*")), (
            "a partial file was left"
        )
        return result, (self.root / "ran").read_text()

    def setup(self, *folder, **env):
        return self.run(
            "--setup", *folder, script=self.source / "kaya-launcher.sh", **env
        )[0]


@linux
@pytest.mark.parametrize("folder", ["opt/kaya", "home/homelab", "my kaya"])
def test_setup_remembers_the_folder_and_protects_its_files(tmp_path, folder):
    host = Host(tmp_path, folder=folder)
    # Found through the running container, or named.
    for arguments in ([], [str(host.kaya)], [str(host.kaya) + "/."]):
        result = host.setup(*arguments)
        assert result.returncode == 0 and str(host.kaya) in result.stdout, result.stderr
        assert host.config.read_text().endswith(f"\nAPP_DIR={host.kaya}\n")
        assert host.command.stat().st_mode & 0o777 == 0o755
        assert host.config.stat().st_mode & 0o777 == 0o644
    assert f"folder={host.kaya}\n" in host.run()[1]


@linux
def test_setup_refuses_a_wrong_folder_and_ordinary_users(tmp_path):
    host = Host(tmp_path)
    assert "no Kaya installation" in host.setup(str(tmp_path / "tmp")).stderr
    assert "Could not find Kaya" in host.setup(NO_KAYA="1").stderr
    assert "sudo" in host.setup(FAKE_UID="1000").stderr
    assert not host.command.exists() and not host.config.exists()


@linux
@pytest.mark.parametrize(
    ("installed", "arguments", "branch", "passed"),
    [
        ("v1.0.0", [], "main", ""),
        ("v1.0.0", ["--check"], "main", "--check"),
        ("v1.0.0", ["v1.0.1"], "main", "v1.0.1"),
        ("v1.0.0", ["--dev"], "dev", "--dev"),
        ("latest", [], "main", ""),
        ("dev", [], "dev", "--dev"),
        ("dev", ["--check"], "dev", "--dev --check"),
        ("dev", ["--dev"], "dev", "--dev"),
        ("dev", ["--dev", "--commit", "a" * 12], "dev", "--dev --commit " + "a" * 12),
        # Only a named release moves DEV to stable. The upgrade script asks first.
        ("dev", ["v1.0.1"], "main", "v1.0.1"),
    ],
)
def test_the_command_starts_the_newest_suitable_script(
    tmp_path, installed, arguments, branch, passed
):
    host = Host(tmp_path, env=f"KAYA_VERSION={installed}\n")
    host.setup()
    result, ran = host.run(*arguments)
    # The upgrade script's own result is the result.
    assert result.returncode == 7, result.stderr
    assert ran == f"TARGET {passed} folder={host.kaya}\n"
    assert (
        (host.root / "calls").read_text().splitlines()[0].endswith(f"/trees/{branch}")
    )
    stays = installed == "dev" and not {"--dev", "v1.0.1"} & set(arguments)
    assert ("stays on DEV" in result.stdout) == stays
    assert "OK    Downloaded and checked (" in result.stdout


@linux
@pytest.mark.parametrize("fault", FAULTS.values(), ids=FAULTS)
@pytest.mark.parametrize("newer", [False, True])
def test_a_failed_download_never_runs_anything(tmp_path, fault, newer):
    host = Host(tmp_path)
    host.setup()
    if newer:
        host.publish(2)
    before = host.command.read_bytes()
    result, ran = host.run(fault=fault)
    assert result.returncode == 1 and ran == ""
    assert "Kaya upgrade failed:" in result.stderr
    assert "Nothing was changed." in result.stderr
    assert host.command.read_bytes() == before


@linux
@pytest.mark.parametrize("name", ["upgrade-kaya.sh", "kaya-launcher.sh"])
def test_a_published_file_with_broken_syntax_or_missing_never_runs(tmp_path, name):
    host = Host(tmp_path)
    host.setup()
    (host.source / name).write_text("echo TARGET\nif true; then\n")
    result, ran = host.run()
    assert "is damaged" in result.stderr and ran == ""
    (host.source / name).unlink()
    result, ran = host.run()
    assert "does not support this command yet" in result.stderr and ran == ""


@linux
def test_the_command_updates_itself_and_never_goes_back(tmp_path):
    host = Host(tmp_path)
    host.setup()
    host.publish(2, '; echo "SECOND VERSION"')
    old = host.command.read_bytes()
    # The published version line must be a plain number.
    result, ran = host.run()
    assert "is damaged" in result.stderr and ran == ""
    host.publish(2)
    result, ran = host.run("--check")
    assert "newer kaya-upgrade command is available" in result.stdout
    assert host.command.read_bytes() == old and ran.startswith("TARGET --check")
    result, ran = host.run()
    assert "Updated the kaya-upgrade command" in result.stdout, result.stderr
    assert ran == f"TARGET  folder={host.kaya}\n"
    new = host.command.read_bytes()
    assert new == (host.source / "kaya-launcher.sh").read_bytes() != old
    assert host.command.stat().st_mode & 0o777 == 0o755
    host.publish(1)
    result, ran = host.run()
    assert ran and "Updated" not in result.stdout
    assert host.command.read_bytes() == new


@linux
def test_the_command_refuses_unprotected_or_missing_files(tmp_path):
    host = Host(tmp_path)
    assert (
        "one-time setup" in host.run(script=host.source / "kaya-launcher.sh")[0].stderr
    )
    host.setup()
    assert "does not belong to root" in host.run(OWNER="1000")[0].stderr
    assert "Start this command with sudo" in host.run(FAKE_UID="1000")[0].stderr
    for path, mode in (
        (host.config, 0o664),
        (host.config, 0o646),
        (host.command, 0o775),
    ):
        right = path.stat().st_mode & 0o777
        path.chmod(mode)
        result, ran = host.run()
        assert "other users can change it" in result.stderr and ran == ""
        path.chmod(right)
    moved = tmp_path / "moved.conf"
    host.config.rename(moved)
    host.config.symlink_to(moved)
    assert "other users can change it" in host.run()[0].stderr
    host.config.unlink()
    # The settings are read, never run.
    host.config.write_text('APP_DIR=$(touch "$RAN.hacked")\n')
    result, ran = host.run()
    assert "is not in" in result.stderr and ran == ""
    assert not (tmp_path / "ran.hacked").exists()


@linux
def test_slow_downloads_show_that_they_are_still_running(tmp_path):
    host = Host(tmp_path)
    host.setup()
    (tmp_path / "bin/sleep").write_text("#!/bin/bash\nexec /bin/sleep 0.1\n")
    (tmp_path / "bin/sleep").chmod(0o700)
    result, _ = host.run(fault="record /usr/bin/env -i /bin/sleep 0.5")
    assert re.search(r"WAIT  Still working after \d+s: Getting Kaya", result.stdout)
