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
    ],
)
def test_upgrade_transaction(tmp_path, failure):
    original = deployment(tmp_path)
    if failure == "unsupported":
        original = original.replace("postgres:16.14", "postgres:17.1")
        (tmp_path / "docker-compose.yml").write_text(original)
    for tool, script in {
        "curl": 'cp "$SOURCE/docker-compose.yml" "$' + r'{@: -1}"',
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
        failure not in ("major", "unsupported", "latest", "pull", "schema")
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
    if failure in ("dump", "pull", "schema", "keys", "major", "unsupported", "latest"):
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
