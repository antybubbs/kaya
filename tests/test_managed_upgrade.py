"""Exercise the single-file upgrade helper using only disposable deployment files."""

import os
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
    script = (
        (ROOT / "upgrade-kaya.sh").read_text().split("<<'PY'\n")[1].split("\nPY\n")[0]
    )

    def plan():
        return subprocess.run(
            [sys.executable, "-", str(stage), "v1.0.1"],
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
    "failure", ["", "dump", "pull", "up", "major", "pin", "unsupported", "latest"]
)
def test_upgrade_transaction(tmp_path, failure):
    original = deployment(tmp_path)
    if failure == "unsupported":
        original = original.replace("postgres:16.14", "postgres:17.1")
        (tmp_path / "docker-compose.yml").write_text(original)
    for tool, script in {
        "curl": 'cp "$SOURCE/docker-compose.yml" "$' + r'{@: -1}"',
        "docker": r"""
echo "$*" >> calls
case "$*" in
  *"config --format json"*)
    version=16.14
    if [[ "$*" == *candidate.yml* && "$FAIL" != pin ]]; then version=16.16; fi
    tag=v1.0.0; if [[ "$FAIL" == latest ]]; then tag=latest; fi
    echo '{"services":{"postgres":{"image":"postgres:'"$version"'"},"kaya":{"image":"ghcr.io/antybubbs/kaya:'"$tag"'"}}}'
    ;;
  *server_version_num*) if [[ "$FAIL" == major ]]; then echo 170001; elif test -f upgraded && [[ $FAIL != pin ]]; then echo 160016; else echo 160014; fi;;
  *pg_dump*)
    # Run the real container script against a stand-in backup mount.
    script="${@: -1}"
    pg_dump() { test "$FAIL" != dump && echo fake > "${@: -1:1}"; }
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

    def run():
        return subprocess.run(
            ["bash", str(ROOT / "upgrade-kaya.sh"), "v1.0.0"],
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

    result = run()
    assert (tmp_path / "docker-compose.upgrade.yml").read_text() == "# custom overlay\n"
    assert "CUSTOM=retain" in (tmp_path / ".env").read_text()
    calls = (tmp_path / "calls").read_text()
    assert mode(dumps) == 0o755 and mode(dumps / "kaya-old.dump") == 0o644
    created = list(dumps.glob("kaya-upgrade-*"))
    created += tmp_path.glob(".kaya-upgrade-backup-*")
    assert bool(created) == (failure not in ("major", "unsupported", "latest"))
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
    if failure in ("dump", "pull", "major", "unsupported", "latest"):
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
    assert (tmp_path / "docker-compose.yml").read_text() == original.replace(
        "16.14", "16.16"
    )
    if not failure:
        assert run().returncode == 0
        assert (tmp_path / "calls").read_text().count("up -d") == 1
