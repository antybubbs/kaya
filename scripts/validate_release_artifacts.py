"""Validate the release bundle after Docker Compose has rendered it."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SERVICES = {
    "kaya",
    "postgres",
    "postgres-secret-init",
    "secure-send-gateway",
    "flow-collector",
    "guacd",
}
FIRST_PARTY_SERVICES = {
    "kaya",
    "flow-collector",
    "secure-send-gateway",
    "postgres-secret-init",
}
LOCAL_LINK = re.compile(r"\[[^]]+\]\(([^)]+)\)")


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _check_compose(path: Path, version: str, *, upgrade: bool = False) -> list[str]:
    document = _load(path)
    services = document.get("services", {})
    errors: list[str] = []

    if not upgrade:
        missing = sorted(REQUIRED_SERVICES - services.keys())
        if missing:
            errors.append(f"default Compose is missing services: {', '.join(missing)}")
        flow = services.get("flow-collector", {})
        if flow.get("profiles"):
            errors.append("flow-collector must be a standard service, not profile-gated")

    expected = f"ghcr.io/antybubbs/kaya:{version}"
    for name in FIRST_PARTY_SERVICES:
        image = services.get(name, {}).get("image")
        if image != expected:
            errors.append(f"{name} does not use the release image {expected}: {image!r}")

    if upgrade and "sqlite-postgres-upgrade" not in services:
        errors.append("upgrade Compose is missing sqlite-postgres-upgrade")
    return errors


def _check_source_files(version: str) -> list[str]:
    errors: list[str] = []
    for name in ("docker-compose.yml", "docker-compose.upgrade.yml", "install-kaya.sh", "upgrade-kaya.sh", "kaya-launcher.sh"):
        if not (ROOT / name).is_file():
            errors.append(f"release bundle is missing {name}")
    for name in ("docker-compose.yml", "docker-compose.upgrade.yml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        if "KAYA_VERSION" not in text:
            errors.append(f"{name} does not reference KAYA_VERSION")
        if re.search(r"KAYA_VERSION:-v[0-9]", text):
            errors.append(f"{name} contains a hardcoded fallback release")
    return errors


def _check_guide_links() -> list[str]:
    errors: list[str] = []
    for guide in (ROOT / "docs" / "guides").glob("*.md*"):
        for target in LOCAL_LINK.findall(guide.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0].split("?", 1)[0]
            if target and not (guide.parent / target).resolve().is_file():
                errors.append(f"{guide.relative_to(ROOT)} links to missing {target}")
    return errors


def validate(compose: Path, upgrade_compose: Path, version: str) -> list[str]:
    return (
        _check_source_files(version)
        + _check_compose(compose, version)
        + _check_compose(upgrade_compose, version, upgrade=True)
        + _check_guide_links()
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--compose-json", type=Path, required=True)
    parser.add_argument("--upgrade-compose-json", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    errors = validate(args.compose_json, args.upgrade_compose_json, args.version)
    if errors:
        for error in errors:
            print(f"release artifact validation: {error}")
        return 1
    print(f"release artifact validation passed for {args.version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
