"""Third-party files must keep their licences, in the repository and in the image."""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "app/static/vendor"
NOTICES = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
LICENCE = re.compile(r"(?:LICENSE|OFL|NOTICE)", re.IGNORECASE)


def test_every_vendored_file_has_a_licence_and_an_entry_in_the_notices():
    folders = {path.parent for path in VENDOR.rglob("*") if path.is_file()}
    assert folders
    for folder in folders:
        name = folder.relative_to(VENDOR).as_posix()
        assert any(LICENCE.search(path.name) and path.stat().st_size > 500 for path in folder.iterdir() if path.is_file()), f"{name} has no licence file"
        assert f"`{name}/" in NOTICES, f"{name} is not in THIRD_PARTY_NOTICES.md"
    # Apache 2.0 also requires the publisher's NOTICE file.
    for name in ("echarts", "guacamole"):
        assert "Apache Software Foundation" in (VENDOR / name / "NOTICE").read_text(encoding="utf-8")


def test_notice_links_work():
    links = re.findall(r"\]\((?!https?:)([^)#]+)", NOTICES)
    assert len(links) > 10
    assert not [link for link in links if not (ROOT / link).is_file()]


def test_the_image_contains_the_licences():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert "COPY LICENSE THIRD_PARTY_NOTICES.md ./" in dockerfile
    assert "/usr/local/LICENSE /app/licenses/node/LICENSE" in dockerfile
    assert not {"LICENSE", "*.md", "THIRD_PARTY_NOTICES.md"} & set(ignored)
