"""Hostile input for code that CodeQL reports, so each safe result stays safe.

Alert numbers refer to GitHub code scanning. docs/release-audit.md explains each one.
"""

import ast
import asyncio
import os
from html.parser import HTMLParser
from pathlib import Path
import random
import shutil
import subprocess
import sys
import typing
from datetime import datetime
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.db.session import Base
from app.main import app
from app.models.models import AuditLog, ManagedListItem, Rack, RemoteAccess, RemoteSessionRecording, User
from app.core import ffmpeg_sandbox
from app.routers import admin, dns_manager, hardware_assets, network_monitor, rack_manager, remote_manager, runbooks, security_centre
from app.services.modules import grant_all_registered_modules

ROOT = Path(__file__).resolve().parents[1]
HOSTILE = (
    "https://attacker.example.invalid/", "//attacker.example.invalid", "/\\attacker.example.invalid", "\\\\attacker.example.invalid",
    "javascript:alert(1)", "/ok\r\nLocation: https://attacker.example.invalid", "../../..//attacker.example.invalid", "@attacker.example.invalid", "",
)


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(User(id=1, email="admin@example.invalid", role="admin"))
        session.flush()
        grant_all_registered_modules(session, session.get(User, 1))
        session.commit()
        yield session


@pytest.fixture(autouse=True)
def csrf_checked(monkeypatch):
    for module in (admin, dns_manager, rack_manager, remote_manager, runbooks, security_centre):
        monkeypatch.setattr(module, "validate_csrf_token", lambda request, token: None)


def request():
    return Request({"type": "http", "method": "POST", "scheme": "https", "path": "/", "raw_path": b"/", "query_string": b"", "headers": [],
                    "client": ("192.0.2.10", 1), "server": ("kaya.example.invalid", 443), "session": {}})


def local(response, prefix):
    location = response.headers["location"]
    parts = urlsplit(location)
    assert response.status_code == 303 and location.startswith(prefix), location
    assert not parts.scheme and not parts.netloc and not location.startswith(("//", "/\\"))
    assert "\r" not in location and "\n" not in location and "\\" not in location
    return parts


# ------------------------------------------------- redirects: 2-4, 6, 24-26, 31, 39-41, 60, 66, 73, 76, 77

@pytest.mark.parametrize("value", HOSTILE)
def test_dns_redirects_stay_in_dns_manager(db, monkeypatch, value):
    user = db.get(User, 1)
    response = dns_manager.flag_dns_investigation(request(), domain="-", return_to=value, csrf_token="x", db=db, user=user)
    assert response.headers["location"] == "/networking/dns-manager?tab=query-log"
    response = dns_manager.flag_dns_investigation(request(), domain="-", return_to="/networking/dns-manager/clients/" + value, csrf_token="x", db=db, user=user)
    local(response, "/networking/dns-manager/clients/")
    monkeypatch.setattr(dns_manager, "known_hostnames", lambda db: set())
    monkeypatch.setattr(dns_manager, "save_known_hostnames", lambda db, values: None)
    response = dns_manager.mark_known_hostname(request(), hostname="synthetic-host", return_tab=value, csrf_token="x", db=db, user=user)
    assert response.headers["location"] == "/networking/dns-manager?tab=clients"


def test_dns_client_page_is_a_valid_return_target(db):
    """v0.40.1 failed here, because the check used a method that does not exist."""
    target = "/networking/dns-manager/clients/192.0.2.5?range=24h"
    response = dns_manager.flag_dns_investigation(request(), domain="-", return_to=target, csrf_token="x", db=db, user=db.get(User, 1))
    assert response.headers["location"] == target


@pytest.mark.parametrize("value", HOSTILE)
def test_managed_list_redirect_uses_known_modules_only(db, value):
    common = dict(list_key=value, value="Synthetic value", sort_order=0, csrf_token="x", db=db, user=db.get(User, 1))
    with pytest.raises(HTTPException) as error:
        admin.create_category(request(), module=value, **common)
    assert error.value.status_code == 404
    response = admin.create_category(request(), module="hardware_assets", **common)
    query = parse_qs(local(response, "/data/categories?module=hardware_assets&").query)
    assert query["list_key"][0] in admin.MANAGED_LISTS["hardware_assets"]
    assert db.query(ManagedListItem).one().list_key == query["list_key"][0]


@pytest.mark.parametrize("value", HOSTILE)
def test_rack_redirect_uses_known_sides_only(db, value):
    db.add(Rack(id=5, name="Synthetic rack", height_u=42))
    db.commit()
    common = dict(hardware_asset_id=0, name="Synthetic item", start_u=1, height_u=1, mount_side=value, category="", color="", notes="", csrf_token="x", db=db, user=db.get(User, 1))
    response = rack_manager.create_item(request(), 5, **common)
    assert response.headers["location"] == "/infrastructure/rack-manager/5?side=front"
    item = db.query(rack_manager.RackItem).one()
    response = rack_manager.update_item(request(), 5, item.id, **common)
    assert response.headers["location"] == "/infrastructure/rack-manager/5?side=front"


@pytest.mark.parametrize("value", HOSTILE)
def test_runbook_slugs_cannot_leave_the_runbook_path(value):
    assert set(runbooks.slugify(value)) <= set("abcdefghijklmnopqrstuvwxyz0123456789-")


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("name", ["lock_shared_wallboard", "forget_shared_wallboard"])
def test_wallboard_redirects_encode_the_token(monkeypatch, name, value):
    monkeypatch.setattr(network_monitor, "_shared_access", lambda *args: (object(), SimpleNamespace(revoked_at=None)))
    monkeypatch.setattr(network_monitor, "verify_session_csrf", lambda session, token: True)
    response = getattr(network_monitor, name)(value, request(), csrf_token="x", db=SimpleNamespace(commit=lambda: None))
    prefix = "/monitoring/ip-wan-monitor/wallboard/shared/"
    assert "/" not in local(response, prefix).path.removeprefix(prefix)


@pytest.mark.parametrize("value", HOSTILE)
def test_security_centre_messages_stay_in_the_query(value):
    response = security_centre.RedirectResponse(security_centre._settings_url(value, 7, kind="error"), status_code=303)
    parts = local(response, "/system/site-administration/security-centre?")
    assert parts.path == "/system/site-administration/security-centre" and parts.fragment == "integration-7"
    assert parse_qs(parts.query, keep_blank_values=True) == {"error": [value], "source": ["7"]}


@pytest.mark.parametrize(("module", "parameters"), [(hardware_assets, {"asset_id"}), (rack_manager, {"rack_id", "item_id"})])
def test_record_numbers_in_redirects_are_integers(module, parameters):
    """The asset and rack redirects contain only the record number, which FastAPI must have parsed as an integer."""
    checked = set()
    for route in module.router.routes:
        hints = typing.get_type_hints(route.endpoint)
        for name in parameters:
            if f"{{{name}}}" in route.path:
                assert hints[name] is int, (route.path, name)
                checked.add(name)
    assert checked == parameters


# ------------------------------------------------- backup path: 12, 13, 14, 17

@pytest.mark.parametrize("value", ["../outside", "a/../../outside", "/../outside", "..\\..\\outside" if os.name == "nt" else "../../outside", "x/../../base-sibling"])
def test_backup_path_cannot_leave_the_mount(tmp_path, value):
    base = tmp_path / "base"
    base.mkdir()
    with pytest.raises(ValueError, match="Path must stay within"):
        admin._resolve_backup_path(value, str(base))


@pytest.mark.parametrize(("value", "expected"), [("", "."), (".", "."), ("/", "."), (" /nightly/ ", "nightly"), ("a/../b", "b"), ("/etc/passwd", "etc/passwd")])
def test_backup_path_keeps_accepted_values_inside_the_mount(tmp_path, value, expected):
    assert admin._resolve_backup_path(value, str(tmp_path)) == (tmp_path / expected).resolve()


def test_backup_path_follows_links_before_checking(tmp_path):
    (tmp_path / "base").mkdir()
    (tmp_path / "outside").mkdir()
    try:
        (tmp_path / "base/link").symlink_to(tmp_path / "outside", target_is_directory=True)
    except OSError:
        pytest.skip("This system does not allow symbolic links")
    with pytest.raises(ValueError, match="Path must stay within"):
        admin._resolve_backup_path("link/file", str(tmp_path / "base"))


# ------------------------------------------------- error text: 27

def test_dns_analysis_conflict_does_not_return_exception_text(db, monkeypatch):
    def busy(*args, **kwargs):
        raise dns_manager.AnalysisAlreadyRunning("synthetic internal detail")
    provider = dns_manager.DNSProviderConfig(name="Synthetic", provider_type="pihole", base_url="http://192.0.2.1", is_enabled=True)
    db.add(provider)
    db.commit()
    monkeypatch.setattr(dns_manager, "analyse_provider", busy)
    response = dns_manager.analyse_dns_insights(request(), provider_id=provider.id, csrf_token="x", db=db, user=db.get(User, 1))
    assert response.status_code == 409 and b"already running" in response.body and b"internal" not in response.body


# ------------------------------------------------- runbook text shown as HTML: js/xss

class Tags(HTMLParser):
    """Collect every tag and attribute as a browser would read them."""

    def __init__(self, text):
        super().__init__()
        self.seen = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.seen.append((tag, dict(attrs)))


RUNBOOK_ATTRIBUTES = {"p": set(), "br": set(), "strong": set(), "em": set(), "code": set(), "a": {"href", "target", "rel"}, "img": {"src", "alt", "loading"}}
SCRIPT = "/onerror=alert`1`//"


@pytest.mark.parametrize("text", [
    f"![@@RUNBOOKLINK0@@](/missing) [foo]({SCRIPT})",
    f"![\0L0\0](/missing) [foo]({SCRIPT})",
    f"http://a![z]({SCRIPT})",
    f"[x](/a![q]({SCRIPT}))",
    f"![a](/1)L5![b]({SCRIPT})",
    "<img src=x onerror=alert(1)>",
    '[x](/"onclick=alert(1)) ![x](/"onerror=alert(1))',
    "[x](javascript:alert(1))",
])
def test_runbook_text_cannot_add_attributes_or_tags(text):
    for tag, attributes in Tags(runbooks.markdown_to_html(text)).seen:
        assert set(attributes) <= RUNBOOK_ATTRIBUTES[tag]
        assert not (attributes.get("href") or attributes.get("src") or "/").startswith("javascript:")


def test_random_runbook_text_cannot_add_attributes_or_tags():
    pieces = ["![", "[", "](", ")", "/a", SCRIPT, "http://e.example", "@@RUNBOOKLINK0@@", "@@RUNBOOKIMAGE0@@", "\0L0\0", "\0I0\0", "L0", "I1", "`", "*", "**", '"', "'", "<b ", ">", " ", "x"]
    chooser = random.Random(41)
    for _ in range(20_000):
        text = "x" + "".join(chooser.choices(pieces, k=14))
        for tag, attributes in Tags(runbooks.markdown_to_html(text)).seen:
            assert set(attributes) <= RUNBOOK_ATTRIBUTES[tag], repr(text)


def test_ordinary_runbook_formatting_is_unchanged():
    link = 'target="_blank" rel="noopener noreferrer"'
    assert runbooks.markdown_to_html("**b** `c` [l](/k) ![i](/i.png) http://e.example/?a=1") == (
        '<p><strong>b</strong> <code>c</code> <a href="/k">l</a> <img src="/i.png" alt="i" loading="lazy"> '
        f'<a href="http://e.example/?a=1" {link}>http://e.example/?a=1</a></p>'
    )
    assert runbooks.markdown_to_html("[![pic](/i.png)](/k)") == '<p><a href="/k"><img src="/i.png" alt="pic" loading="lazy"></a></p>'


def test_runbook_preview_uses_the_same_rules_as_the_server():
    script = (ROOT / "app/static/js/runbooks.js").read_text(encoding="utf-8")
    assert "@@RUNBOOK" not in script
    assert 'escapeHtml(String(value).replace(/\\0/g, ""))' in script
    assert r"[^\s)\0]+|\/[^\s)\0]+|#[^\s)\0]+" in script and r"https?:\/\/[^\s<\0]+" in script
    # Pasted HTML is read in a document that runs nothing, and reaches the page only as text.
    assert 'new DOMParser().parseFromString(html, "text/html")' in script
    assert script.count(".innerHTML = ") == 2


# ------------------------------------------------- DHCP probe: 74

def test_dhcp_probe_is_tied_to_one_interface_before_it_listens():
    source = (ROOT / "ha_agent/kaya_ha_failover_helper.py").read_text(encoding="utf-8")
    function = next(node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == "_other_dhcp_server")
    text = ast.get_source_segment(source, function)
    assert text.index("INTERFACE.fullmatch(interface)") < text.index("SO_BINDTODEVICE, interface.encode()") < text.index('probe.bind(("0.0.0.0", 68))')
    assert source.count('"0.0.0.0", 68') == 1 and "with socket.socket(" in text


# ------------------------------------------------- recordings (not a CodeQL alert)

PLAYLISTS = {
    "concat": b"ffconcat version 1.0\nfile secret.webm\n",
    "hls": b"#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\nsecret.webm\n#EXT-X-ENDLIST\n",
}


def upload(db, monkeypatch, tmp_path, content, protocol="rdp", content_type="video/webm"):
    monkeypatch.setattr(remote_manager, "RECORDING_ROOT", tmp_path)
    monkeypatch.setattr(remote_manager, "recording_controls_enabled", lambda settings: True)
    row = RemoteAccess(id=3, protocol=protocol, port=3389, is_enabled=True)
    monkeypatch.setattr(remote_manager, "require_remote_session", lambda db, remote_id: row)
    monkeypatch.setattr(remote_manager, "remote_label", lambda row: "Synthetic host")
    chunks = [content, b""]

    async def read(size):
        return chunks.pop(0)
    file = SimpleNamespace(content_type=content_type, filename="recording.webm", read=read)
    return asyncio.run(remote_manager.upload_recording(request(), 3, csrf_token="x", protocol=protocol, trigger="manual", started_at="", ended_at="",
                                                       duration_seconds=1, file=file, db=db, user=db.get(User, 1)))


@pytest.mark.parametrize("content", [*PLAYLISTS.values(), b"\x1a\x45", b"<MPD/>"])
@pytest.mark.parametrize("protocol", ["rdp", "vnc"])
@pytest.mark.parametrize("content_type", ["video/webm", "application/octet-stream"])
def test_disguised_recordings_are_refused_and_not_stored(db, monkeypatch, tmp_path, content, protocol, content_type):
    with pytest.raises(HTTPException) as error:
        upload(db, monkeypatch, tmp_path, content, protocol, content_type)
    assert error.value.status_code == 400
    assert not [path for path in tmp_path.rglob("*") if path.is_file()] and not db.query(RemoteSessionRecording).count()


def test_webm_and_ssh_recordings_are_still_accepted(db, monkeypatch, tmp_path):
    assert upload(db, monkeypatch, tmp_path, remote_manager.WEBM_SIGNATURE + b"synthetic").status_code == 200
    assert upload(db, monkeypatch, tmp_path, b"synthetic transcript", "ssh", "text/plain").status_code == 200
    assert db.query(RemoteSessionRecording).count() == 2


def recording(db, monkeypatch, tmp_path, content):
    monkeypatch.setattr(remote_manager, "RECORDING_ROOT", tmp_path)
    monkeypatch.setattr(remote_manager.ffmpeg_sandbox, "can_protect", lambda: True)
    (tmp_path / "recording.webm").write_bytes(content)
    row = RemoteSessionRecording(user_id=1, remote_label="Synthetic host", protocol="rdp", trigger="manual", status="complete", stored_filename="recording.webm",
                                 content_type="video/webm", size_bytes=len(content), duration_seconds=1, started_at=datetime(2026, 1, 1), ended_at=datetime(2026, 1, 1))
    db.add(row)
    db.commit()
    return row


def test_mp4_export_reads_only_webm_and_hides_the_command(db, monkeypatch, tmp_path):
    row, commands = recording(db, monkeypatch, tmp_path, PLAYLISTS["concat"]), []

    def run(command, **options):
        commands.append(command)
        raise subprocess.CalledProcessError(1, command, stderr=b"synthetic detail")
    monkeypatch.setattr(remote_manager.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(remote_manager.subprocess, "run", run)
    with pytest.raises(HTTPException) as error:
        remote_manager.recording_download_mp4(request(), row.id, db=db, user=db.get(User, 1))
    before_input = commands[0][:commands[0].index("-i")]
    for option, value in (("-f", "matroska"), ("-protocol_whitelist", "file"), ("-codec_whitelist", "vp8,vp9")):
        assert before_input[before_input.index(option) + 1] == value
    assert error.value.status_code == 500 and "ffmpeg" not in error.value.detail and str(tmp_path) not in error.value.detail
    assert not db.query(AuditLog).filter(AuditLog.action == "export").count()


@pytest.mark.skipif(shutil.which("ffmpeg") is None or not ffmpeg_sandbox.can_protect(), reason="needs ffmpeg and Landlock")
@pytest.mark.parametrize("codec", ["libvpx", "libvpx-vp9"])
def test_real_webm_converts_and_disguised_playlists_do_not(db, monkeypatch, tmp_path, codec):
    source = tmp_path / "secret.webm"
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=s=160x120:d=1", "-c:v", codec, str(source)], check=True, timeout=60)
    row, user = recording(db, monkeypatch, tmp_path, source.read_bytes()), db.get(User, 1)
    response = remote_manager.recording_download_mp4(request(), row.id, db=db, user=user)
    assert Path(response.path).read_bytes()[4:8] == b"ftyp"
    Path(response.path).unlink()
    for content in PLAYLISTS.values():
        (tmp_path / "recording.webm").write_bytes(content)
        with pytest.raises(HTTPException):
            remote_manager.recording_download_mp4(request(), row.id, db=db, user=user)
        assert not (tmp_path / "recording.mp4").exists()
    assert not list(tmp_path.glob(".export-*"))


def test_mp4_export_does_not_pass_kaya_secrets_to_ffmpeg(db, monkeypatch, tmp_path):
    row, seen = recording(db, monkeypatch, tmp_path, remote_manager.WEBM_SIGNATURE), {}

    def run(command, **options):
        seen.update(options, command=command)
        Path(command[-1]).write_bytes(b"synthetic")
    monkeypatch.setenv("ENCRYPTION_KEY", "synthetic-secret")
    monkeypatch.setattr(remote_manager.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(remote_manager.subprocess, "run", run)
    remote_manager.recording_download_mp4(request(), row.id, db=db, user=db.get(User, 1))
    assert set(seen["env"]) == {"PATH", "LANG"} and "synthetic-secret" not in str(seen)
    assert (tmp_path / "recording.mp4").read_bytes() == b"synthetic" and not list(tmp_path.glob(".export-*"))


def test_mp4_export_runs_one_at_a_time_and_frees_its_slot_after_a_failure(db, monkeypatch, tmp_path):
    row, user = recording(db, monkeypatch, tmp_path, b"broken"), db.get(User, 1)
    monkeypatch.setattr(remote_manager.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    slot = SimpleNamespace(acquire=lambda timeout: False)
    with monkeypatch.context() as busy:
        busy.setattr(remote_manager, "MP4_EXPORT_SLOT", slot)
        with pytest.raises(HTTPException) as error:
            remote_manager.recording_download_mp4(request(), row.id, db=db, user=user)
        assert error.value.status_code == 503
    monkeypatch.setattr(remote_manager.subprocess, "run", lambda *args, **options: (_ for _ in ()).throw(subprocess.TimeoutExpired("x", 1)))
    for _ in range(2):
        with pytest.raises(HTTPException) as error:
            remote_manager.recording_download_mp4(request(), row.id, db=db, user=user)
        assert error.value.status_code == 500


def sandboxed(tmp_path, code):
    """Run Python instead of FFmpeg inside the sandbox."""
    # From a system folder, as FFmpeg is. GitHub's own Python is in /opt, which the sandbox blocks.
    python = os.path.realpath(sys.executable)
    python = python if python.startswith("/usr/") else os.path.realpath("/usr/bin/python3")
    (tmp_path / "out").mkdir(exist_ok=True)
    (tmp_path / "source.webm").write_bytes(b"source")
    (tmp_path / "secret.txt").write_text("synthetic")
    return subprocess.run([sys.executable, "-I", str(remote_manager.FFMPEG_SANDBOX), str(tmp_path / "source.webm"), str(tmp_path / "out"), python, "-I", "-S", "-c", code],
                          cwd=tmp_path, capture_output=True, text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})


needs_landlock = pytest.mark.skipif(not ffmpeg_sandbox.can_protect(), reason="Landlock is not available")


@needs_landlock
@pytest.mark.parametrize(("code", "allowed"), [
    ("open('source.webm').read()", True),
    ("open('out/new.mp4', 'w').write('x')", True),
    ("open('secret.txt').read()", False),
    ("open('/proc/self/environ').read()", False),
    ("open('/etc/passwd').read()", False),
    ("open('source.webm', 'a')", False),
    ("open('other.webm', 'w')", False),
    ("import os; os.truncate('secret.txt', 0)", False),
    ("import os; os.truncate('source.webm', 0)", False),
    ("import os; os.open('source.webm', os.O_RDONLY | os.O_TRUNC)", False),
    ("import os; os.unlink('secret.txt')", False),
    ("import os; os.listdir('.')", False),
])
def test_ffmpeg_sandbox_reaches_only_its_recording_and_output(tmp_path, code, allowed):
    result = sandboxed(tmp_path, code)
    assert (result.returncode == 0) is allowed, result.stderr
    assert allowed or "Permission denied" in result.stderr


@needs_landlock
def test_ffmpeg_sandbox_limits_memory_files_and_core_dumps(tmp_path):
    code = "import resource as r; print(r.getrlimit(r.RLIMIT_AS)[1] <= 4 * 1024**3, r.getrlimit(r.RLIMIT_NOFILE)[1] <= 64, r.getrlimit(r.RLIMIT_CORE)[1])"
    assert sandboxed(tmp_path, code).stdout.split() == ["True", "True", "0"]


@pytest.mark.parametrize("version", [0, 1, 2])
def test_the_sandbox_never_starts_ffmpeg_without_full_file_protection(monkeypatch, tmp_path, version):
    monkeypatch.setattr(ffmpeg_sandbox, "landlock_version", lambda: version)
    assert not ffmpeg_sandbox.can_protect()
    with pytest.raises(OSError, match="Landlock"):
        ffmpeg_sandbox.limit_access(str(tmp_path / "source.webm"), str(tmp_path))


def test_without_file_protection_mp4_is_refused_with_a_reason_and_webm_still_works(db, monkeypatch, tmp_path):
    row, user = recording(db, monkeypatch, tmp_path, remote_manager.WEBM_SIGNATURE + b"synthetic"), db.get(User, 1)
    monkeypatch.setattr(remote_manager.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(remote_manager.ffmpeg_sandbox, "can_protect", lambda: False)
    monkeypatch.setattr(remote_manager.subprocess, "run", lambda *args, **options: pytest.fail("FFmpeg was started"))
    # Also when an earlier version left a finished export.
    (tmp_path / "recording.mp4").write_bytes(b"earlier")
    with pytest.raises(HTTPException) as error:
        remote_manager.recording_download_mp4(request(), row.id, db=db, user=user)
    assert error.value.status_code == 503 and "Linux 6.2" in error.value.detail and "WebM" in error.value.detail
    assert Path(remote_manager.recording_media(request(), row.id, db=db, user=user).path).read_bytes().endswith(b"synthetic")
    page_request = Request({**request().scope, "method": "GET", "app": app, "router": app.router})
    for page in (remote_manager.recording_list(page_request, db=db, user=user), remote_manager.recording_detail(page_request, row.id, db=db, user=user)):
        html = page.body.decode()
        assert "Linux 6.2" in html and f"/recordings/{row.id}/media" in html and "download.mp4" not in html
    monkeypatch.setattr(remote_manager.ffmpeg_sandbox, "can_protect", lambda: True)
    html = remote_manager.recording_list(page_request, db=db, user=user).body.decode()
    assert "download.mp4" in html and "Linux 6.2" not in html
