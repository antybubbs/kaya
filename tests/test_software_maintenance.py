import asyncio
import json
import os
import subprocess
import sys
from datetime import timedelta
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app.services import maintenance as m, software_inventory as inv, version
from app.services.about import backup_time


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    # Never read or write the check state of a real data directory.
    monkeypatch.setattr(m, "state_file", lambda: tmp_path / "software-checks.json")
    for key, value in dict(
        cache={},
        upstream={},
        ci_findings={},
        wake=None,
        checking=False,
        last_attempt=None,
        last_success=None,
        partial=False,
        finished=False,
        checked_build="",
        _loaded=None,
        image_rows=[],
    ).items():
        monkeypatch.setattr(m, key, value)


def test_release_and_observed_versions():
    rows = {row["name"]: row for row in inv.inventory()}
    assert rows["fastapi"]["installed"] == metadata.version("fastapi")
    assert rows["fastapi"]["supported"] in Path("requirements.txt").read_text()
    assert rows["tailwindcss"]["purpose"] == "Build / test lock"
    assert rows["echarts"]["installed"] and rows["highlight.js"]["installed"]
    assert "guacamole-lite" in rows
    assert rows["Guacamole"]["installed"] == ""
    for image in inv.images(with_reports=False):
        assert not image["installed"]
    compose = Path("docker-compose.yml").read_text()
    assert "KAYA_POSTGRES_IMAGE:-" + inv.SUPPORTED_POSTGRES_IMAGE + "}" in compose
    assert (
        inv.SUPPORTED_POSTGRES_IMAGE
        in Path(".github/workflows/security.yml").read_text()
    )
    assert (
        "guacamole/guacd:" + inv.guacd_version()
        in Path(".github/workflows/security.yml").read_text()
    )


@pytest.mark.parametrize(
    "installed,dev",
    [
        ("dev", True),
        ("dev1.2.3", True),
        ("abcdef123", True),
        ("v1.2.3-rc.4", True),
        ("v1.2.3", False),
    ],
)
def test_channel(installed, dev, monkeypatch):
    monkeypatch.setattr(
        version,
        "get_settings",
        lambda: SimpleNamespace(
            app_version=installed, app_env="dev", github_repo="example/kaya"
        ),
    )
    monkeypatch.setattr(version, "latest_release", lambda: ("v1.3.0", None))
    status = version.version_status()
    assert status["is_dev"] is dev
    assert status["update_available"] is not dev


def test_only_a_baseline_difference_needs_the_administrator():
    row = inv.component("PostgreSQL", "Connected database", "16.14", "16.16")
    m.upstream["PostgreSQL"] = {"latest": "18.1"}
    assert m.assess(row)["owners"] == ["action"]
    # A newer upstream release is information, never an action or a concern.
    current = m.assess(dict(row, installed="16.16"))
    assert current["latest"] == "18.1" and current["aligned"]
    # Missing scan coverage is a limitation, not something to act on.
    assert current["owners"] == [] and current["unknown"] and not current["concern"]
    m.upstream["PostgreSQL"]["unsupported_majors"] = {"15"}
    old = m.assess(dict(row, installed="15.9"))
    assert old["eol"] and old["concern"] and "action" in old["owners"]


def scanned(name, installed, supported, *fixes, **extra):
    found = [
        dict(
            ref=f"CVE-2099-{i:04}",
            name=name,
            version=installed,
            severity=severity,
            fixed=fixed,
            description="Synthetic",
            link="https://osv.dev/",
        )
        for i, (fixed, severity) in enumerate(fixes)
    ]
    return inv.component(
        name,
        "fixture",
        installed,
        supported,
        findings=found,
        covered=True,
        scan=m.now(),
        **extra,
    )


@pytest.mark.parametrize(
    "name,installed,fixed,owner",
    [
        ("fixture", "1.2", "1.3", "release"),
        ("fixture", "1.2", "", "upstream"),
        ("fixture", "1.1", "1.2", "action"),
        ("fixture", "1.1", "0.9, 1.2", "action"),
        # Kaya's supported version does not contain this fix either.
        ("fixture", "1.1", "1.3", "release"),
        ("fixture", "1.1", "", "upstream"),
        # A fixed package still needs the publisher to rebuild the image.
        ("PostgreSQL image", "1.2", "1.3", "image"),
        ("PostgreSQL image", "1.2", "", "upstream"),
    ],
)
def test_each_finding_names_who_acts_next(name, installed, fixed, owner):
    result = m.assess(scanned(name, installed, "1.2", (fixed, "HIGH")))
    assert [f["owner"] for f in result["findings"]] == [owner]
    assert owner in result["owners"] and result["concern"]
    assert ("action" in result["owners"]) == (installed != "1.2")


def test_advisories_are_counted_once_and_keep_distribution_status():
    template = Path("app/templates/about.html").read_text(encoding="utf8")
    row = scanned(
        "PostgreSQL image", "", "postgres:16.16", ("", "LOW"), ("", "LOW"), ("2", "LOW")
    )
    row["findings"][1].update(ref="CVE-2099-0000", status="will_not_fix")
    result = m.assess(row)
    assert len(result["findings"]) == 3 and result["advisories"] == 2
    assert result["owners"] == ["image", "upstream"]
    assert "does not plan a fix" in template and "postponed a fix" in template


@pytest.mark.parametrize("eosl", [True, False])
def test_a_scan_cannot_vouch_for_an_unsupported_base(eosl):
    row = scanned("guacd", "", "guacamole/guacd:1.6.0", eol=eosl, base="Alpine 3.18.12")
    result = m.assess(row)
    assert result["old_base"] is result["unknown"] is result["concern"] is eosl
    assert result["owners"] == (["image"] if eosl else [])


def test_findings_survive_and_most_severe_come_first():
    row = scanned(
        "fixture",
        "1.2",
        "1.2",
        ("", "CVSS:3.1/AV:N"),
        ("1.3", "low"),
        ("", "CRITICAL"),
        ("1.3", "MODERATE"),
    )
    result = m.assess(row)
    assert result["owners"] == ["release", "upstream"]
    assert result["severity"] == "Critical"
    order = [f["severity"] for f in result["findings"]]
    assert order == ["CRITICAL", "MODERATE", "low", "CVSS:3.1/AV:N"]
    # An out-of-date scan keeps its findings and says the evidence is missing.
    old = m.assess(dict(row, scan=m.now() - timedelta(days=2)))
    assert len(old["findings"]) == 4 and old["unknown"]


def test_unsupported_images_and_mitigations(monkeypatch):
    follow_ups = Path("docs/security/FOLLOW_UPS.md").read_text(encoding="utf8")
    for _, match, _ in m.MITIGATIONS:
        assert match in follow_ups
    monkeypatch.setattr(m, "inventory", lambda: [])
    settings = SimpleNamespace(kaya_postgres_image="", kaya_guacd_image="")
    monkeypatch.setattr(m, "get_settings", lambda: settings)

    def guacd():
        rows = m.dashboard("PostgreSQL", "16.16", set())["rows"]
        return next(r for r in rows if r["name"] == "guacd")

    monkeypatch.setattr(inv, "build", lambda: {"guacd": "1.6.0"})
    row = guacd()
    assert row["old_base"] and row["base"] == "Alpine Linux 3.18"
    assert row["owners"] == ["image"] and row["unknown"]
    assert any("computers you trust" in note for note in row["mitigations"])
    settings.kaya_guacd_image = "guacamole/guacd:1.5.5"
    row = guacd()
    assert row["drift"] and row["owners"] == ["action"] and not row["old_base"]
    # The same advisory in Kaya's own packages needs different advice.
    found = scanned("libxml2", "1", "1", ("", "HIGH"))
    found["findings"][0]["ref"] = "CVE-2026-6653"
    assert not m.assess(found)["mitigations"]
    assert m.assess(dict(found, name="PostgreSQL image"))["mitigations"]


def test_exact_osv_and_cache_retention(monkeypatch):
    row = inv.component(
        "pillow", "Python dependency", "9.0.0", "9.0.1", "PyPI", "pillow"
    )
    key = m.identity(row)

    async def fixture(client, url, query=None):
        if not query:
            return {"info": {"version": "9.0.1"}}
        assert query == {
            "package": {"ecosystem": "PyPI", "name": "pillow"},
            "version": "9.0.0",
        }
        return {
            "vulns": [
                {
                    "id": "GHSA-fake-fake-fake",
                    "aliases": ["CVE-2026-137940"],
                    "summary": "Synthetic advisory only",
                    "affected": [
                        {
                            "package": query["package"],
                            "ranges": [
                                {"type": "ECOSYSTEM", "events": [{"fixed": "9.0.1"}]}
                            ],
                        }
                    ],
                }
            ]
        }

    monkeypatch.setattr(m, "fetch", fixture)
    assert asyncio.run(m.check_package(None, key))
    result = m.assess(row)
    assert "CVE-2026-137940" in result["findings"][0]["ref"]
    assert result["owners"] == ["action"]
    assert not m.assess(dict(row, installed="9.0.1"))["concern"]

    async def timeout(*args):
        raise httpx.ReadTimeout("fake")

    monkeypatch.setattr(m, "fetch", timeout)
    assert not asyncio.run(m.check_package(None, key))
    assert m.assess(row)["concern"] and m.assess(row)["failed"]
    m.cache[key].update(scan=m.now() - timedelta(days=2), findings=[], failed=False)
    assert m.assess(row)["stale"] and m.assess(row)["unknown"]


@pytest.mark.parametrize("key", ["guacd", "postgres"])
def test_trivy_image_identity_and_unsupported(tmp_path, key):
    image = "sha256:" + "a" * 64
    (tmp_path / key).mkdir()
    (tmp_path / "deployed.json").write_text(json.dumps({key: image}))
    report = {
        "Metadata": {
            "ImageID": image,
            "OS": {"Family": "alpine", "EOSL": key == "guacd"},
        },
        "CreatedAt": m.now().isoformat(),
        "Results": [
            {
                "Packages": [{"Name": "gosu"}],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2099-0001",
                        "PkgName": "gosu",
                        "InstalledVersion": "0.0.1",
                        "Severity": "LOW",
                    }
                ],
            }
        ],
    }
    path = tmp_path / key / "trivy.json"
    path.write_text(json.dumps(report))
    result = inv.image_scan(key, tmp_path)
    assert result["eol"] == (key == "guacd")
    assert result["findings"][0]["name"] == "gosu"
    report["Metadata"]["ImageID"] = "sha256:" + "b" * 64
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError):
        inv.image_scan(key, tmp_path)


def test_audit_commit_and_installed_version(tmp_path, monkeypatch):
    monkeypatch.setattr(inv, "build", lambda: {"commit": "a" * 40})
    (tmp_path / "pip-audit.json").write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "fixture",
                        "version": "1.1",
                        "vulns": [{"id": "PYSEC-2099-01"}],
                    }
                ]
            }
        )
    )
    source = tmp_path / "pip-source.json"
    source.write_text(json.dumps({"commit": "b" * 40, "scanned": m.now().isoformat()}))
    assert not inv.audit_findings(tmp_path)
    source.write_text(json.dumps({"commit": "a" * 40, "scanned": m.now().isoformat()}))
    m.ci_findings = inv.audit_findings(tmp_path)
    row = inv.component("fixture", "fixture", "1.1", "1.1", "PyPI", "fixture")
    assert m.assess(row)["concern"]
    assert not m.assess(dict(row, installed="1.2"))["concern"]


@pytest.fixture
def state(monkeypatch):
    """Return a function that discards process memory, as a restart does."""
    monkeypatch.setattr(m, "build", lambda: {"date": "build-1"})
    monkeypatch.setattr(m.release, "_cache", m.release.VersionCache())
    fresh = dict(
        cache={},
        upstream={},
        last_attempt=None,
        last_success=None,
        partial=False,
        finished=False,
        checked_build="",
        checking=False,
        _loaded=None,
    )

    def restart():
        for name, value in fresh.items():
            monkeypatch.setattr(
                m, name, value.copy() if isinstance(value, dict) else value
            )

    restart()
    return restart


def test_restart_keeps_results_and_does_not_repeat_checks(state, monkeypatch):
    calls = []

    async def refresh():
        calls.append(1)
        stamp = m.now()
        m.cache[("PyPI", "fixture", "1.0")] = dict(
            latest="1.0", updated=stamp, scan=stamp, covered=True, findings=[]
        )
        m.upstream["PostgreSQL"] = dict(latest="16.16", unsupported_majors={"12"})
        m.partial, m.last_success = False, stamp

    async def evidence():
        pass

    monkeypatch.setattr(m, "refresh", refresh)
    monkeypatch.setattr(m, "local_evidence", evidence)

    async def run():
        job = asyncio.create_task(m.maintenance_loop())
        await asyncio.sleep(0.2)
        job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await job

    for _ in range(4):
        asyncio.run(run())
        state()
    assert len(calls) == 1
    m.sync()
    assert m.cache[("PyPI", "fixture", "1.0")]["covered"]
    assert m.upstream["PostgreSQL"]["unsupported_majors"] == {"12"}
    assert m.last_success and not m.partial
    # A different build retries sooner, but still not on every restart.
    monkeypatch.setattr(m, "build", lambda: {"date": "build-2"})
    assert not m.claim(False)
    m.last_attempt -= timedelta(minutes=61)
    m.save()
    assert m.claim(False)
    state()
    assert not m.claim(False) and not m.claim(True)
    assert m.partial


def test_interrupted_check_is_not_reported_complete(state, monkeypatch):
    async def exercise():
        async def hang():
            await asyncio.sleep(60)

        monkeypatch.setattr(m, "refresh", hang)
        monkeypatch.setattr(m, "local_evidence", lambda: asyncio.sleep(0))
        job = asyncio.create_task(m.maintenance_loop())
        await asyncio.sleep(0.2)
        job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await job

    asyncio.run(exercise())
    state()
    m.sync()
    assert m.partial and not m.finished and not m.last_success
    assert m.interval() == m.RETRY


def test_unwritable_state_makes_no_requests(state, tmp_path, monkeypatch):
    monkeypatch.setattr(m, "state_file", lambda: tmp_path / "missing" / "state.json")
    with pytest.raises(OSError):
        m.claim(False)
    assert not m.writable()


@pytest.mark.parametrize("cause", ["folder", "lock", "target", "full"])
def test_unwritable_state_is_reported_and_recovers(state, tmp_path, monkeypatch, cause):
    """Whatever stops the write, nothing is queued and saved results survive."""
    old = m.now() - timedelta(hours=30)
    m.last_attempt = m.last_success = old
    m.finished, m.checked_build = True, "build-1"
    path = tmp_path / "software-checks.json"
    m.save()
    saved = path.read_bytes()
    state()
    calls = []

    async def refresh():
        calls.append(1)

    async def evidence():
        pass

    monkeypatch.setattr(m, "refresh", refresh)
    monkeypatch.setattr(m, "local_evidence", evidence)
    with monkeypatch.context() as broken:
        if cause == "folder":
            m.sync()
            broken.setattr(m, "state_file", lambda: tmp_path / "gone" / "state.json")
        elif cause == "lock":
            path.with_suffix(".lock").unlink(missing_ok=True)
            path.with_suffix(".lock").mkdir()
        elif cause == "target":
            m.sync()
            path.unlink()
            path.mkdir()
        else:

            def full(*args, **kwargs):
                raise OSError(28, "No space left on device")

            broken.setattr(m.tempfile, "mkstemp", full)
            broken.setattr(m.tempfile, "NamedTemporaryFile", full)

        async def blocked():
            job = asyncio.create_task(m.maintenance_loop())
            await asyncio.sleep(0.2)
            assert m.request_check() == "unwritable" and not m.wake.is_set()
            job.cancel()
            with pytest.raises(asyncio.CancelledError):
                await job

        asyncio.run(blocked())
        assert not calls and not m.writable()
        # The failed attempt must not look like a run or delay the next one.
        assert m.last_attempt == m.last_success == old and not m.partial
    if cause == "lock":
        path.with_suffix(".lock").rmdir()
    if cause == "target":
        path.rmdir()
        path.write_bytes(saved)

    async def fixed():
        job = asyncio.create_task(m.maintenance_loop())
        await asyncio.sleep(0.2)
        job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await job

    assert m.writable()
    asyncio.run(fixed())
    assert calls == [1]
    assert not list(tmp_path.glob(".software-checks-*"))


@pytest.mark.parametrize("tab", ["overview", "components"])
def test_about_page_explains_unwritable_state(state, tmp_path, monkeypatch, tab):
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool
    from app.db.session import Base
    from app.models.models import User
    from app.routers import admin, auth

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    app = FastAPI()
    app.include_router(admin.router)
    app.add_api_route("/manifest", lambda: {}, name="manifest")
    app.mount("/static", FastAPI(), name="static")

    @app.middleware("http")
    async def session(request: Request, call_next):
        request.scope["session"] = {"csrf_token": "fake-token"}
        return await call_next(request)

    events = []
    monkeypatch.setattr(
        admin,
        "write_audit",
        lambda db, user, event, *args, **kwargs: events.append(event),
    )
    monkeypatch.setattr(m, "build", lambda: {"date": "build-1", "commit": ""})
    monkeypatch.setattr(m, "images", lambda **kwargs: [])
    row = inv.component("fixture", "fixture", "1.0", "1.0", "PyPI", "fixture")
    monkeypatch.setattr(m, "inventory", lambda: [row])
    with Session(engine) as db:
        user = User(email="admin@example.test", password_hash="fake", role="admin")
        db.add(user)
        db.commit()
        monkeypatch.setattr(auth, "current_user", lambda request, db: user)
        app.dependency_overrides[admin.get_db] = lambda: db
        client = TestClient(app, follow_redirects=False)
        url = "/system/about?tab=" + tab
        warning = "Kaya cannot write to its data directory"

        def view():
            response = client.get(url)
            assert response.status_code == 200
            return " ".join(response.text.split())

        page = view()
        assert warning not in page and "No successful checks yet" in page
        if tab == "overview":
            assert "Unknown · no successful check yet" in page
            assert "None found" not in page

        path = tmp_path / "software-checks.json"
        path.with_suffix(".lock").unlink(missing_ok=True)
        path.with_suffix(".lock").mkdir()
        page = view()
        assert warning in page and "Checks not running" in page
        assert "mounted read-only" in page and "earlier checks" not in page
        assert str(tmp_path) not in page
        response = client.post("/system/about/check", data={"csrf_token": "fake-token"})
        assert response.headers["location"].endswith("check=unwritable")
        assert events == ["software_check_unavailable"]
        assert client.get(response.headers["location"]).status_code == 200

        # Saved results stay visible with their date.
        m.last_success = m.now() - timedelta(hours=2)
        page = view()
        assert warning in page and "Results below are from earlier checks" in page
        assert "Last complete check " + m.last_success.strftime("%d %b %Y") in page
        if tab == "overview":
            assert "None found" in page

        # A newer upstream version is a detail, never an update to install.
        stamp = m.now()
        finding = scanned("fixture", "1.0", "1.0", ("1.1", "HIGH"))["findings"][0]
        m.cache[("PyPI", "fixture", "1.0")] = dict(
            latest="9.9", updated=stamp, scan=stamp, covered=True, findings=[finding]
        )
        page = view()
        assert "update available" not in page.lower()
        assert "Awaiting a Kaya release" in page
        if tab == "overview":
            assert "9.9" not in page and "1 component · 1 advisory" in page
            assert "Return to Kaya" not in page
            assert "1 of 3 components" in page and "Security evidence" not in page
        else:
            heads = [part.split("<")[0] for part in page.split("data-sort>")[1:]]
            assert heads[:4] == [
                "Component",
                "Installed version",
                "Kaya supported version",
                "Security status",
            ]
            assert "Latest upstream release · 9.9 (for information only)" in page
            assert "CVE-2099-0000" in page and "fixed in 1.1" in page
            assert "highest rated High" in page
            for state, shown in dict(
                release=True, security=True, action=False, image=False, unknown=False
            ).items():
                text = client.get(url + "&state=" + state).text
                assert ("CVE-2099-0000" in text) is shown
            assert client.get(url + "&state=updates").status_code == 422
    engine.dispose()


def test_damaged_state_is_ignored(state, tmp_path):
    for body in ("{", "[]", '{"cache": 1}'):
        (tmp_path / "software-checks.json").write_text(body)
        m.sync()
        assert not m.cache and not m.last_attempt


@pytest.mark.skipif(os.name == "nt", reason="Requires POSIX file locks")
def test_only_one_worker_claims_a_check(tmp_path):
    code = (
        "import sys; from pathlib import Path; from app.services import maintenance as m;"
        "m.state_file = lambda: Path(sys.argv[1]);"
        "sys.stdin.readline(); print(m.claim(False))"
    )
    workers = [
        subprocess.Popen(
            [sys.executable, "-c", code, str(tmp_path / "state.json")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            cwd=ROOT,
        )
        for _ in range(4)
    ]
    for worker in workers:
        worker.stdin.write("go\n")
        worker.stdin.flush()
    results = [w.communicate(timeout=60)[0].strip() for w in workers]
    assert sorted(results) == ["False", "False", "False", "True"]


def test_old_results_are_labelled_stale(state, monkeypatch):
    old = m.now() - timedelta(hours=26)
    row = inv.component("fixture", "fixture", "1.0", "1.0", "PyPI", "fixture")
    monkeypatch.setattr(m, "inventory", lambda: [row])
    monkeypatch.setattr(m, "images", lambda **kwargs: [])
    m.cache[("PyPI", "fixture", "1.0")] = dict(
        latest="1.0", updated=old, scan=old, covered=True, findings=[]
    )
    m.last_attempt = m.last_success = old
    m.save()
    state()
    view = m.dashboard("PostgreSQL", "16.16", set())
    fixture = next(r for r in view["rows"] if r["name"] == "fixture")
    assert view["stale"] and fixture["stale"] and fixture["unknown"]
    assert fixture["owners"] == [] and view["covered"] == 0


def test_duplicate_requests_and_failure_recovery(state, monkeypatch):
    async def exercise():
        first = asyncio.Event()
        second = asyncio.Event()

        async def cycle():
            if not first.is_set():
                first.set()
                raise TimeoutError()
            second.set()

        monkeypatch.setattr(m, "refresh", cycle)
        job = asyncio.create_task(m.maintenance_loop())
        await asyncio.wait_for(first.wait(), 2)
        assert m.request_check() == "deferred"
        await asyncio.sleep(0.2)
        m.last_attempt -= timedelta(minutes=16)
        m.save()
        assert m.request_check() == "queued"
        assert m.request_check() == "deferred"
        await asyncio.wait_for(second.wait(), 2)
        job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await job
        assert m.request_check() == "deferred"

    asyncio.run(exercise())


def test_backup_metadata(tmp_path):
    (tmp_path / "kaya-fake.dump").write_bytes(b"fake")
    assert not backup_time(tmp_path)
    record = {
        "verification_state": "verified",
        "created_at": "2020-01-01T00:00:00Z",
        "archive_bytes": 4,
        "sha256": "0" * 64,
    }
    (tmp_path / "kaya-fake.dump.json").write_text(json.dumps(record))
    assert backup_time(tmp_path) == "2020-01-01 00:00 UTC"
    (tmp_path / "kaya-fake.dump").write_bytes(b"changed")
    assert not backup_time(tmp_path)


def test_admin_boundaries_and_audit(monkeypatch):
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse
    from fastapi.testclient import TestClient
    from app.routers import admin, auth

    app = FastAPI()
    app.include_router(admin.router)
    principal = None

    @app.middleware("http")
    async def session(request: Request, call_next):
        request.scope["session"] = {"csrf_token": "fake-token"}
        return await call_next(request)

    @app.exception_handler(PermissionError)
    async def denied(request, exc):
        return JSONResponse({}, status_code=403)

    monkeypatch.setattr(auth, "current_user", lambda request, db: principal)
    monkeypatch.setattr(auth, "accessible_module_keys", lambda db, user: [])
    monkeypatch.setattr(auth, "module_landing_url", lambda db, user: "/")
    app.dependency_overrides[admin.get_db] = lambda: object()
    events = []
    monkeypatch.setattr(
        admin,
        "write_audit",
        lambda db, user, event, *args, **kwargs: events.append(event),
    )
    monkeypatch.setattr(m, "request_check", lambda: "queued")
    client = TestClient(app, follow_redirects=False)
    url = "/system/about"
    for principal in [
        None,
        SimpleNamespace(role="viewer"),
        SimpleNamespace(role="editor"),
    ]:
        assert client.get(url).status_code == 403
        assert (
            client.post(url + "/check", data={"csrf_token": "fake-token"}).status_code
            == 403
        )
    principal = SimpleNamespace(role="admin")
    assert client.get(url + "?tab=invalid").status_code == 422
    assert client.get(url + "?q=" + "a" * 101).status_code == 422
    assert client.post(url + "/check", data={"csrf_token": "wrong"}).status_code == 400
    assert not events
    assert (
        client.post(url + "/check", data={"csrf_token": "fake-token"}).status_code
        == 303
    )
    assert events == ["software_check_requested"]


def test_source_failure_never_creates_clean_scan(monkeypatch):
    async def bad(client, url, query=None):
        return {"error": "synthetic failure"}

    monkeypatch.setattr(m, "fetch", bad)
    row = inv.component("fixture", "fixture", "1.0", "1.0", "npm", "fixture")
    assert not asyncio.run(m.check_package(None, m.identity(row)))
    assert m.assess(row)["unknown"] and not m.assess(row)["owners"]


def test_release_report_is_administrative_and_guides_resolve():
    template = Path("app/templates/about.html").read_text(encoding="utf8")
    assert "docs/modules/site-administration.md#about-kaya" in template
    assert "## About Kaya" in Path("docs/modules/site-administration.md").read_text(
        encoding="utf8"
    )
    assert (
        'data-table-key="about-packages"' in template
        and 'data-table-key="about-sessions"' in template
    )
    assert "about-sessions" in Path("app/static/js/tables.js").read_text(
        encoding="utf8"
    )


def test_gosu_binary_and_matching_cyclonedx_only(tmp_path):
    image = "sha256:" + "c" * 64
    folder = tmp_path / "postgres"
    folder.mkdir()
    (tmp_path / "deployed.json").write_text(json.dumps({"postgres": image}))
    (folder / "trivy.json").write_text(
        json.dumps(
            {
                "CreatedAt": m.now().isoformat(),
                "Metadata": {"ImageID": image},
                "Results": [
                    {
                        "Type": "gobinary",
                        "Target": "/synthetic/bin/gosu",
                        "Vulnerabilities": [
                            {
                                "PkgName": "stdlib",
                                "InstalledVersion": "1.1",
                                "VulnerabilityID": "CVE-2099-0002",
                            }
                        ],
                    }
                ],
            }
        )
    )
    sbom = {
        "bomFormat": "CycloneDX",
        "metadata": {
            "component": {
                "properties": [{"name": "aquasecurity:trivy:ImageID", "value": image}]
            }
        },
        "components": [{}],
    }
    (folder / "sbom.cdx.json").write_text(json.dumps(sbom))
    result = inv.image_scan("postgres", tmp_path)
    assert "gosu" in result["findings"][0]["name"] and "/synthetic" not in str(result)
    assert "CycloneDX 1" in result["coverage"]
    other = json.dumps(sbom).replace(image, "sha256:" + "d" * 64)
    (folder / "sbom.cdx.json").write_text(other)
    assert "CycloneDX" not in inv.image_scan("postgres", tmp_path)["coverage"]


def test_registry_errors_independent_of_scan(monkeypatch):
    async def unavailable(client, url, query=None):
        if query:
            return {}
        raise TimeoutError()

    monkeypatch.setattr(m, "fetch", unavailable)
    row = inv.component("fixture", "fixture", "1.0", "1.0", "npm", "fixture")
    assert not asyncio.run(m.check_package(None, m.identity(row)))
    assert m.assess(row)["owners"] == [] and "latest" not in m.assess(row)


def test_registry_limit_and_no_redirects():
    async def exercise():
        def mock(request):
            if request.url.path == "/redirect":
                return httpx.Response(
                    302, headers={"Location": "https://invalid.example/"}
                )
            if request.url.path == "/large":
                return httpx.Response(200, content=b"x" * (4 * 1024 * 1024 + 1))
            return httpx.Response(
                200,
                content=b'{"info":{"version":"1.1"},"releases":['
                + b"0," * 2500000
                + b"0]}",
            )

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(mock), follow_redirects=False
        ) as client:
            with pytest.raises(httpx.HTTPStatusError):
                await m.fetch(client, "https://pypi.org/redirect")
            with pytest.raises(ValueError):
                await m.fetch(client, "https://pypi.org/large")
            assert await m.fetch(client, "https://pypi.org/pypi/fixture/json") == {
                "info": {"version": "1.1"}
            }

    asyncio.run(exercise())


def test_debian_epoch_and_revision_match_exactly(tmp_path):
    folder = tmp_path / "kaya"
    folder.mkdir()
    image = "sha256:" + "e" * 64
    (tmp_path / "deployed.json").write_text(json.dumps({"kaya": image}))
    (folder / "trivy.json").write_text(
        json.dumps(
            {
                "Metadata": {"ImageID": image},
                "CreatedAt": m.now().isoformat(),
                "Results": [
                    {
                        "Class": "os-pkgs",
                        "Packages": [
                            {
                                "Name": "fixture",
                                "Epoch": 1,
                                "Version": "2.3",
                                "Release": "4+deb12u1",
                            }
                        ],
                    }
                ],
            }
        )
    )
    result = inv.image_scan("kaya", tmp_path)
    assert result["os_packages"] == {("fixture", "1:2.3-4+deb12u1")}
