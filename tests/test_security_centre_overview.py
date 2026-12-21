"""Render the real Overview and Patch Compliance pages in each evidence state."""
from datetime import datetime, timedelta
import json
import re
import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.models import HardwareAsset, SecurityCentrePatchMonHost, SecurityCentreSource, SecurityCentreSyncState, User
from app.routers import security_centre as routes
from app.services.security_centre import get_or_create_configuration

SECRET = "fixture-credential-never-shown"


POSTGRES_URL = os.environ.get("KAYA_TEST_POSTGRES_URL")


@pytest.fixture(scope="session")
def postgres_pages_engine():
    """A schema of its own in the disposable test database, so other tests' tables are never touched."""
    schema = f"security_centre_page_tests_{os.getpid()}"
    admin = create_engine(POSTGRES_URL)
    with admin.begin() as connection:
        connection.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        connection.execute(text(f"CREATE SCHEMA {schema}"))
    engine = create_engine(POSTGRES_URL, connect_args={"options": f"-csearch_path={schema}"})
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()
    with admin.begin() as connection:
        connection.execute(text(f"DROP SCHEMA {schema} CASCADE"))
    admin.dispose()


# Every page test also runs on PostgreSQL when a disposable database is configured.
@pytest.fixture(params=["sqlite", *(["postgres"] if POSTGRES_URL else [])])
def site(request):
    if request.param == "postgres":
        engine = request.getfixturevalue("postgres_pages_engine")
        tables = ", ".join(f'"{name}"' for name in Base.metadata.tables)
        with engine.begin() as connection:
            connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    else:
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
    app = FastAPI()
    app.include_router(routes.router)
    app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parents[1] / "app/static"), name="static")
    app.add_api_route("/manifest.webmanifest", lambda: {}, name="manifest")

    @app.middleware("http")
    async def test_session(request, call_next):
        request.scope["session"] = {"csrf_token": "fixture-csrf"}
        return await call_next(request)

    with Session(engine) as db, TestClient(app, follow_redirects=False) as client:
        client.user = User(email="user@example.invalid", role="admin", is_active=True)
        now = datetime.utcnow()
        get_or_create_configuration(db).lifecycle_state = "active"
        source = SecurityCentreSource(
            source_key="fixture", provider_key="patchmon", display_name="Fixture <b>source</b>", is_enabled=True,
            validation_state="validated", last_success_at=now, endpoint_url="https://patchmon.example.invalid",
            encrypted_credentials=SECRET,
        )
        asset = HardwareAsset(name="fixture-private-asset")
        db.add_all([client.user, source, asset])
        db.commit()
        app.dependency_overrides[routes.get_db] = lambda: db
        for route in routes.router.routes:
            for dependency in route.dependant.dependencies:
                if dependency.name == "user":
                    app.dependency_overrides[dependency.call] = lambda: client.user

        def add_host(name, total=0, security=0, **fields):
            values = {
                "effective_status": "active", "reporting_state": "reporting", "last_synced_at": source.last_success_at,
                "last_update_at": now, "os_type": "Exampix", "os_version": "1", "asset_id": asset.id,
                "stats_json": json.dumps({"updates_count": total, "security_updates_count": security}), **fields,
            }
            db.add(SecurityCentrePatchMonHost(source_id=source.id, provider_host_id=name, friendly_name=name, **values))
            db.commit()

        client.db, client.source, client.add_host = db, source, add_host
        yield client


def _page(site, path="/security-centre"):
    response = site.get(path)
    assert response.status_code == 200
    for hidden in (SECRET, "fixture-private-asset", "<b>source</b>", "patchmon.example.invalid"):
        assert hidden not in response.text
    return response.text


def test_current_page_and_csrf_protected_sync(site):
    site.add_host("fixture-clean")
    site.add_host("fixture-risky", 6, 5, host_groups_json=json.dumps([{"name": "Fixture group"}]))
    page = _page(site)
    assert "sc-freshness" in page and "<strong>2</strong> of 2 hosts reporting" in page
    assert "last known" not in page.lower() and "Incomplete" not in page
    assert "Fixture group" in page and "All 2 hosts are reporting current data." in page
    assert 'action="/security-centre/sources/1/sync"' in page and 'name="csrf_token" value="fixture-csrf"' in page
    assert page.count('href="/security-centre/hosts/1"') == 0  # clean hosts are not listed
    assert site.post("/security-centre/sources/1/sync", data={"csrf_token": "wrong"}).status_code != 303
    for control in ("Install", "Remediate", "Deploy patches"):
        assert f">{control}<" not in page


def test_partial_page_excludes_and_labels_non_current_hosts(site):
    site.add_host("fixture-risky", 6, 5)
    site.add_host("fixture-silent", 9, 0, reporting_state="stale", last_update_at=datetime.utcnow() - timedelta(days=3))
    page = _page(site)
    assert "These totals are incomplete." in page and "1 host is not reporting current data." in page
    assert "Not reporting current data" in page and "3 days ago" in page
    assert "9<span aria-hidden=\"true\">*</span>" in page and "* Last-known value." in page


@pytest.mark.parametrize(("change", "message"), [
    ("stale", "This data is stale."),
    ("failed", "the last synchronisation failed"),
    ("disabled", "Polling is paused."),
    ("silent", "No host is reporting current data."),
])
def test_non_current_pages_never_look_clean(site, change, message):
    if change == "stale":
        site.source.last_success_at -= timedelta(hours=3)
    site.add_host("fixture-clean", reporting_state="stale" if change == "silent" else "reporting")
    if change == "failed":
        site.db.add(SecurityCentreSyncState(source_id=site.source.id, last_error_code="provider_failure"))
    if change == "disabled":
        site.source.is_enabled = False
    site.db.commit()
    page = _page(site)
    assert message in page and "Last known, not current" in page
    assert "sc-freshness" not in page and "alert-good" not in page and "No hosts need attention" not in page


def test_first_import_and_unconfigured_pages(site):
    site.source.last_success_at = None
    site.db.commit()
    page = _page(site)
    assert "Waiting for the first import." in page and "stat-grid" not in page
    site.db.delete(site.source)
    site.db.commit()
    assert "Open configuration" in _page(site)
    site.user = User(email="viewer@example.invalid", role="user", is_active=True)
    page = _page(site)
    assert "No security sources configured" in page and "/system/site-administration" not in page


def test_running_sync_reports_no_invented_progress(site):
    site.add_host("fixture-clean")
    now = datetime.utcnow()
    site.db.add(SecurityCentreSyncState(
        source_id=site.source.id, worker_id="fixture", lease_expires_at=now + timedelta(minutes=1), last_started_at=now,
    ))
    site.db.commit()
    page = _page(site)
    assert "Synchronising with PatchMon" in page and "disabled>" in page
    assert "aria-valuenow" not in page and "progressbar" not in page


def test_overview_lists_at_most_eight_hosts(site):
    for number in range(12):
        site.add_host(f"fixture-{number:02}", number + 1, number + 1)
    page = _page(site)
    assert "View all 12" in page and "Showing 8 of 12" in page
    assert "fixture-11" in page and "fixture-03" not in page


def test_overview_links_filter_patch_compliance(site):
    site.add_host("fixture-clean")
    site.add_host("fixture-risky", 6, 5)
    site.add_host("fixture-silent", reporting_state="overdue", effective_status="active")

    def shown(query):
        page = _page(site, f"/security-centre/patch-compliance?{query}")
        return {name for name in ("clean", "risky", "silent") if f"fixture-{name}" in page}

    assert shown("patch=security") == {"risky"}
    assert shown("patch=attention") == {"risky", "silent"}
    assert shown("patch=unknown") == shown("freshness=overdue") == {"silent"}
    assert shown("patch=ok&freshness=current") == {"clean"}
    assert shown("patch=<script>&freshness=bogus") == {"clean", "risky", "silent"}


def test_sync_message_is_allow_listed(site):
    assert "Synchronisation did not start." in _page(site, "/security-centre?sync=not_claimed")
    assert "injected" not in _page(site, "/security-centre?sync=injected")


def test_only_the_overview_opts_out_of_the_breadcrumb_heading(site):
    assert '<h1 class="page-title" data-breadcrumb-skip>Security Centre</h1>' in _page(site)
    root = Path(__file__).resolve().parents[1] / "app"
    users = [path.name for path in (root / "templates").rglob("*.html") if "data-breadcrumb-skip" in path.read_text(encoding="utf-8")]
    assert users == ["overview.html"]
    assert 'hasAttribute("data-breadcrumb-skip")' in (root / "static/js/sidebar.js").read_text(encoding="utf-8")


def test_only_the_host_page_names_its_menu_parent():
    root = Path(__file__).resolve().parents[1] / "app"
    users = [path.name for path in (root / "templates").rglob("*.html") if "data-nav-parent" in path.read_text(encoding="utf-8")]
    assert users == ["host_detail.html"]
    assert "h1[data-nav-parent]" in (root / "static/js/sidebar.js").read_text(encoding="utf-8")


def test_host_names_are_links_inside_clickable_rows(site):
    site.add_host("fixture-risky", 6, 5)
    for path in ("/security-centre", "/security-centre/patch-compliance"):
        page = _page(site, path)
        assert "<tr data-row-link>" in page and "js/security_centre.js" in page
        assert re.search(r'<a class="sc-host-link[^"]*" href="/security-centre/hosts/1">fixture-risky</a>', page)
