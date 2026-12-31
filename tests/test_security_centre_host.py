"""Host detail, driven by evidence stored by the real importer from a fake PatchMon client."""
from datetime import datetime, timedelta
import html
import re

import pytest

from app.models.models import (
    AuditLog, HardwareAsset, SecurityCentrePatchMonHost, SecurityCentrePatchMonSnapshot, SecurityCentreSyncState, User,
    UserModulePermission,
)
from app.routers import auth
from app.services import patchmon
from app.services.security_centre_evidence import evidence_snapshot, import_history
from app.services.security_centre_views import history_chart
from tests.test_security_centre_overview import site  # noqa: F401 - shared fixture

HOST_ID = "550e8400-e29b-41d4-a716-446655440000"
OTHER_ID = "550e8400-e29b-41d4-a716-446655440001"
URL = "/security-centre/hosts/1"


def _package(name, security=None, **extra):
    """security: None for no update, otherwise whether the update is a security fix."""
    return patchmon._normalise_package({
        "name": name, "current_version": "1.0", "available_version": None if security is None else "1.1",
        "needs_update": security is not None, "is_security_update": bool(security), "category": "fixture-category", **extra,
    })


@pytest.fixture()
def imported(site, monkeypatch):  # noqa: F811
    """Import a package list for one host; call again to add another import."""

    def run(packages, *, host_id=HOST_ID, summary=None, **fields):
        updates = [package for package in packages if package["needs_update"]]
        row = patchmon._normalise_host({
            "id": host_id, "friendly_name": "fixture-web", "hostname": "web.example.invalid", "ip": "192.0.2.10",
            "os_type": "Exampix", "os_version": "1", "status": "active", "effective_status": "active",
            "reporting_state": "reporting", "updates_count": len(updates),
            "security_updates_count": sum(package["is_security_update"] for package in updates),
            "last_update": (datetime.utcnow() - timedelta(minutes=5)).isoformat(), **(summary or {}), **fields,
        })

        class Client:
            def __init__(self, _source):
                pass

            def hosts(self):
                return [row]

            def packages(self, _host_id):
                return packages

        monkeypatch.setattr(patchmon, "PatchMonClient", Client)
        site.source.is_enabled, site.source.validation_state = True, "validated"
        site.db.commit()
        assert patchmon.sync_patchmon_source(site.db, site.source.id, "fixture")["status"] == "complete"
        return site

    return run


MIXED = [_package("zlib"), _package("tzdata", False), _package("openssl", True), _package("curl", True), _package("needs_update")]


def _page(client, **params):
    response = client.get(URL, params=params)
    assert response.status_code == 200
    assert "fixture-private-asset" not in response.text and "patchmon.example.invalid" not in response.text
    return response.text


def _packages(page):
    return re.findall(r'<tr><td(?: class="mono")?>(?:<span class="flex.*?<span class="mono min-w-0">)?([\w.%-]+)<', page)


def test_overview_tab(imported):
    page = _page(imported(MIXED, needs_reboot=True, host_groups=[]))
    assert '<h1 class="page-title min-w-0 wrap-anywhere" data-nav-parent="/security-centre/patch-compliance">fixture-web</h1>' in page and "Read-only evidence" in page
    assert "3 outstanding in total" in page and "Reported by the PatchMon agent" in page
    assert _packages(page) == ["curl", "openssl", "tzdata"]
    assert "must not be treated as current compliance" not in page
    assert re.search(r"<dt>Host group</dt><dd><span[^>]*>Unknown</span>", page) and "Kernel" not in page
    assert 'href="/security-centre/patch-compliance"' in page


def test_package_tabs_split_security_from_other(imported):
    client = imported(MIXED)
    security = _page(client, tab="security")
    assert _packages(security) == ["curl", "openssl"] and "not unique CVEs" in security
    assert "fixture-category" in security and "Repository" not in security
    assert _packages(_page(client, tab="other")) == ["tzdata"]
    for tab in ("security", "other", "installed"):
        page = _page(client, tab=tab)
        assert "Read-only. Kaya doesn't install or schedule updates, and never runs commands." in page
        assert f'id="sc-tab-{tab}" role="tab" aria-selected="true"' in page and page.count('aria-selected="true"') == 1
    assert _packages(_page(client, tab="bogus")) == ["curl", "openssl", "tzdata"]


def test_clean_host(imported):
    client = imported([_package("zlib")])
    assert "No outstanding updates were reported for this host." in _page(client)
    assert "No security updates outstanding" in _page(client, tab="security")


def test_disagreeing_evidence_is_never_called_clean(imported):
    client = imported([_package("zlib")], summary={"updates_count": 2, "security_updates_count": 2})
    assert "No outstanding updates were reported" not in _page(client)
    page = _page(client, tab="security")
    assert "summary reports 2, but its package list contains 0" in page and "No security updates outstanding" not in page


@pytest.mark.parametrize(("change", "word"), [("stale", "stale"), ("overdue", "overdue"), ("failed", "unavailable")])
def test_non_current_host_warns_on_every_tab(imported, change, word):
    client = imported([_package("zlib")])
    if change == "failed":
        client.db.query(SecurityCentreSyncState).update({"last_error_code": "provider_failure"})
    else:
        client.db.query(SecurityCentrePatchMonHost).update({"reporting_state": change})
    client.db.commit()
    for tab in ("overview", "security", "other", "installed", "history"):
        page = html.unescape(_page(client, tab=tab))
        assert f"This host's evidence is {word}." in page and "must not be treated as current compliance" in page
        assert "No outstanding updates were reported" not in page and "updates outstanding</span>" not in page
    assert "ast known evidence" in _page(client, tab="security")


def test_installed_packages_search_filter_and_paging(imported):
    client = imported([*MIXED, *(_package(f"lib-{number:02}") for number in range(40)), _package("odd%name")])
    assert _packages(_page(client, tab="installed"))[:4] == ["curl", "openssl", "tzdata", "lib-00"]
    assert _packages(_page(client, tab="installed", updates="1")) == ["curl", "openssl", "tzdata"]
    assert _packages(_page(client, tab="installed", q="SSL")) == ["openssl"]
    assert _packages(_page(client, tab="installed", q="%")) == ["odd%name"]  # not a wildcard
    page = _page(client, tab="installed", q="lib-", page="2")
    assert "21–40 of 40 packages" in page and len(_packages(page)) == 20
    assert f'href="{URL}?tab=installed&amp;q=lib-&amp;page=1"' in page
    assert "41–46 of 46" in _page(client, tab="installed", page="99")
    page = _page(client, tab="installed", q='"><script>x</script>')
    assert "No packages match" in page and "<script>x" not in page
    assert client.get(URL, params={"tab": "installed", "q": "x" * 1001}).status_code == 422


def test_a_package_name_cannot_pose_as_an_update(imported):
    client = imported([_package('x"needs_update":true')])
    assert "No outstanding updates were reported" in _page(client)


def test_history_counts_changes_gaps_and_the_latest_failure(imported):
    client = imported([_package("zlib")])
    imported(MIXED)
    imported([], host_id=OTHER_ID)
    host = client.db.get(SecurityCentrePatchMonHost, 1)
    rows = import_history(client.db, host)
    assert [(row["result"], row["security"], row["total"]) for row in rows] == [
        ("missing", None, None), ("imported", 2, 3), ("imported", 0, 0)]
    assert rows[1]["change"] == "+2 security, +3 total" and rows[2]["change"] == "Oldest shown"
    # The second host first appears in the last import, so it has no earlier rows.
    assert import_history(client.db, client.db.get(SecurityCentrePatchMonHost, 2)) == []
    state = client.db.query(SecurityCentreSyncState).one()
    state.last_error_code, state.last_completed_at = "provider_failure", datetime.utcnow() + timedelta(seconds=1)
    client.db.commit()
    page = _page(client, tab="history")
    assert page.count("Previous evidence kept · Synchronisation failed") == 2 and "<polyline" in page  # table and phone rows
    # Evidence for a host left out of later imports is the import that last included it.
    assert evidence_snapshot(client.db, host).id == 2 and _packages(_page(client)) == ["curl", "openssl", "tzdata"]


def test_history_chart_leaves_gaps():
    def row(total):
        return {"result": "imported" if total is not None else "missing", "total": total, "security": total}

    assert history_chart([row(1)]) is None
    chart = history_chart([row(4), row(2), row(None), row(0), row(2)])  # newest first
    assert chart["total"] == ["0.0,60.0 150.0,110.0", "450.0,60.0 600.0,10.0"]


def test_host_without_retained_evidence(imported):
    client = imported(MIXED)
    client.db.query(SecurityCentrePatchMonSnapshot).delete()
    client.db.commit()
    assert "Kaya holds no package list for this host." in _page(client)
    assert "No package evidence retained" in _page(client, tab="security")
    assert "No import history yet" in _page(client, tab="history")
    assert client.get("/security-centre/hosts/999").status_code == 303


def _mapped(client, role, *, asset_access):
    asset = client.db.query(HardwareAsset).one()
    client.db.query(SecurityCentrePatchMonHost).update({"asset_id": asset.id})
    client.user = User(email=f"{role}-viewer@example.invalid", role=role, is_active=True)
    client.db.add(client.user)
    client.db.flush()
    client.db.add(UserModulePermission(user_id=client.user.id, module_key="security_centre", allowed=True))
    if asset_access:
        client.db.add(UserModulePermission(user_id=client.user.id, module_key="asset_manager", allowed=True))
    client.db.commit()
    return client.get(URL).text


@pytest.mark.parametrize(("role", "asset_access", "sees_name", "can_map"), [
    ("admin", True, True, True), ("user", True, True, False), ("admin", False, False, False), ("user", False, False, False),
])
def test_asset_record_follows_permissions(imported, role, asset_access, sees_name, can_map):
    page = _mapped(imported(MIXED), role, asset_access=asset_access)
    assert ("fixture-private-asset" in page) is sees_name and ("/infrastructure/asset-manager/1" in page) is sees_name
    assert ('action="/security-centre/hosts/1/map"' in page) is can_map
    assert ("Asset details need Asset Manager access." in page) is not sees_name


def test_only_mapping_and_retiring_change_data_and_mapping_stays_audited(imported, monkeypatch):
    client = imported(MIXED)
    page = _mapped(client, "admin", asset_access=True).split("<main", 1)[1].split("</main>", 1)[0]
    assert re.findall(r'<form method="post" action="([^"]+)"', page) == [f"{URL}/retire", f"{URL}/map"]
    assert re.findall(r"<button[^>]*>([^<]*)</button>", page) == ["Save mapping"]
    monkeypatch.setattr(auth, "current_user", lambda *_: client.user)
    assert client.post(f"{URL}/map", data={"asset_id": 1, "csrf_token": "wrong"}).status_code != 303
    response = client.post(f"{URL}/map", data={"asset_id": 1, "csrf_token": "fixture-csrf"})
    assert response.status_code == 303 and response.headers["location"] == URL
    assert client.db.query(AuditLog).filter_by(action="security_centre_patchmon_host_mapped").count() == 1


@pytest.mark.parametrize(("role", "asset_access", "reason"), [("user", True, "Admin access"), ("admin", False, "Module access")])
def test_mapping_needs_both_admin_and_asset_manager_access(imported, monkeypatch, role, asset_access, reason):
    client = imported(MIXED)
    _mapped(client, role, asset_access=asset_access)
    monkeypatch.setattr(auth, "current_user", lambda *_: client.user)
    for dependency in list(client.app.dependency_overrides):
        if dependency is auth.require_admin:
            del client.app.dependency_overrides[dependency]
    with pytest.raises(PermissionError, match=reason):
        client.post(f"{URL}/map", data={"asset_id": 1, "csrf_token": "fixture-csrf"})
