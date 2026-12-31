"""Site Administration > Security Centre: setup, credentials, activation and access."""
import re

import pytest
from sqlalchemy import text

from app.models.models import (
    AuditLog, SecurityCentrePatchMonHost, SecurityCentreSource, SecurityCentreSyncState, User, UserModulePermission,
)
from app.routers import auth
from app.services import patchmon
from app.services.security_centre import get_or_create_configuration
from app.services.security_centre_views import setup_steps
from tests.test_security_centre_overview import SECRET, site  # noqa: F401 - shared fixture

URL = "/system/site-administration/security-centre"
KEY, NEW_SECRET = "patchmon_ae_fixture", "fixture-new-secret"


@pytest.fixture()
def admin(site, monkeypatch):  # noqa: F811
    """An administrator on a Kaya with no integrations and the module off."""
    site.db.delete(site.source)
    site.db.flush()
    if site.db.get_bind().dialect.name == "postgresql":
        site.db.execute(text("ALTER SEQUENCE security_centre_sources_id_seq RESTART"))  # SQLite reuses ID 1
    get_or_create_configuration(site.db).lifecycle_state = "disabled"
    site.db.commit()
    monkeypatch.setattr(patchmon, "_resolved_addresses", lambda _host: ("93.184.216.34",))
    monkeypatch.setattr(patchmon.PatchMonClient, "hosts", lambda _client: [])
    return site


def _page(client, response=None):
    page = (response or client.get(URL)).text
    for hidden in (SECRET, KEY, NEW_SECRET):
        assert hidden not in page
    return page


def _post(client, path="", **fields):
    return client.post(URL + path, data={"csrf_token": "fixture-csrf", **fields})


def _add(client, **fields):
    return _post(client, "/test", **{
        "provider_key": "patchmon", "new_source": "true", "source_key": "home", "display_name": "Home <b>PatchMon</b>",
        "endpoint_url": "https://patchmon.example.invalid", "api_key": KEY, "api_secret": NEW_SECRET, **fields,
    })


def _refuse(monkeypatch):
    def hosts(_client):
        raise patchmon.PatchMonError("PatchMon returned HTTP 401.", "credentials_rejected")
    monkeypatch.setattr(patchmon.PatchMonClient, "hosts", hosts)


def _next_step(page):
    return re.search(r'aria-current="step".*?<strong[^>]*>([^<]+)<', page, re.S).group(1)


def test_empty_page_explains_setup_and_why_activation_is_unavailable(admin):
    page = _page(admin)
    assert "No integrations yet" in page and "0 of 6 complete" in page and _next_step(page) == "Add an integration"
    assert re.search(r'disabled aria-describedby="sc-activate-why">Activate', page)
    assert "Available once an enabled integration has passed its connection test, or vulnerability intelligence is on." in page
    assert '<details class="card-body sc-disclosure" id="add-integration" open>' in page
    assert "Wazuh" not in page and "Graylog" not in page


def test_add_test_enable_activate(admin):
    response = _add(admin)
    assert response.status_code == 303 and response.headers["location"].endswith("source=1#integration-1")
    page = _page(admin, admin.get(response.headers["location"]))
    assert "PatchMon connection validated." in page and "Save and enable" in page
    assert "Home &lt;b&gt;PatchMon" in page and "Stored, encrypted" in page and "host:get" in page
    assert _next_step(page) == "Enable the integration" and 'aria-describedby="sc-activate-why"' in page

    response = _post(admin, "/sources/1/enabled", enabled="true")
    page = _page(admin, admin.get(response.headers["location"]))
    assert "Polling enabled." in page and 'role="switch" aria-checked="true"' in page
    assert _next_step(page) == "Activate Security Centre" and 'id="sc-activate-why"' not in page

    assert _post(admin, operation="activate").status_code == 303
    page = _page(admin)
    assert "5 of 6 complete" in page and _next_step(page) == "Assign module permissions"
    admin.db.add(UserModulePermission(user_id=admin.user.id, module_key="security_centre", allowed=True))
    admin.db.commit()
    page = _page(admin)
    assert "6 of 6 complete" in page and "aria-current=\"step\"" not in page
    assert f'href="/team/users/{admin.user.id}/edit"' in page and "Has access" in page
    actions = [row.action for row in admin.db.query(AuditLog).order_by(AuditLog.id)]
    assert "security_centre_patchmon_connection_tested" in actions and "security_centre_source_enabled" in actions
    assert not any(NEW_SECRET in f"{row.detail}{row.metadata_json}" for row in admin.db.query(AuditLog))


def test_failed_first_test_is_shown_beside_the_saved_integration(admin, monkeypatch):
    _refuse(monkeypatch)
    response = _add(admin)
    assert response.status_code == 422
    page = _page(admin, response)
    assert page.count("PatchMon returned HTTP 401.") == 1 and "Not validated" in page and 'id="integration-1"' in page
    assert re.search(r'role="switch" aria-checked="false"[^>]* disabled', page) and "Save and enable</button>" not in page


def test_rejected_details_reopen_the_form_without_secrets_or_the_address(admin):
    response = _add(admin, endpoint_url="https://user:private-marker@patchmon.example.invalid", network_scope="10.0.0.0/8")
    page = _page(admin, response)
    assert response.status_code == 422 and "private-marker" not in page and 'id="add-integration" open' in page
    assert 'value="home"' in page and 'value="10.0.0.0/8"' in page
    assert not admin.db.query(SecurityCentreSource).count()


@pytest.mark.parametrize("key", ["home", "HOME"])
def test_adding_never_overwrites_an_existing_integration(admin, key):
    _add(admin)
    stored = admin.db.query(SecurityCentreSource).one().encrypted_credentials
    response = _add(admin, source_key=key, api_secret="fixture-other-secret")
    assert response.status_code == 422 and "already uses this key" in _page(admin, response)
    admin.db.expire_all()
    source = admin.db.query(SecurityCentreSource).one()
    assert source.encrypted_credentials == stored and source.validation_state == "validated"


def test_replacing_credentials_starts_empty_and_needs_enabling_again(admin, monkeypatch):
    _add(admin)
    _post(admin, "/sources/1/enabled", enabled="true")
    page = _page(admin)
    fields = re.findall(r'<input id="replace-1-api-(?:key|secret)"[^>]*>', page)
    assert len(fields) == 2 and all("value=" not in field for field in fields)
    stored = admin.db.query(SecurityCentreSource).one().encrypted_credentials
    assert _add(admin, new_source="false", api_secret="fixture-rotated").status_code == 303
    admin.db.expire_all()
    source = admin.db.query(SecurityCentreSource).one()
    assert source.encrypted_credentials != stored and source.validation_state == "validated" and not source.is_enabled
    _refuse(monkeypatch)
    page = _page(admin, _add(admin, new_source="false", api_secret="fixture-rotated"))
    assert "<details open>" in page and "fixture-rotated" not in page


def test_provider_detail_is_only_in_site_administration(admin):
    _add(admin)
    _post(admin, "/sources/1/enabled", enabled="true")
    _post(admin, operation="activate")
    admin.db.query(SecurityCentreSource).update({"validation_error": "PatchMon returned HTTP 401."})
    admin.db.add(SecurityCentreSyncState(source_id=1, last_error_code="credentials_rejected"))
    admin.db.commit()
    assert "PatchMon returned HTTP 401." in _page(admin)
    overview = admin.get("/security-centre").text
    assert "Credential rejected" in overview and "HTTP 401" not in overview


def test_removal_is_confirmed_and_says_what_is_deleted(admin):
    _add(admin)
    _post(admin, "/sources/1/enabled", enabled="true")
    _post(admin, operation="activate")
    admin.db.add(SecurityCentrePatchMonHost(source_id=1, provider_host_id="fixture"))
    admin.db.commit()
    page = _page(admin)
    assert "imported hosts, package evidence, history and asset links" in page and "Security Centre is switched off too" in page
    assert _post(admin, "/sources/1/remove").status_code == 303
    assert not admin.db.query(SecurityCentreSource).count()
    assert get_or_create_configuration(admin.db).lifecycle_state == "disabled"


def test_schedule_keeps_its_limits_and_custom_values(admin):
    assert _post(admin, operation="save", sync_interval_seconds=5400, retention_days=45).status_code == 303
    page = _page(admin)
    assert '<option value="5400" selected>90 min</option>' in page and 'max="3650" value="45"' in page
    for fields in ({"sync_interval_seconds": 59}, {"retention_days": 3651}):
        assert _post(admin, operation="save", **fields).status_code == 422
    assert get_or_create_configuration(admin.db).retention_days == 45


@pytest.mark.parametrize("path", ["", "/test", "/sources/1/enabled", "/sources/1/remove"])
def test_every_change_needs_csrf_and_an_administrator(admin, monkeypatch, path):
    _add(admin)
    fields = {"enabled": "false", "provider_key": "patchmon", "source_key": "home", "display_name": "changed"}
    assert _post(admin, path, **{**fields, "csrf_token": "wrong"}).status_code not in {200, 303}
    for dependency in list(admin.app.dependency_overrides):
        if dependency is auth.require_admin:
            del admin.app.dependency_overrides[dependency]
    viewer = User(email="viewer@example.invalid", role="user", is_active=True)
    monkeypatch.setattr(auth, "current_user", lambda *_: viewer)
    with pytest.raises(PermissionError):
        _post(admin, path, **fields)
    with pytest.raises(PermissionError):
        admin.get(URL)
    assert admin.db.query(SecurityCentreSource).one().display_name.startswith("Home")


def test_checklist_ignores_other_providers():
    source = {"provider_key": "wazuh", "has_credentials": True, "endpoint_url": "https://x", "validation_state": "validated"}
    steps = setup_steps([source], ready=False, active=False, member_count=3)
    assert not any(step["done"] for step in steps) and steps[0]["is_next"]
