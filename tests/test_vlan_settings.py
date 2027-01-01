"""VLAN settings: safe deletion and useful audit records."""
import json
import re

import pytest

from app.models.models import AuditLog, DHCPRange, IPAddress, TrafficDiscoveryNetworkMapping, TrafficSource, User, UserModulePermission, VLAN
from tests.test_asset_discovery import database

PAGE = "/system/site-administration?tab=module-vlan-ip-manager"
POST = "/system/site-administration/vlan-ip-manager"


@pytest.fixture
def settings(monkeypatch):
    """A signed-in client for the real settings page and route."""
    from fastapi import FastAPI
    from fastapi.responses import PlainTextResponse
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    import app.main  # noqa: F401 - registers the template globals
    from app.db.session import get_db
    from app.routers import admin, auth

    db = database()
    users = {role: User(email=f"{role}@example.invalid", role=role, is_active=True) for role in ("admin", "editor", "viewer")}
    db.add_all([*users.values(), VLAN(id=1, name="Lab", subnet_cidr="192.168.50.0/24")])
    db.flush()
    db.add_all(UserModulePermission(user_id=user.id, module_key="vlan_ip_manager", allowed=True) for user in users.values())
    db.commit()
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="synthetic-session-key-for-tests-only")
    app.include_router(admin.router)
    app.dependency_overrides[get_db] = lambda: db
    app.add_api_route("/static/{path:path}", lambda: {}, name="static")
    app.add_api_route("/manifest", lambda: {}, name="manifest")
    app.add_exception_handler(PermissionError, lambda request, exc: PlainTextResponse("Forbidden", status_code=403))
    current = {"user": users["admin"]}
    monkeypatch.setattr(auth, "current_user", lambda *_: current["user"])
    client = TestClient(app, follow_redirects=False)

    def post(action, token=None, **fields):
        if token is None:
            page = client.get(PAGE)
            token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        return client.post(POST, data={"csrf_token": token, "admin_action": action, **fields})

    post.client, post.db, post.users, post.current = client, db, users, current
    return post


def _events(db, action):
    return db.query(AuditLog).filter_by(entity="vlan", action=action).all()


@pytest.mark.parametrize("kind, text", [
    ("ip", "1 IP record"), ("range", "2 DHCP ranges"), ("mapping", "1 Network Traffic discovery mapping"),
])
def test_a_vlan_in_use_is_kept_and_the_page_says_what_uses_it(settings, kind, text):
    db = settings.db
    if kind == "ip":
        db.add(IPAddress(address="192.168.50.5", vlan_id=1))
    elif kind == "range":
        db.add_all(DHCPRange(name=name, vlan_id=1, start_address="192.168.50.10", end_address="192.168.50.20") for name in ("a", "b"))
    else:
        db.add(TrafficSource(id=1, name="Synthetic", provider_key="cisco_nsel", source_category="flow", is_enabled=True, is_deleted=False))
        db.add(TrafficDiscoveryNetworkMapping(source_id=1, exporter_identity="edge-a", vlan_id=1, is_enabled=False))
    db.commit()
    refused = settings("delete_vlan:1")
    assert refused.status_code == 303
    page = settings.client.get(refused.headers["location"]).text
    notice = re.search(r"data-vlan-notice>([^<]+)<", page).group(1)
    assert "Lab wasn&#39;t deleted" in notice or "Lab wasn't deleted" in notice
    assert text in notice and ("Remove mappings under Network Traffic" in notice) is (kind == "mapping")
    assert db.get(VLAN, 1) is not None and _events(db, "delete") == []


def test_a_use_added_during_deletion_is_reported_not_raised(settings, monkeypatch):
    from sqlalchemy.exc import IntegrityError

    original = settings.db.flush

    def refused(*args, **kwargs):
        if settings.db.deleted:
            raise IntegrityError("DELETE", {}, Exception("synthetic foreign key"))
        return original(*args, **kwargs)

    monkeypatch.setattr(settings.db, "flush", refused)
    response = settings("delete_vlan:1")
    assert response.status_code == 303 and "vlan_notice=in_use" in response.headers["location"]
    assert settings.db.get(VLAN, 1) is not None


def test_vlan_changes_record_who_what_and_the_old_and_new_values(settings):
    db = settings.db
    assert settings("create_vlan", vlan_name="Office", vlan_subnet="192.168.60.7/24").status_code == 303
    created = json.loads(_events(db, "create")[0].metadata_json)
    assert created["before"] is None and created["after"]["subnet_cidr"] == "192.168.60.0/24"
    settings("update_vlan:1", vlan_name_1="Lab", vlan_subnet_1="192.168.51.0/24", vlan_description_1="")
    event = _events(db, "update")[0]
    values = json.loads(event.metadata_json)
    assert (values["before"]["subnet_cidr"], values["after"]["subnet_cidr"], values["changed"]) == ("192.168.50.0/24", "192.168.51.0/24", ["subnet_cidr"])
    assert (event.entity_id, event.user_id) == ("1", settings.users["admin"].id)
    done = settings("delete_vlan:1")
    assert "The VLAN was deleted." in settings.client.get(done.headers["location"]).text
    assert json.loads(_events(db, "delete")[0].metadata_json)["before"]["name"] == "Lab"


def test_a_vlan_change_that_cannot_be_audited_is_not_saved(settings, monkeypatch):
    from app.routers import admin

    page = settings.client.get(PAGE).text
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    monkeypatch.setattr(admin, "write_audit", lambda *_args, **_values: None)
    assert settings("delete_vlan:1", token=token).status_code == 503
    assert settings.db.get(VLAN, 1) is not None


@pytest.mark.parametrize("query", ["vlan_notice=in_use&vlan_id=999", "vlan_notice=<b>x</b>&vlan_id=1", "vlan_notice=in_use&vlan_id=99999999999999999999", "vlan_notice=in_use&vlan_id=x"])
def test_the_page_address_cannot_inject_a_message(settings, query):
    page = settings.client.get(f"{PAGE}&{query}")
    assert page.status_code == 200 and "data-vlan-notice" not in page.text and "<b>x</b>" not in page.text


@pytest.mark.parametrize("role", ["editor", "viewer"])
def test_only_administrators_with_a_valid_token_change_vlans(settings, role):
    assert settings("delete_vlan:1", token="wrong").status_code == 400
    settings.current["user"] = settings.users[role]
    assert settings("delete_vlan:1", token="any").status_code == 403
    assert settings.db.get(VLAN, 1) is not None


@pytest.mark.parametrize("action, source, works, status, text", [
    ("test", "standalone", True, 200, "Synthetic reply"),
    ("test", "standalone", False, 200, "Synthetic reply"),
    ("test", "ha_cluster", True, 422, 'class="alert"'),
    ("save", "ha_cluster", True, 422, 'class="alert"'),
])
def test_connecting_pihole_shows_its_result_on_the_settings_page(settings, monkeypatch, action, source, works, status, text):
    from types import SimpleNamespace

    from app.routers import admin

    settings.db.add(UserModulePermission(user_id=settings.users["admin"].id, module_key="dns_manager", allowed=True))
    settings.db.commit()
    monkeypatch.setattr(admin, "provider_for", lambda _provider: SimpleNamespace(test_connection=lambda: SimpleNamespace(ok=works, message="Synthetic reply")))
    token = re.search(r'name="csrf_token" value="([^"]+)"', settings.client.get(PAGE).text).group(1)
    response = settings.client.post(f"/system/site-administration/{action}-dns-provider", data={
        "csrf_token": token, "dns_manager_enabled": "1", "dns_provider_name": "Synthetic DNS", "dns_provider_base_url": "http://198.51.100.20", "dns_provider_connection_mode": source,
        "dns_provider_secret": "fake-only", "dns_provider_enabled": "1",
    })
    assert response.status_code == status and text in response.text and "fake-only" not in response.text
    assert 'data-settings-panel="module-dns-manager"' in response.text
