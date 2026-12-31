from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from app.db.session import Base
from app.main import app
from app.models.models import AppSession, AuditLog, RemoteManagerSetting, User, UserModulePermission
from app.routers.auth import require_admin, require_module_access
from app.routers.admin import SITE_SETTING_KEYS, require_internal_module, require_module_settings_tab
from app.services.site_settings import DEFAULT_SITE_SETTINGS
from app.services.modules import (
    MODULES,
    MODULE_KEYS,
    accessible_module_keys,
    filter_search_results,
    granted_module_keys,
    grant_all_registered_modules,
    has_module_access,
    module_for_path,
    module_is_enabled,
    replace_module_access,
)


@pytest.fixture()
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def account(db: Session, email: str, role: str = "viewer") -> User:
    row = User(email=email, password_hash="fake-password-hash", role=role, is_active=True)
    db.add(row)
    db.commit()
    return row


def request_for(db: Session, user: User, path: str = "/security/secret-vault") -> Request:
    session_id = f"fake-session-{user.id}"
    db.add(AppSession(session_id=session_id, user_id=user.id, created_at=datetime.utcnow()))
    db.commit()
    return Request({
        "type": "http", "method": "GET", "scheme": "https", "path": path,
        "raw_path": path.encode(), "query_string": b"", "headers": [],
        "client": ("192.0.2.10", 1234), "server": ("kaya.example.test", 443),
        "session": {"user_id": user.id, "session_id": session_id},
    })


def test_new_accounts_have_no_implicit_module_access(db):
    user = account(db, "new-user@example.test")
    assert accessible_module_keys(db, user) == frozenset()
    assert has_module_access(db, user, "dashboard") is False


def test_roles_and_module_access_remain_independent(db):
    admin = account(db, "admin@example.test", "admin")
    viewer = account(db, "viewer@example.test", "viewer")
    replace_module_access(db, viewer, {"secret_vault"}, admin)
    db.commit()
    assert viewer.role == "viewer"
    assert has_module_access(db, viewer, "secret_vault") is True
    assert has_module_access(db, viewer, "remote_manager") is False


def test_dns_manager_is_available_on_a_fresh_install(db):
    assert DEFAULT_SITE_SETTINGS["dns_manager_enabled"] == "1"
    assert SITE_SETTING_KEYS["dns_manager_enabled"] == "1"
    dns_manager = next(module for module in MODULES if module.key == "dns_manager")
    assert module_is_enabled(db, dns_manager) is True

    admin = account(db, "fresh-admin@example.test", "admin")
    grant_all_registered_modules(db, admin)
    db.commit()
    assert "dns_manager" in accessible_module_keys(db, admin)


def test_contextual_module_administration_requires_admin_role_and_module_allocation(db):
    owner = account(db, "owner@example.test", "admin")
    editor = account(db, "editor@example.test", "editor")
    viewer = account(db, "viewer@example.test", "viewer")
    no_access_admin = account(db, "no-access@example.test", "admin")
    for user in (owner, editor, viewer):
        replace_module_access(db, user, {"asset_manager"}, owner)
    db.commit()

    owner_request = request_for(db, owner, "/data/categories")
    assert require_admin(owner_request, db) == owner
    assert require_internal_module(owner_request, db, owner, "hardware_assets") == "hardware_assets"

    for user in (editor, viewer):
        with pytest.raises(PermissionError, match="Admin access required"):
            require_admin(request_for(db, user, "/data/custom-fields"), db)

    denied_request = request_for(db, no_access_admin, "/data/categories")
    assert require_admin(denied_request, db) == no_access_admin
    with pytest.raises(PermissionError, match="Module access required"):
        require_internal_module(denied_request, db, no_access_admin, "hardware_assets")


def test_disabled_modules_are_not_assignable_or_exposed(db):
    admin = account(db, "admin@example.test", "admin")
    user = account(db, "user@example.test")
    db.add(RemoteManagerSetting(key="dns_manager_enabled", value=""))
    replace_module_access(db, user, {"dns_manager"}, admin)
    db.commit()
    assert db.query(UserModulePermission).filter_by(user_id=user.id, module_key="dns_manager").first() is None
    assert "dns_manager" not in accessible_module_keys(db, user)


def test_persisted_module_grants_remain_available_for_disabled_module_settings(db):
    user = account(db, "admin@example.test", "admin")
    db.add(UserModulePermission(user_id=user.id, module_key="dns_manager", allowed=True, created_by=user.id))
    db.add(RemoteManagerSetting(key="dns_manager_enabled", value=""))
    db.commit()
    assert "dns_manager" in granted_module_keys(db, user)
    assert "dns_manager" not in accessible_module_keys(db, user)


def test_direct_module_settings_tab_requires_specific_module_allocation(db):
    user = account(db, "admin@example.test", "admin")
    request = request_for(db, user, "/system/site-administration")
    request.scope["query_string"] = b"tab=module-dns-manager"
    with pytest.raises(PermissionError, match="Module access required"):
        require_module_settings_tab(request, db, user)
    event = db.query(AuditLog).filter_by(action="module_access_denied").one()
    assert event.entity_id == "dns_manager"
    assert event.status_code == 403


def test_existing_install_backfill_grants_every_registered_module(db):
    user = account(db, "legacy@example.test")
    grant_all_registered_modules(db, user)
    db.commit()
    stored = {
        row.module_key
        for row in db.query(UserModulePermission).filter_by(user_id=user.id, allowed=True).all()
    }
    # Security Centre is intentionally opt-in and must not be backfilled to
    # existing users during module registration or bootstrap.
    assert stored == set(MODULE_KEYS) - {"security_centre"}


def test_module_dependency_denies_and_audits_direct_url_access(db):
    user = account(db, "denied@example.test")
    request = request_for(db, user)
    with pytest.raises(PermissionError, match="Module access required"):
        require_module_access("secret_vault")(request, db)
    event = db.query(AuditLog).filter_by(action="module_access_denied").one()
    assert event.entity_id == "secret_vault"
    assert event.status_code == 403
    assert "denied@example.test" not in (event.detail or "")


def test_search_filter_drops_results_from_inaccessible_modules(db):
    admin = account(db, "admin@example.test", "admin")
    user = account(db, "search@example.test")
    replace_module_access(db, user, {"runbooks"}, admin)
    db.commit()
    results = [
        {"module_key": "runbooks", "title": "Firewall runbook"},
        {"module_key": "secret_vault", "title": "Firewall credential"},
        {"module_key": "dns_manager", "title": "Firewall DNS record"},
    ]
    assert filter_search_results(db, user, results) == [results[0]]


def test_every_registered_route_prefix_maps_to_its_stable_module_key():
    for module in MODULES:
        for prefix in module.path_prefixes:
            assert module_for_path(prefix) == module
            assert module_for_path(f"{prefix}/api/example") == module


def test_module_authorisation_runs_after_session_decoding():
    source = Path("app/main.py").read_text(encoding="utf-8")
    assert "enforce_registered_module_access" not in source


def test_every_browser_module_route_has_a_post_session_module_dependency():
    machine_route = "/infrastructure/vm-docker-manager/api/agent/checkin"
    for route in app.routes:
        path = getattr(route, "path", "")
        module = module_for_path(path)
        if not module or path == machine_route:
            continue
        calls = [dependency.call for dependency in route.dependant.dependencies]
        closure_values = {
            value
            for call in calls
            for cell in (getattr(call, "__closure__", None) or ())
            if isinstance((value := cell.cell_contents), str)
        }
        assert module.key in closure_values, f"{path} is missing the {module.key} module gate"


def test_remote_manager_settings_redirect_remains_admin_protected():
    route = next(
        route
        for route in app.routes
        if getattr(route, "path", "") == "/remote-manager/settings"
        and "GET" in (getattr(route, "methods", set()) or set())
    )
    calls = [dependency.call for dependency in route.dependant.dependencies]
    assert require_admin in calls
