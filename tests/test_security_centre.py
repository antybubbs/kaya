from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.models import SecurityCentreSource, SecurityCentreSyncState, User
from app.services.modules import MODULES, accessible_module_keys, grant_all_registered_modules, has_module_access, module_is_enabled, replace_module_access
from app.services.security_centre import (
    acquire_lease,
    complete_lease,
    get_or_create_configuration,
    lease_is_current,
    mark_restored_requires_revalidation,
    redacted_source,
    save_source,
    set_source_enabled,
    update_configuration,
)
from app.routers import security_centre


@pytest.fixture()
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def _admin(db):
    user = User(email="admin-security@example.invalid", role="admin", is_active=True)
    db.add(user)
    db.flush()
    return user


@pytest.fixture()
def configuration_client(db):
    app = FastAPI()
    app.include_router(security_centre.router)
    app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parents[1] / "app/static"), name="static")
    app.add_api_route("/manifest.webmanifest", lambda: {}, name="manifest")
    admin = _admin(db)
    db.commit()
    app.dependency_overrides[security_centre.get_db] = lambda: db
    app.dependency_overrides[security_centre.require_admin] = lambda: admin

    @app.middleware("http")
    async def test_session(request, call_next):
        request.scope["session"] = {"csrf_token": "fixture-csrf"}
        return await call_next(request)

    with TestClient(app, follow_redirects=False) as client:
        yield client


@pytest.mark.parametrize("suffix", ["", "/test"])
def test_mixed_case_patchmon_configuration(db, configuration_client, monkeypatch, suffix):
    from app.services import patchmon

    monkeypatch.setattr(patchmon, "_resolved_addresses", lambda _: ("93.184.216.34",))
    monkeypatch.setattr(patchmon.PatchMonClient, "hosts", lambda self: [])
    data = dict(provider_key="  PaTcHMoN ", source_key="mixed", display_name="Fixture",
                api_key="patchmon_ae_fixture", api_secret="synthetic-only", csrf_token="fixture-csrf")
    path = "/system/site-administration/security-centre" + suffix
    with monkeypatch.context() as guard:
        guard.setattr(patchmon, "_resolved_addresses", lambda _: pytest.fail("DNS before provider validation"))
        response = configuration_client.post(path, data={**data, "provider_key": "UnknownProvider",
                                                         "endpoint_url": "https://example.invalid"})
        assert response.status_code == 422
        assert db.query(SecurityCentreSource).count() == 0
    for url in ("https://user:private-marker@example.invalid", "https://example.invalid/?key=private-marker"):
        response = configuration_client.post(path, data={**data, "endpoint_url": url})
        assert response.status_code == 422
        assert "private-marker" not in response.text and "synthetic-only" not in response.text
        assert db.query(SecurityCentreSource).count() == 0

    response = configuration_client.post(path, data={**data, "endpoint_url": "https://example.invalid/"})
    assert response.status_code == 303
    source = db.query(SecurityCentreSource).one()
    assert source.provider_key == "patchmon" and source.endpoint_url == "https://example.invalid"
    assert source.encrypted_credentials and "synthetic-only" not in source.encrypted_credentials
    original = source.encrypted_credentials
    monkeypatch.setattr(patchmon, "_resolved_addresses", lambda _: ("127.0.0.1",))
    for url in ("https://blocked.invalid", "https://user:private-marker@example.invalid"):
        response = configuration_client.post(path, data={**data, "endpoint_url": url,
                                                         "api_secret": "replacement-fixture"})
        assert response.status_code == 422
        assert "private-marker" not in response.text and "replacement-fixture" not in response.text
        db.expire_all()
        stored = db.query(SecurityCentreSource).one()
        assert stored.endpoint_url == "https://example.invalid"
        assert stored.encrypted_credentials == original


@pytest.mark.parametrize("provider", [" PaTchMon ", "PATCHMON", "Graylog"])
def test_persistence_rejects_url_before_mutating_source(db, provider):
    fields = dict(provider_key=provider, display_name="Fixture", enabled=False)
    source = save_source(db, **fields, source_key="existing", credentials="fake-original",
                         endpoint_url="https://original.invalid")
    db.commit()
    original = source.encrypted_credentials
    generation = get_or_create_configuration(db).configuration_generation
    for key in ("new", "existing"):
        with pytest.raises(ValueError, match="embedded credentials"):
            save_source(db, **fields, source_key=key, credentials="fake-replacement",
                        endpoint_url="https://user:synthetic@example.invalid")
    # Commit deliberately: the service must be safe even if its caller catches the error.
    db.commit()
    stored = db.query(SecurityCentreSource).one()
    assert stored.endpoint_url == "https://original.invalid"
    assert stored.encrypted_credentials == original
    assert get_or_create_configuration(db).configuration_generation == generation


def test_security_centre_is_disabled_without_active_configuration(db):
    module = next(module for module in MODULES if module.key == "security_centre")
    assert not module_is_enabled(db, module)


def test_security_centre_is_not_auto_granted_to_existing_users(db):
    user = _admin(db)
    grant_all_registered_modules(db, user)
    assert not any(row.module_key == "security_centre" and row.allowed for row in user.module_permissions)


def test_security_centre_permission_is_explicitly_grantable_and_revocable(db):
    admin = _admin(db)
    user = User(email="security-viewer@example.invalid", role="viewer", is_active=True)
    db.add(user)
    db.flush()
    configuration = get_or_create_configuration(db)
    configuration.lifecycle_state = "active"
    replace_module_access(db, user, {"security_centre"}, admin)
    db.commit()
    assert has_module_access(db, user, "security_centre")
    assert "security_centre" in accessible_module_keys(db, user)
    replace_module_access(db, user, set(), admin)
    db.commit()
    assert not has_module_access(db, user, "security_centre")


def test_credentials_are_encrypted_and_redacted(db):
    source = save_source(db, provider_key="patchmon", display_name="PatchMon Lab", source_key="patchmon_lab", enabled=True, credentials="fake-token-only")
    db.commit()
    assert source.encrypted_credentials and "fake-token-only" not in source.encrypted_credentials
    view = redacted_source(source)
    assert "encrypted_credentials" not in view
    assert view["has_credentials"] is True


def test_activation_requires_validated_source(db):
    admin = _admin(db)
    save_source(db, provider_key="wazuh", display_name="Synthetic Wazuh", source_key="wazuh_test", enabled=True, credentials="fake-token")
    with pytest.raises(ValueError, match="validated"):
        update_configuration(db, actor=admin, sync_interval_seconds=3600, retention_days=90, enabled=True)


def test_lease_is_exclusive_and_stale_workers_are_fenced(db):
    _admin(db)
    source = save_source(db, provider_key="graylog", display_name="Synthetic Graylog", source_key="graylog_test", enabled=True, credentials="fake-token")
    source.validation_state = "validated"
    source.validation_method = "production_provider"
    set_source_enabled(db, source.id, True)
    config = get_or_create_configuration(db)
    config.lifecycle_state = "active"
    db.commit()
    first = acquire_lease(db, source.id, "worker-a")
    db.commit()
    assert first and acquire_lease(db, source.id, "worker-b") is None
    assert lease_is_current(db, first)
    config.configuration_generation += 1
    db.commit()
    assert not lease_is_current(db, first)
    assert not complete_lease(db, first, checkpoint_cursor="should-not-write")


def test_restore_requires_revalidation_before_polling(db):
    source = save_source(db, provider_key="patchmon", display_name="Synthetic PatchMon", source_key="patchmon_restore", enabled=True, credentials="fake-token")
    source.validation_state = "validated"
    source.validation_method = "production_provider"
    set_source_enabled(db, source.id, True)
    config = get_or_create_configuration(db)
    config.lifecycle_state = "active"
    db.commit()
    lease = acquire_lease(db, source.id, "worker-before-restore")
    db.commit()
    restored = mark_restored_requires_revalidation(db)
    db.commit()
    assert restored.lifecycle_state == "revalidation_required"
    assert source.validation_state == "pending"
    assert source.validation_method is None
    assert source.last_validated_at is None
    assert source.validation_error == "Restore requires provider revalidation."
    assert not complete_lease(db, lease, checkpoint_cursor="stale-after-restore")
    assert acquire_lease(db, source.id, "worker-after-restore") is None


def test_expired_lease_recovers_and_checkpoint_commits_only_for_current_owner(db):
    source = save_source(db, provider_key="wazuh", display_name="Lease recovery", source_key="lease_recovery", enabled=True, credentials="fake-token")
    source.validation_state = "validated"
    source.validation_method = "production_provider"
    set_source_enabled(db, source.id, True)
    config = get_or_create_configuration(db)
    config.lifecycle_state = "active"
    db.commit()
    first = acquire_lease(db, source.id, "expired-worker", lease_seconds=60)
    db.commit()
    db.execute(update(SecurityCentreSyncState).where(SecurityCentreSyncState.source_id == source.id).values(lease_expires_at=datetime.utcnow() - timedelta(seconds=1)))
    db.commit()
    second = acquire_lease(db, source.id, "recovered-worker", lease_seconds=60)
    db.commit()
    assert first and second and second.lease_generation > first.lease_generation
    assert not complete_lease(db, first, checkpoint_cursor="stale-cursor")
    assert complete_lease(db, second, checkpoint_cursor="cursor-2")
    db.commit()
    assert db.get(SecurityCentreSyncState, second.source_id).checkpoint_cursor == "cursor-2"


def test_synthetic_validation_cannot_activate_security_centre(db):
    admin = _admin(db)
    source = save_source(db, provider_key="cve_catalogue", display_name="Synthetic Catalogue", source_key="synthetic_catalogue", enabled=True, credentials="fake-token")
    source.validation_state = "validated"
    source.validation_method = "synthetic_test"
    with pytest.raises(ValueError, match="validated"):
        update_configuration(db, actor=admin, sync_interval_seconds=3600, retention_days=90, enabled=True)


def test_only_production_validation_can_activate_and_expose_the_module(db):
    admin = _admin(db)
    source = save_source(db, provider_key="patchmon", display_name="Validated provider", source_key="validated_provider", enabled=True, credentials="fake-token")
    source.validation_state = "validated"
    source.validation_method = "production_provider"
    set_source_enabled(db, source.id, True)
    configuration = update_configuration(db, actor=admin, sync_interval_seconds=3600, retention_days=90, enabled=True)
    db.commit()
    module = next(module for module in MODULES if module.key == "security_centre")
    assert configuration.lifecycle_state == "active"
    assert module_is_enabled(db, module)


def test_editing_a_source_does_not_change_security_centre_lifecycle(db):
    admin = _admin(db)
    source = save_source(db, provider_key="patchmon", display_name="Validated provider", source_key="lifecycle_source", enabled=True, credentials="fake-token")
    source.validation_state = "validated"
    source.validation_method = "production_provider"
    set_source_enabled(db, source.id, True)
    configuration = update_configuration(db, actor=admin, sync_interval_seconds=3600, retention_days=90, enabled=True)
    db.commit()
    save_source(db, provider_key="patchmon", display_name="Edited provider", source_key="lifecycle_source", enabled=True, credentials="rotated-fake-token")
    configuration = get_or_create_configuration(db)
    assert configuration.lifecycle_state == "active"
    assert db.get(SecurityCentreSource, source.id).is_enabled is False


def test_malformed_source_input_and_credential_rotation_are_safe(db, monkeypatch):
    with pytest.raises(ValueError):
        save_source(db, provider_key="file://attacker.invalid", display_name="Bad", source_key="bad", enabled=True, credentials="fake")
    source = save_source(db, provider_key="graylog", display_name="Rotation", source_key="rotation", enabled=True, credentials="first-fake-token")
    first_ciphertext = source.encrypted_credentials
    save_source(db, provider_key="graylog", display_name="Rotation", source_key="rotation", enabled=True, credentials="second-fake-token")
    assert source.encrypted_credentials != first_ciphertext
    monkeypatch.setattr("app.services.security_centre.encrypt_secret", lambda _value: (_ for _ in ()).throw(ValueError("encryption unavailable")))
    with pytest.raises(ValueError, match="encryption unavailable"):
        save_source(db, provider_key="graylog", display_name="Rotation", source_key="rotation", enabled=True, credentials="third-fake-token")


def test_security_centre_routes_are_server_side_gated_and_have_no_api_surface():
    routes = {route.path: route for route in security_centre.router.routes}
    assert "/security-centre" in routes
    assert "/system/site-administration/security-centre" in routes
    assert not any(path.startswith("/api/") for path in routes)
    overview_dependencies = routes["/security-centre"].dependant.dependencies
    assert any(
        any(getattr(cell, "cell_contents", None) == "security_centre" for cell in (getattr(dep.call, "__closure__", None) or ()))
        for dep in overview_dependencies
    )
    configuration_dependencies = routes["/system/site-administration/security-centre"].dependant.dependencies
    assert any(getattr(dep.call, "__name__", "") == "require_admin" for dep in configuration_dependencies)
    source = open("app/routers/security_centre.py", encoding="utf-8").read()
    assert "validate_csrf_token(request, csrf_token)" in source


def test_security_centre_configuration_is_reachable_from_site_administration():
    settings = Path("app/templates/settings.html").read_text(encoding="utf-8")
    admin = Path("app/templates/admin.html").read_text(encoding="utf-8")
    sidebar = Path("app/templates/base.html").read_text(encoding="utf-8")
    assert 'href="/system/site-administration/security-centre"' in settings
    assert "{% if user.role == 'admin' %}<a href=\"/system/site-administration/security-centre\"" in settings
    assert 'data-settings-child-tab="security-centre"' not in settings
    assert "/system/site-administration/security-centre" not in admin
    assert "{% if 'security_centre' in module_access %}" in sidebar
    assert 'href="/security-centre"><span class="nav-label">Overview</span></a>' in sidebar
    assert "/security-centre/vulnerabilities" in sidebar and "/security-centre/threat-intelligence" in sidebar
    for path in ("/security-centre/threats-events", "/security-centre/asset-security"):
        assert path not in sidebar
    assert "/security-centre/patch-compliance" in sidebar
