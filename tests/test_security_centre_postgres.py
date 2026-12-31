"""PostgreSQL-specific Security Centre lease acceptance tests.

The CI database is disposable and supplied through KAYA_TEST_POSTGRES_URL.
"""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
from datetime import datetime, timedelta
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, update
from sqlalchemy.orm import Session

from app.db.session import Base
from app.routers import security_centre as routes
from app.services.patchmon import PatchMonClient, PatchMonError, sync_patchmon_source, encode_patchmon_credentials
from app.services.security_centre import set_source_enabled
from app.models.models import SecurityCentrePatchMonSnapshot, SecurityCentrePatchMonHost, SecurityCentrePatchMonPackage
from app.models.models import SecurityCentreSource, SecurityCentreSyncState
from app.services.security_centre import (
    acquire_lease,
    complete_lease,
    get_or_create_configuration,
    mark_restored_requires_revalidation,
)


@pytest.fixture()
def postgres_engine():
    url = os.environ.get("KAYA_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("KAYA_TEST_POSTGRES_URL is not configured")
    engine = create_engine(url, pool_size=4, max_overflow=0, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


def test_concurrent_postgres_lease_claim_has_one_owner(postgres_engine):
    with Session(postgres_engine) as db:
        configuration = get_or_create_configuration(db)
        configuration.lifecycle_state = "active"
        source = SecurityCentreSource(
            source_key=f"postgres_concurrent_{uuid4().hex}",
            provider_key="patchmon",
            display_name="Synthetic PostgreSQL source",
            is_enabled=True,
            validation_state="validated",
            validation_method="production_provider",
            encrypted_credentials="synthetic-ciphertext",
        )
        db.add(source)
        db.commit()
        source_id = source.id

    def claim(worker_id):
        with Session(postgres_engine) as db:
            lease = acquire_lease(db, source_id, worker_id, lease_seconds=60)
            db.commit()
            return lease

    with ThreadPoolExecutor(max_workers=2) as pool:
        leases = list(pool.map(claim, ("postgres-worker-a", "postgres-worker-b")))
    assert sum(lease is not None for lease in leases) == 1


def _active_source(db: Session) -> int:
    configuration = get_or_create_configuration(db)
    configuration.lifecycle_state = "active"
    source = SecurityCentreSource(
        source_key=f"postgres_{uuid4().hex}",
        provider_key="patchmon",
        display_name="Synthetic PostgreSQL source",
        is_enabled=True,
        validation_state="validated",
        validation_method="production_provider",
        encrypted_credentials="synthetic-ciphertext",
    )
    db.add(source)
    db.commit()
    return source.id


def test_postgres_lease_expiry_recovery_and_checkpoint_fencing(postgres_engine):
    with Session(postgres_engine) as db:
        source_id = _active_source(db)
        first = acquire_lease(db, source_id, "postgres-expired-worker", lease_seconds=60)
        db.commit()
        assert first is not None

    with Session(postgres_engine) as db:
        db.execute(
            update(SecurityCentreSyncState)
            .where(SecurityCentreSyncState.source_id == source_id)
            .values(lease_expires_at=datetime.utcnow() - timedelta(seconds=1))
        )
        db.commit()
        second = acquire_lease(db, source_id, "postgres-recovered-worker", lease_seconds=60)
        db.commit()
        assert second is not None and second.lease_generation > first.lease_generation

    with Session(postgres_engine) as db:
        assert not complete_lease(db, first, checkpoint_cursor="stale-postgres-cursor")
        assert complete_lease(db, second, checkpoint_cursor="current-postgres-cursor")
        db.commit()
        state = db.query(SecurityCentreSyncState).filter_by(source_id=source_id).one()
        assert state.checkpoint_cursor == "current-postgres-cursor"


def test_postgres_configuration_change_and_restore_fence_polling(postgres_engine):
    with Session(postgres_engine) as db:
        source_id = _active_source(db)
        lease = acquire_lease(db, source_id, "postgres-config-worker", lease_seconds=60)
        db.commit()
        assert lease is not None

    with Session(postgres_engine) as db:
        configuration = get_or_create_configuration(db)
        configuration.lifecycle_state = "paused"
        configuration.configuration_generation += 1
        db.commit()
        assert not complete_lease(db, lease, checkpoint_cursor="stale-after-config-change")

    with Session(postgres_engine) as db:
        configuration = mark_restored_requires_revalidation(db)
        db.commit()
        assert configuration.lifecycle_state == "revalidation_required"
        source = db.get(SecurityCentreSource, source_id)
        assert source.validation_state == "pending"
        assert source.validation_method is None
        assert source.last_validated_at is None
        assert acquire_lease(db, source_id, "postgres-after-restore") is None


@pytest.fixture()
def provider(postgres_engine, monkeypatch):
    monkeypatch.setattr("app.services.patchmon._resolved_addresses", lambda host: ["93.184.216.34"])
    with Session(postgres_engine) as db:
        source_id = _active_source(db)
        source = db.get(SecurityCentreSource, source_id)
        source.endpoint_url = "https://patchmon.example.invalid"
        source.encrypted_credentials = encode_patchmon_credentials("patchmon_ae_fixture", "synthetic")
        db.commit()
    return source_id


def provider_response(client, path, params=None):
    host = {"id": "550e8400-e29b-41d4-a716-446655440000", "hostname": "web01.example.invalid"}
    if path.endswith("/hosts"):
        assert params == {"include": "stats"}
        return {"hosts": [{**host, "host_groups": [{"id": "660e8400-e29b-41d4-a716-446655440001", "name": "Production"}],
                           "status": "active", "effective_status": "active", "reporting_state": "reporting",
                           "update_state": "security_required", "updates_count": 1, "security_updates_count": 1,
                           "total_packages": 1, "needs_reboot": False}], "total": 1}
    return {"host": host, "total": 1, "packages": [{"name": "openssl", "current_version": "1",
            "available_version": "2", "needs_update": True, "is_security_update": True}]}


@pytest.mark.parametrize("action", ["disable", "restore", "expire", "edit", "validation"])
def test_inflight_provider_write_is_fenced(postgres_engine, provider, monkeypatch, action):
    started, resume = Event(), Event()

    def paused(client, path, params=None):
        started.set()
        assert resume.wait(15)
        return provider_response(client, path, params)

    monkeypatch.setattr(PatchMonClient, "_get_json", paused)
    monkeypatch.setattr(routes, "validate_csrf_token", lambda *_: None)
    monkeypatch.setattr(routes, "_configuration_context", lambda *args, **kwargs: kwargs)
    monkeypatch.setattr(routes, "templates", type("Renderer", (), {"TemplateResponse": staticmethod(lambda *a, **kw: kw)}))

    def worker():
        with Session(postgres_engine) as db:
            if action == "validation":
                key = db.get(SecurityCentreSource, provider).source_key
                return routes.test_connection(None, provider_key="patchmon", source_key=key, display_name="test",
                                              api_key="", api_secret="", endpoint_url="", network_scope="",
                                              ca_bundle="", new_source=False, csrf_token="", db=db, user=None)
            return sync_patchmon_source(db, provider, "inflight")

    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(worker)
        try:
            assert started.wait(10)
            with Session(postgres_engine) as db:
                if action == "disable":
                    set_source_enabled(db, provider, False)
                elif action in ("restore", "validation"):
                    mark_restored_requires_revalidation(db)
                elif action == "edit":
                    get_or_create_configuration(db).configuration_generation += 1
                else:
                    db.query(SecurityCentreSyncState).filter_by(source_id=provider).update(
                        {"lease_expires_at": datetime.utcnow() - timedelta(seconds=1)})
                db.commit()
        finally:
            resume.set()
        result = task.result()
    with Session(postgres_engine) as db:
        if action == "validation":
            assert result["status_code"] == 422
            assert db.get(SecurityCentreSource, provider).validation_state == "pending"
        else:
            assert result["status"] == "fenced"
            assert db.query(SecurityCentreSyncState).filter_by(source_id=provider).one().checkpoint_cursor is None
        assert not db.query(SecurityCentrePatchMonSnapshot).filter_by(source_id=provider).count()
        assert not db.query(SecurityCentrePatchMonHost).filter_by(source_id=provider).count()


def test_provider_failure_backoff_and_recovery(postgres_engine, provider, monkeypatch):
    def failed(*args, **kwargs):
        raise PatchMonError("Synthetic provider failure")

    monkeypatch.setattr(PatchMonClient, "_get_json", failed)
    with Session(postgres_engine) as db:
        assert sync_patchmon_source(db, provider, "failed")["status"] == "failed"
        state = db.query(SecurityCentreSyncState).filter_by(source_id=provider).one()
        assert state.failure_count == 1 and state.next_attempt_at > datetime.utcnow()
        assert sync_patchmon_source(db, provider, "early")["status"] == "not_claimed"
        state.next_attempt_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
        monkeypatch.setattr(PatchMonClient, "_get_json", provider_response)
        result = sync_patchmon_source(db, provider, "recovered")
        assert result["status"] == "complete"
    with Session(postgres_engine) as db:
        state = db.query(SecurityCentreSyncState).filter_by(source_id=provider).one()
        assert state.failure_count == 0 and state.next_attempt_at is None
        assert state.checkpoint_cursor == str(result["snapshot_id"])
        assert db.query(SecurityCentrePatchMonPackage).filter_by(snapshot_id=result["snapshot_id"]).one().package_name == "openssl"
