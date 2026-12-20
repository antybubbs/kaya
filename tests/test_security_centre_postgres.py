"""PostgreSQL-specific Security Centre lease acceptance tests.

The CI database is disposable and supplied through KAYA_TEST_POSTGRES_URL.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, update
from sqlalchemy.orm import Session

from app.db.session import Base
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
            source_key="postgres_concurrent_source",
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
