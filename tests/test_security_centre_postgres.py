"""PostgreSQL-specific Security Centre lease acceptance tests.

The CI database is disposable and supplied through KAYA_TEST_POSTGRES_URL.
"""

from concurrent.futures import ThreadPoolExecutor
import os

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.session import Base
from app.models.models import SecurityCentreSource
from app.services.security_centre import acquire_lease, get_or_create_configuration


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
