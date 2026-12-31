"""Suite-wide test isolation.  Test infrastructure only; no production code."""

from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

from app.db.session import Base
import app.models.models  # noqa: F401  (registers every table on Base.metadata)

# SQLAlchemy's create_all() on PostgreSQL adds foreign keys that form cycles
# (dns_providers -> ha_clusters -> ha_nodes) with ALTER, and does so by setting
# a "_create_rule" on those shared ForeignKeyConstraint objects.  That change
# persists on the global metadata, so any later SQLite create_all() silently
# omits the foreign keys.  Record the original rules once and put them back
# after every test so PostgreSQL tests cannot change other tests' schemas.
_ORIGINAL_CREATE_RULES = {
    constraint: constraint._create_rule
    for table in Base.metadata.tables.values()
    for constraint in table.foreign_key_constraints
}


@pytest.fixture(autouse=True)
def _restore_shared_metadata_create_rules():
    yield
    from app.services import ha_evaluation_queue

    ha_evaluation_queue.reset()  # signalled clusters must not leak between tests
    for constraint, rule in _ORIGINAL_CREATE_RULES.items():
        if constraint._create_rule is not rule:
            constraint._create_rule = rule


POSTGRES_URL = os.environ.get("KAYA_TEST_POSTGRES_URL")


@pytest.fixture(scope="session")
def security_centre_postgres_schema():
    """A schema of its own in the disposable test database, so other tests' tables are never touched."""
    schema = f"security_centre_tests_{os.getpid()}"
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


@pytest.fixture(params=["sqlite", *(["postgres"] if POSTGRES_URL else [])])
def security_centre_engine(request):
    """An empty database. Tests also run on PostgreSQL when a disposable one is configured."""
    if request.param == "postgres":
        engine = request.getfixturevalue("security_centre_postgres_schema")
        tables = ", ".join(f'"{name}"' for name in Base.metadata.tables)
        with engine.begin() as connection:
            connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        yield engine
        return
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()
