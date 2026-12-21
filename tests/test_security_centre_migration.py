"""The sync-request migration upgrades and downgrades without losing sync state."""
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from app.models.models import SecurityCentreSyncState
from scripts.kaya_test_migrations import run_migration

TABLE = "security_centre_sync_states"
BEFORE, AFTER = "20261107_04", "20261221_01"
ADDED = {"requested_at", "progress_done", "progress_total"}
POSTGRES_URL = os.environ.get("KAYA_TEST_POSTGRES_URL")


@pytest.fixture(params=["sqlite", *(["postgres"] if POSTGRES_URL else [])])
def database(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        yield f"sqlite:///{(tmp_path / 'kaya-test.db').as_posix()}"
        return
    name = f"kaya_test_{uuid4().hex[:8]}"
    admin = create_engine(POSTGRES_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        address = connection.execute(text("SELECT inet_server_addr()::text")).scalar() or ""
        connection.execute(text(f"CREATE DATABASE {name}"))
    monkeypatch.setenv("KAYA_TEST_POSTGRES_CONTAINER", "1")
    monkeypatch.setenv("KAYA_TEST_POSTGRES_SERVER_ADDR", address.split("/")[0])
    try:
        yield make_url(POSTGRES_URL).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as connection:
            connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        admin.dispose()


def _shape(url):
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        return (
            {column["name"]: column["nullable"] for column in inspector.get_columns(TABLE)},
            {index["name"] for index in inspector.get_indexes(TABLE)},
            {constraint["name"] for constraint in inspector.get_unique_constraints(TABLE)},
        )
    finally:
        engine.dispose()


def _execute(url, statement):
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            result = connection.execute(text(statement))
            return result.one() if result.returns_rows else None
    finally:
        engine.dispose()


def test_upgrade_and_downgrade_keep_existing_state(database):
    run_migration(database, "upgrade", BEFORE)
    original = _shape(database)
    _execute(database, "INSERT INTO security_centre_sources (id, source_key, provider_key, display_name, is_enabled, "
                       "validation_state, capabilities_json, network_scope_json, created_at, updated_at) VALUES "
                       "(1, 'fixture', 'patchmon', 'Fixture', true, 'validated', '[]', '[]', '2026-01-01', '2026-01-01')")
    _execute(database, f"INSERT INTO {TABLE} (source_id, checkpoint_cursor, lease_generation, configuration_generation, "
                       "failure_count, updated_at) VALUES (1, 'kept', 7, 3, 2, '2026-01-01')")

    run_migration(database, "upgrade", AFTER)
    columns, indexes, constraints = _shape(database)
    assert set(columns) == {column.name for column in SecurityCentreSyncState.__table__.columns}
    assert set(columns) - set(original[0]) == ADDED and all(columns[name] for name in ADDED)
    assert (indexes, constraints) == original[1:]
    row = _execute(database, f"SELECT checkpoint_cursor, requested_at, progress_done, progress_total FROM {TABLE}")
    assert tuple(row) == ("kept", None, None, None)
    _execute(database, f"UPDATE {TABLE} SET requested_at = '2026-01-02', progress_done = 1, progress_total = 2")

    run_migration(database, "downgrade", BEFORE)
    assert _shape(database) == original
    row = _execute(database, f"SELECT checkpoint_cursor, lease_generation, failure_count FROM {TABLE}")
    assert tuple(row) == ("kept", 7, 2)

    run_migration(database, "upgrade", AFTER)
    assert set(_shape(database)[0]) - set(original[0]) == ADDED
