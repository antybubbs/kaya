"""The sync-request migration upgrades and downgrades without losing sync state."""
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from app.db.session import Base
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


def _tables(url):
    engine = create_engine(url)
    try:
        return {name for name in inspect(engine).get_table_names() if name.startswith("security_") and not name.startswith("security_centre")}
    finally:
        engine.dispose()


def test_vulnerability_intelligence_only_adds_and_can_be_removed(database):
    """Existing settings and evidence survive an upgrade, a downgrade and another upgrade."""
    run_migration(database, "upgrade", AFTER)
    assert _tables(database) == set()
    _execute(database, "UPDATE security_centre_configurations SET lifecycle_state = 'active', retention_days = 45, configuration_generation = 9")
    _execute(database, "INSERT INTO security_centre_sources (id, source_key, provider_key, display_name, is_enabled, validation_state, capabilities_json, "
                       "network_scope_json, created_at, updated_at) VALUES (1, 'fixture', 'patchmon', 'Fixture', true, 'validated', '[]', '[]', '2026-01-01', '2026-01-01')")

    run_migration(database, "upgrade", "20261221_02")
    expected = {name for name in Base.metadata.tables if name.startswith("security_") and not name.startswith("security_centre")}
    later = {"security_vendor_notices"}  # added by 20261223_01
    assert _tables(database) == expected - later and len(expected - later) == 10
    row = _execute(database, "SELECT lifecycle_state, retention_days, configuration_generation, intelligence_enabled, catalogue_scope FROM security_centre_configurations")
    assert tuple(row)[:3] == ("active", 45, 9) and not row[3] and row[4] == "focused"  # off until an administrator turns it on
    run_migration(database, "upgrade", "head")  # the shape every later migration leaves must match the models
    assert _tables(database) == expected
    engine = create_engine(database)
    try:
        inspector = inspect(engine)
        for name in expected:
            model = Base.metadata.tables[name]
            assert {column["name"]: column["nullable"] for column in inspector.get_columns(name)} == {column.name: bool(column.nullable) for column in model.columns}
            assert {index["name"] for index in inspector.get_indexes(name)} >= {index.name for index in model.indexes}
    finally:
        engine.dispose()

    run_migration(database, "downgrade", AFTER)
    assert _tables(database) == set()
    assert tuple(_execute(database, "SELECT lifecycle_state, retention_days FROM security_centre_configurations")) == ("active", 45)
    assert tuple(_execute(database, "SELECT source_key FROM security_centre_sources")) == ("fixture",)
    run_migration(database, "upgrade", "20261221_02")
    assert _tables(database) == expected - later


def test_host_import_summaries_are_added_without_changing_stored_packages(database):
    """Existing imports get summaries from their own rows. A downgrade gives shared lists back to each import."""
    run_migration(database, "upgrade", "20261221_02")
    _execute(database, "INSERT INTO security_centre_sources (id, source_key, provider_key, display_name, is_enabled, validation_state, capabilities_json, "
                       "network_scope_json, created_at, updated_at) VALUES (1, 'fixture', 'patchmon', 'Fixture', true, 'validated', '[]', '[]', '2026-01-01', '2026-01-01')")
    _execute(database, "INSERT INTO security_centre_patchmon_hosts (id, source_id, provider_host_id, host_groups_json, system_info_json, stats_json, mapping_state, "
                       "created_at, updated_at) VALUES (1, 1, 'host-1', '[]', '{}', '{}', 'unmatched', '2026-01-01', '2026-01-01')")
    for snapshot in (1, 2, 3):
        _execute(database, "INSERT INTO security_centre_patchmon_snapshots (id, source_id, started_at, completed_at, status, host_count) "
                           f"VALUES ({snapshot}, 1, '2026-01-0{snapshot}', '2026-01-0{snapshot}', 'complete', 1)")
    rows = [(1, "openssl", True, '{"needs_update":true}'), (1, "bash", False, '{"needs_update":false}'), (2, "bash", False, '{"needs_update":false}')]
    for snapshot, name, security, evidence in rows:
        _execute(database, "INSERT INTO security_centre_patchmon_packages (snapshot_id, host_id, package_name, is_security_update, evidence_json, observed_at) "
                           f"VALUES ({snapshot}, 1, '{name}', {str(security).lower()}, '{evidence.replace(':', chr(92) + ':')}', '2026-01-01')")  # text() would read :true as a parameter

    run_migration(database, "upgrade", "20261221_03")
    summary = "SELECT COUNT(*), SUM(package_count), SUM(update_count), SUM(security_count), SUM(packages_snapshot_id) FROM security_centre_patchmon_host_imports"
    assert tuple(_execute(database, summary)) == (2, 3, 1, 1, 3)  # snapshot 3 had no packages: no evidence, as before
    assert tuple(_execute(database, "SELECT COUNT(*) FROM security_centre_patchmon_packages")) == (3,)
    # Kaya then records import 3 as reusing import 2's list.
    _execute(database, "INSERT INTO security_centre_patchmon_host_imports (snapshot_id, host_id, packages_snapshot_id, package_count, update_count, security_count) "
                       "VALUES (3, 1, 2, 1, 0, 0)")

    run_migration(database, "downgrade", "20261221_02")
    assert tuple(_execute(database, "SELECT COUNT(*) FROM security_centre_patchmon_packages WHERE snapshot_id = 3 AND package_name = 'bash'")) == (1,)
    assert tuple(_execute(database, "SELECT COUNT(*) FROM security_centre_patchmon_packages")) == (4,)
    run_migration(database, "upgrade", "20261221_03")
    assert tuple(_execute(database, "SELECT COUNT(*) FROM security_centre_patchmon_host_imports")) == (3,)


def test_host_retirement_only_adds_and_can_be_removed(database):
    """20261230_01 leaves every host active, with its evidence, in both directions."""
    run_migration(database, "upgrade", "20261223_01")
    _execute(database, "INSERT INTO security_centre_sources (id, source_key, provider_key, display_name, is_enabled, validation_state, capabilities_json, "
                       "network_scope_json, created_at, updated_at) VALUES (1, 'fixture', 'patchmon', 'Fixture', true, 'validated', '[]', '[]', '2026-01-01', '2026-01-01')")
    _execute(database, "INSERT INTO security_centre_patchmon_hosts (id, source_id, provider_host_id, host_groups_json, system_info_json, stats_json, mapping_state, "
                       "created_at, updated_at) VALUES (1, 1, 'host-1', '[]', '{}', '{}', 'unmatched', '2026-01-01', '2026-01-01')")
    _execute(database, "INSERT INTO security_centre_patchmon_snapshots (id, source_id, started_at, completed_at, status, host_count) "
                       "VALUES (1, 1, '2026-01-01', '2026-01-01', 'complete', 1)")
    _execute(database, "INSERT INTO security_centre_patchmon_packages (snapshot_id, host_id, package_name, is_security_update, evidence_json, observed_at) "
                       "VALUES (1, 1, 'bash', false, '{}', '2026-01-01')")
    run_migration(database, "upgrade", "20261230_01")
    assert tuple(_execute(database, "SELECT retired_at, reported_again_at FROM security_centre_patchmon_hosts")) == (None, None)
    _execute(database, "UPDATE security_centre_patchmon_hosts SET retired_at = '2026-01-02'")
    _execute(database, "INSERT INTO security_centre_deleted_hosts (source_id, provider_host_id, name, deleted_at) VALUES (1, 'host-2', 'Gone', '2026-01-02')")
    run_migration(database, "downgrade", "20261223_01")
    kept = "SELECT (SELECT COUNT(*) FROM security_centre_patchmon_hosts), (SELECT COUNT(*) FROM security_centre_patchmon_packages)"
    assert tuple(_execute(database, kept)) == (1, 1)
    run_migration(database, "upgrade", "20261230_01")
    assert tuple(_execute(database, kept)) == (1, 1)
    assert tuple(_execute(database, "SELECT COUNT(*) FROM security_centre_deleted_hosts")) == (0,)


def test_remediation_columns_keep_every_finding_and_its_history(database):
    """20261223_01 only adds. Existing findings read as source-level matches until matching runs again."""
    run_migration(database, "upgrade", "20261222_01")
    _execute(database, "INSERT INTO security_centre_sources (id, source_key, provider_key, display_name, is_enabled, validation_state, capabilities_json, "
                       "network_scope_json, created_at, updated_at) VALUES (1, 'fixture', 'patchmon', 'Fixture', true, 'validated', '[]', '[]', '2026-01-01', '2026-01-01')")
    _execute(database, "INSERT INTO security_inventory_subjects (id, source_id, external_id, coverage, package_count, identified_count, kernel_fixed_cves, "
                       "kernel_open_cves) VALUES (1, 1, 'minimal', 'checked', 1, 1, 0, 0)")
    _execute(database, "INSERT INTO security_findings (id, subject_id, cve_id, detector, component, package_name, needs_subscription, state, reason, "
                       "first_seen_at, last_seen_at) VALUES (5, 1, 'CVE-2026-151128', 'kaya', 'perl', 'perl-base', false, 'confirmed', 'essential', "
                       "'2026-12-01', '2026-12-20')")
    _execute(database, "INSERT INTO security_advisories (feed_key, generation, release, source_name, cve_id, status, needs_subscription) "
                       "VALUES ('debian_security', 1, '12', 'perl', 'CVE-2026-151128', 'open', false)")

    run_migration(database, "upgrade", "20261223_01")
    row = _execute(database, "SELECT id, state, exposure, package_name, first_seen_at, resolved_at FROM security_findings")
    assert tuple(row)[:4] == (5, "confirmed", "source", "perl-base") and str(row[4]).startswith("2026-12-01") and row[5] is None
    assert tuple(_execute(database, "SELECT deferral, vendor_bug FROM security_advisories")) == (None, None)
    assert "security_vendor_notices" in _tables(database)

    run_migration(database, "downgrade", "20261222_01")
    assert "security_vendor_notices" not in _tables(database)
    assert tuple(_execute(database, "SELECT id, state, package_name FROM security_findings")) == (5, "confirmed", "perl-base")
    engine = create_engine(database)
    try:
        assert "exposure" not in {column["name"] for column in inspect(engine).get_columns("security_findings")}
    finally:
        engine.dispose()
    run_migration(database, "upgrade", "20261223_01")
    assert tuple(_execute(database, "SELECT exposure FROM security_findings")) == ("source",)


def test_every_existing_host_is_matched_once_more_and_keeps_its_findings(database):
    """20261230_02 only adds. Hosts that an interrupted run missed before the upgrade are checked too."""
    run_migration(database, "upgrade", "20261230_01")
    _execute(database, "INSERT INTO security_centre_sources (id, source_key, provider_key, display_name, is_enabled, validation_state, capabilities_json, "
                       "network_scope_json, created_at, updated_at) VALUES (1, 'fixture', 'patchmon', 'Fixture', true, 'validated', '[]', '[]', '2026-01-01', '2026-01-01')")
    _execute(database, "INSERT INTO security_inventory_subjects (id, source_id, external_id, coverage, package_count, identified_count, kernel_fixed_cves, "
                       "kernel_open_cves, inventory_hash) VALUES (1, 1, 'minimal', 'checked', 1, 1, 0, 0, 'fixture')")
    _execute(database, "INSERT INTO security_findings (id, subject_id, cve_id, detector, component, package_name, needs_subscription, state, reason, "
                       "first_seen_at, last_seen_at) VALUES (5, 1, 'CVE-2026-151128', 'kaya', 'perl', 'perl-base', false, 'confirmed', 'essential', "
                       "'2026-12-01', '2026-12-20')")
    kept = "SELECT f.id, f.state, s.coverage, s.inventory_hash FROM security_findings f JOIN security_inventory_subjects s ON s.id = f.subject_id"
    run_migration(database, "upgrade", "20261230_02")
    assert bool(_execute(database, "SELECT findings_pending FROM security_inventory_subjects")[0]) is True
    assert tuple(_execute(database, kept)) == (5, "confirmed", "checked", "fixture")
    run_migration(database, "downgrade", "20261230_01")
    assert tuple(_execute(database, kept)) == (5, "confirmed", "checked", "fixture")
    run_migration(database, "upgrade", "20261230_02")
    assert tuple(_execute(database, kept)) == (5, "confirmed", "checked", "fixture")
