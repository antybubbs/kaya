"""A restored or copied database pauses Security Centre until an administrator revalidates it.

Also checks what the PostgreSQL backup leaves out: only data Kaya can download or work out again.
"""
import asyncio
import json
from pathlib import Path
import re

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.models.models import (
    AuditLog, Base, SecurityCentreSource, SecurityCentreSyncState, SecurityFinding,
)
from app.services import security_centre_restore as restore
from app.services.security_centre import acquire_lease, get_or_create_configuration, request_sync, update_configuration
from app.services.vulnerability import feeds, worker
from app.services.vulnerability.cleanup import DOWNLOADED
from tests.vulnerability_support import kaya  # noqa: F401 - fixture

OLD = {"openssh-server": ("1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.5"), "libglib2.0-0t64": "2.80.0-6ubuntu1"}
ORIGINAL = "postgresql:7000000000000000001:16384"
WORKER = Path(__file__).resolve().parents[1] / "scripts" / "kaya_postgres_backup_worker.sh"


@pytest.fixture()
def database(monkeypatch):
    """Which database Kaya appears to be in. A restore changes it."""
    current = {"identity": ORIGINAL}
    monkeypatch.setattr(restore, "database_identity", lambda db: current["identity"])
    return current


def _running(kaya):  # noqa: F811
    """A checked host, a validated PatchMon source mid-poll, a queued request and a download under way."""
    kaya.host("web", OLD)
    kaya.everything()
    source = kaya.db.query(SecurityCentreSource).one()
    source.encrypted_credentials = "fake-encrypted-credentials"
    lease = acquire_lease(kaya.db, source.id, "worker-before-backup")
    kaya.db.commit()
    feeds.claim(kaya.db, "cisa_kev", "intelligence-before-backup")
    get_or_create_configuration(kaya.db).database_identity = ORIGINAL  # what Kaya recorded before the backup
    kaya.db.commit()
    return source, lease


def _findings(kaya):  # noqa: F811
    kaya.db.expire_all()
    return {(row.cve_id, row.package_name): (row.state, row.first_seen_at, row.resolved_at) for row in kaya.db.query(SecurityFinding)}


def test_restarts_in_the_same_database_change_nothing(kaya, database):  # noqa: F811
    source, _ = _running(kaya)
    for _ in range(3):  # each restart, and every worker cycle
        assert restore.check_database_identity(kaya.db) == "unchanged"
    kaya.db.commit()
    kaya.db.expire_all()
    assert get_or_create_configuration(kaya.db).lifecycle_state == "active"
    assert kaya.db.get(SecurityCentreSource, source.id).validation_state == "validated"
    assert kaya.db.query(AuditLog).filter_by(action="security_centre_restore_fence").count() == 0


@pytest.mark.parametrize("restored_into", [
    "postgresql:7000000000000000001:24576",  # a new database on the same server
    "postgresql:7000000000000000002:16384",  # another installation, even with the same OID
    "postgresql:unknown:24576",  # a server that hides its cluster identifier
])
def test_a_restored_database_pauses_everything_until_revalidated(kaya, database, restored_into):  # noqa: F811
    source, lease = _running(kaya)
    before = _findings(kaya)
    assert before

    database["identity"] = restored_into
    assert restore.check_database_identity(kaya.db) == "fenced"
    kaya.db.commit()
    kaya.db.expire_all()
    configuration = get_or_create_configuration(kaya.db)
    assert configuration.lifecycle_state == "revalidation_required" and configuration.database_identity == restored_into
    source = kaya.db.get(SecurityCentreSource, source.id)
    assert (source.validation_state, source.validation_method) == ("pending", None)
    assert source.validation_error == "Restore requires provider revalidation."
    assert source.encrypted_credentials  # kept, encrypted, for the administrator to test again
    state = kaya.db.query(SecurityCentreSyncState).filter_by(source_id=source.id).one()
    assert state.worker_id is None and state.lease_expires_at is None and state.lease_generation > lease.lease_generation
    kev = kaya.feed("cisa_kev")
    assert kev.worker_id is None and kev.requested_at is None
    # Nothing restored can resume: no poll, no request, no download and no matching.
    assert acquire_lease(kaya.db, source.id, "worker-after-restore") is None
    assert request_sync(kaya.db, source.id) == "unavailable"
    assert feeds.due_jobs(kaya.db) == [] and feeds.claim(kaya.db, "cve_list", "intelligence-after-restore") is None
    assert _findings(kaya) == before
    audit = kaya.db.query(AuditLog).filter_by(action="security_centre_restore_fence").one()
    assert audit.user_id is None and restored_into not in (audit.detail or "") + (audit.metadata_json or "")
    # Restarting the restored Kaya doesn't fence it again.
    assert restore.check_database_identity(kaya.db) == "unchanged"

    # An administrator tests the connection again and reactivates. Only then does work resume.
    source.validation_state, source.validation_method, source.validation_error = "validated", "production_provider", None
    update_configuration(kaya.db, actor=None, sync_interval_seconds=3600, retention_days=90, enabled=True)
    kaya.db.commit()
    assert acquire_lease(kaya.db, source.id, "worker-after-revalidation") is not None
    kaya.db.rollback()
    assert set(feeds.due_jobs(kaya.db)) >= {"cve_list", "cisa_kev"}


def test_a_restored_disabled_security_centre_stays_disabled(kaya, database):  # noqa: F811
    source, _ = _running(kaya)
    get_or_create_configuration(kaya.db).lifecycle_state = "disabled"
    kaya.db.commit()
    database["identity"] = "postgresql:7000000000000000001:24576"
    assert restore.check_database_identity(kaya.db) == "fenced"
    kaya.db.commit()
    kaya.db.expire_all()
    assert get_or_create_configuration(kaya.db).lifecycle_state == "disabled"
    assert kaya.db.get(SecurityCentreSource, source.id).validation_state == "pending"
    assert feeds.due_jobs(kaya.db) == []


def test_a_restore_without_the_public_data_is_noticed_while_paused(kaya, database):  # noqa: F811
    """Feeds stop claiming to be ready at once, so no page can count the empty tables as nothing found."""
    _running(kaya)
    before = _findings(kaya)
    for table in DOWNLOADED:  # what a reduced backup leaves out
        kaya.db.query(table).delete()
    kaya.db.commit()
    database["identity"] = "postgresql:7000000000000000001:24576"
    assert restore.check_database_identity(kaya.db) == "fenced"
    kaya.db.commit()
    assert not any(kaya.feed(key).is_ready for key in ("cve_list", "cisa_kev", "ubuntu_security", "matching"))
    assert _findings(kaya) == before


def test_sqlite_has_no_identity_and_is_left_alone(kaya):  # noqa: F811
    if kaya.db.get_bind().dialect.name != "sqlite":
        pytest.skip("SQLite only")
    _running(kaya)
    assert restore.database_identity(kaya.db) is None
    assert restore.check_database_identity(kaya.db) == "not_applicable"
    assert get_or_create_configuration(kaya.db).lifecycle_state == "active"


def test_the_real_identity_is_stable_and_differs_per_database(kaya):  # noqa: F811
    bind = kaya.db.get_bind()
    if bind.dialect.name != "postgresql":
        pytest.skip("PostgreSQL only")
    identity = restore.database_identity(kaya.db)
    assert re.fullmatch(r"postgresql:\d+:\d+", identity)
    with Session(bind) as other_session:
        assert restore.database_identity(other_session) == identity  # a new connection, as after a restart
    other = create_engine(bind.url.set(database="postgres"))
    try:
        with Session(other) as elsewhere:
            different = restore.database_identity(elsewhere)
    finally:
        other.dispose()
    assert different.split(":")[1] == identity.split(":")[1] and different != identity


def test_the_intelligence_worker_fences_before_choosing_a_job(kaya, database, monkeypatch):  # noqa: F811
    _running(kaya)
    database["identity"] = "postgresql:7000000000000000001:24576"
    started, sleeps = [], iter([None])

    async def sleep(_):
        if next(sleeps, "stop") == "stop":
            raise asyncio.CancelledError

    async def run_process(key):
        started.append(key)

    import app.db.session
    monkeypatch.setattr(app.db.session, "SessionLocal", sessionmaker(bind=kaya.db.get_bind()))
    monkeypatch.setattr(worker.asyncio, "sleep", sleep)
    monkeypatch.setattr(worker, "_run_process", run_process)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(worker.intelligence_loop())
    kaya.db.expire_all()
    assert started == [] and get_or_create_configuration(kaya.db).lifecycle_state == "revalidation_required"


def test_the_patchmon_poller_fences_before_polling(kaya, database, monkeypatch):  # noqa: F811
    from app.services import patchmon

    source, _ = _running(kaya)
    state = kaya.db.query(SecurityCentreSyncState).filter_by(source_id=source.id).one()
    state.worker_id = state.lease_expires_at = None
    kaya.db.query(SecurityCentreSource).update({"last_success_at": None})  # due now
    kaya.db.commit()
    database["identity"] = "postgresql:7000000000000000001:24576"
    polled, sleeps = [], iter([None])

    async def sleep(_):
        if next(sleeps, "stop") == "stop":
            raise asyncio.CancelledError

    import app.db.session
    monkeypatch.setattr(app.db.session, "SessionLocal", sessionmaker(bind=kaya.db.get_bind()))
    monkeypatch.setattr(patchmon.asyncio, "sleep", sleep)
    monkeypatch.setattr(patchmon, "sync_patchmon_source", lambda *args: polled.append(args) or {})
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(patchmon.patchmon_poll_loop())
    kaya.db.expire_all()
    assert polled == [] and get_or_create_configuration(kaya.db).lifecycle_state == "revalidation_required"


# ---------------------------------------------------------------- no database recorded yet

def _fence_audits(kaya):  # noqa: F811
    return kaya.db.query(AuditLog).filter_by(action="security_centre_restore_fence").all()


@pytest.mark.parametrize("state", ["active", "disabled"])
def test_upgrading_a_configured_installation_requires_revalidation_once(kaya, database, state):  # noqa: F811
    """Also what restoring a backup made before Kaya recorded its database looks like."""
    source, lease = _running(kaya)
    configuration = get_or_create_configuration(kaya.db)
    configuration.database_identity, configuration.lifecycle_state = None, state
    kaya.db.commit()
    before = _findings(kaya)

    assert restore.check_database_identity(kaya.db) == "fenced"
    kaya.db.commit()
    kaya.db.expire_all()
    configuration = get_or_create_configuration(kaya.db)
    assert configuration.database_identity == ORIGINAL
    assert configuration.lifecycle_state == ("revalidation_required" if state == "active" else "disabled")
    source = kaya.db.get(SecurityCentreSource, source.id)
    assert source.validation_state == "pending" and source.encrypted_credentials
    state_row = kaya.db.query(SecurityCentreSyncState).filter_by(source_id=source.id).one()
    assert state_row.worker_id is None and state_row.lease_generation > lease.lease_generation
    assert feeds.due_jobs(kaya.db) == [] and acquire_lease(kaya.db, source.id, "worker-after-upgrade") is None
    assert _findings(kaya) == before
    (audit,) = _fence_audits(kaya)
    assert json.loads(audit.metadata_json)["reason"] == "first_identity_check" and ORIGINAL not in audit.metadata_json + (audit.detail or "")
    for _ in range(3):  # later restarts
        assert restore.check_database_identity(kaya.db) == "unchanged"
    kaya.db.commit()
    assert len(_fence_audits(kaya)) == 1


def test_a_fresh_installation_is_recorded_and_setting_it_up_later_is_not_fenced(kaya, database):  # noqa: F811
    configuration = get_or_create_configuration(kaya.db)
    configuration.lifecycle_state, configuration.intelligence_enabled, configuration.database_identity = "disabled", False, None
    kaya.db.commit()
    assert restore.check_database_identity(kaya.db) == "recorded"
    kaya.db.commit()
    assert get_or_create_configuration(kaya.db).database_identity == ORIGINAL

    kaya.host("web", OLD)  # an administrator saves a validated integration and activates the module
    configuration = get_or_create_configuration(kaya.db)
    configuration.lifecycle_state, configuration.intelligence_enabled = "active", True
    kaya.db.commit()
    source = kaya.db.query(SecurityCentreSource).one()
    assert configuration.database_identity == ORIGINAL  # untouched by setup
    assert restore.check_database_identity(kaya.db) == "unchanged"
    kaya.db.commit()
    kaya.db.expire_all()
    assert get_or_create_configuration(kaya.db).lifecycle_state == "active"
    assert kaya.db.get(SecurityCentreSource, source.id).validation_state == "validated" and not _fence_audits(kaya)


def test_a_database_with_no_security_centre_is_left_alone(kaya, database):  # noqa: F811
    kaya.db.delete(get_or_create_configuration(kaya.db))
    kaya.db.commit()
    assert restore.check_database_identity(kaya.db) == "not_applicable"
    assert restore.require_revalidation(kaya.db) is False
    kaya.db.rollback()


def test_a_new_configuration_row_records_the_real_database(kaya):  # noqa: F811
    kaya.db.delete(get_or_create_configuration(kaya.db))
    kaya.db.commit()
    created = get_or_create_configuration(kaya.db)
    kaya.db.commit()
    assert created.database_identity == restore.database_identity(kaya.db)  # None on SQLite
    if kaya.db.get_bind().dialect.name == "postgresql":
        assert created.database_identity.startswith("postgresql:")
        assert restore.check_database_identity(kaya.db) == "unchanged"


# ---------------------------------------------------------------- restore procedures the identity can't see

def test_a_restore_procedure_can_require_revalidation_on_any_database(kaya):  # noqa: F811
    """SQLite file restores, restores over the same database and physical recovery all keep the identity."""
    source, _ = _running(kaya)
    real = restore.database_identity(kaya.db)
    get_or_create_configuration(kaya.db).database_identity = real  # the same database as before
    kaya.db.commit()
    assert restore.check_database_identity(kaya.db) in {"unchanged", "not_applicable"}

    assert restore.require_revalidation(kaya.db) is True
    kaya.db.commit()
    assert restore.check_database_identity(kaya.db) == "fenced"
    kaya.db.commit()
    kaya.db.expire_all()
    configuration = get_or_create_configuration(kaya.db)
    assert configuration.lifecycle_state == "revalidation_required" and configuration.database_identity == real
    assert kaya.db.get(SecurityCentreSource, source.id).validation_state == "pending"
    (audit,) = _fence_audits(kaya)
    assert json.loads(audit.metadata_json)["reason"] == "restore_marked"
    assert restore.check_database_identity(kaya.db) in {"unchanged", "not_applicable"}  # once only


def test_the_database_command_marks_a_restore_after_preparing_the_schema(kaya, monkeypatch):  # noqa: F811
    import app.db.migrations
    import app.db.session
    from app.db import cli

    _running(kaya)
    prepared = []
    monkeypatch.setattr(app.db.session, "engine", kaya.db.get_bind())
    monkeypatch.setattr(app.db.migrations, "prepare_database", lambda engine, settings: prepared.append(engine))
    cli.main(["--require-security-centre-revalidation"])
    assert prepared
    kaya.db.expire_all()
    assert get_or_create_configuration(kaya.db).database_identity == restore.RESTORE_MARKER


# ---------------------------------------------------------------- failing closed

def _broken(db):
    raise RuntimeError("identity unavailable")


def test_a_check_that_cannot_run_fails_closed_for_security_centre_only(kaya, monkeypatch):  # noqa: F811
    from app.services import patchmon

    source, _ = _running(kaya)
    state = kaya.db.query(SecurityCentreSyncState).filter_by(source_id=source.id).one()
    state.worker_id = state.lease_expires_at = None
    kaya.db.query(SecurityCentreSource).update({"last_success_at": None})  # a poll is due
    feeds.ensure_feeds(kaya.db)["cve_list"].next_attempt_at = None
    get_or_create_configuration(kaya.db).database_identity = restore.database_identity(kaya.db)  # this very database
    kaya.db.commit()
    monkeypatch.setattr(restore, "database_identity", _broken)
    assert restore.check_database_identity(kaya.db) == "failed"
    assert kaya.db.query(AuditLog).count() >= 0  # the session is still usable

    polled, started = [], []
    for module, loop, patch in (
        (patchmon, patchmon.patchmon_poll_loop, ("sync_patchmon_source", lambda *args: polled.append(args) or {})),
        (worker, worker.intelligence_loop, ("_run_process", None)),
    ):
        sleeps = iter([None])

        async def sleep(_, sleeps=sleeps):
            if next(sleeps, "stop") == "stop":
                raise asyncio.CancelledError

        async def run_process(key):
            started.append(key)

        import app.db.session
        monkeypatch.setattr(app.db.session, "SessionLocal", sessionmaker(bind=kaya.db.get_bind()))
        monkeypatch.setattr(module.asyncio, "sleep", sleep)
        monkeypatch.setattr(module, patch[0], patch[1] or run_process)
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(loop())
    assert polled == [] and started == []
    kaya.db.expire_all()
    assert get_or_create_configuration(kaya.db).lifecycle_state == "active"  # nothing was written either

    monkeypatch.undo()
    assert restore.check_database_identity(kaya.db) in {"unchanged", "not_applicable"}  # recovers by itself


def test_a_new_configuration_is_left_unrecorded_when_the_identity_cannot_be_read(kaya, monkeypatch):  # noqa: F811
    if kaya.db.get_bind().dialect.name != "postgresql":
        pytest.skip("PostgreSQL only")
    monkeypatch.setattr(restore, "database_identity", _broken)
    kaya.db.delete(get_or_create_configuration(kaya.db))
    kaya.db.commit()
    assert get_or_create_configuration(kaya.db).database_identity is None  # fenced once later, once readable
    kaya.db.rollback()


# ---------------------------------------------------------------- real PostgreSQL

def test_concurrent_kaya_processes_fence_exactly_once(kaya):  # noqa: F811
    bind = kaya.db.get_bind()
    if bind.dialect.name != "postgresql":
        pytest.skip("PostgreSQL only")
    import threading

    _running(kaya)
    configuration = get_or_create_configuration(kaya.db)
    configuration.database_identity = None  # first start after upgrading, on every HA node at once
    generation = configuration.configuration_generation
    kaya.db.commit()
    start, results = threading.Barrier(4), []

    def node():
        with Session(bind) as db:
            start.wait()
            results.append(restore.check_database_identity(db))
            db.commit()

    threads = [threading.Thread(target=node) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(results) == ["fenced", "unchanged", "unchanged", "unchanged"]
    kaya.db.expire_all()
    configuration = get_or_create_configuration(kaya.db)
    assert configuration.configuration_generation == generation + 1
    assert configuration.database_identity == restore.database_identity(kaya.db)
    assert len(_fence_audits(kaya)) == 1


def test_the_identity_is_readable_by_an_ordinary_role(kaya):  # noqa: F811
    """Kaya's role is not a superuser. The identity must still name the cluster, not fall back to unknown."""
    bind = kaya.db.get_bind()
    if bind.dialect.name != "postgresql":
        pytest.skip("PostgreSQL only")
    from sqlalchemy import text

    role = "kaya_identity_probe"
    with bind.connect() as admin:
        admin.execute(text(f"DROP ROLE IF EXISTS {role}"))
        admin.execute(text(f"CREATE ROLE {role} NOSUPERUSER NOCREATEDB NOCREATEROLE"))
        admin.commit()
        try:
            with Session(bind) as db:
                expected = restore.database_identity(db)
                db.execute(text(f"SET ROLE {role}"))
                assert not db.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")).scalar_one()
                assert restore.database_identity(db) == expected and ":unknown:" not in expected
                db.rollback()
        finally:
            admin.execute(text(f"DROP ROLE IF EXISTS {role}"))
            admin.commit()


# ---------------------------------------------------------------- what backups leave out

def _excluded() -> list[str]:
    block = re.search(r"REBUILDABLE_TABLES=\(\n(.*?)\n\)", WORKER.read_text(), re.S).group(1)
    return block.split()


def test_backups_leave_out_exactly_the_rebuildable_tables():
    excluded = set(_excluded())
    assert excluded == {table.__tablename__ for table in DOWNLOADED} and len(excluded) == 8
    tables = Base.metadata.tables
    # Nothing that is kept points into them, so restoring without their rows can't break a reference.
    for name, table in tables.items():
        if name not in excluded:
            assert not {fk.column.table.name for fk in table.foreign_keys} & excluded, name
    # What can't be replaced is always backed up.
    for kept in ("security_findings", "security_inventory_subjects", "security_centre_configurations", "security_centre_sources",
                 "security_centre_sync_states", "security_intelligence_feeds", "security_centre_patchmon_hosts",
                 "security_centre_patchmon_snapshots", "security_centre_patchmon_packages", "security_centre_patchmon_host_imports",
                 "audit_logs", "users", "user_module_permissions", "hardware_assets"):
        assert kept in tables and kept not in excluded, kept
    for name in excluded:  # no user, credential or history columns
        assert not {column.name for column in tables[name].columns} & {"user_id", "encrypted_credentials", "first_seen_at", "resolved_at"}


def test_the_backup_worker_applies_the_exclusions_and_records_them():
    script = WORKER.read_text()
    dump = next(line for line in script.splitlines() if "pg_dump --format=custom" in line)
    assert '"${exclusions[@]}"' in dump and 'exclusions+=("--exclude-table-data=public.$table")' in script
    assert "--exclude-table=" not in script and "--exclude-schema" not in script  # structure is always kept
    assert '"excluded_table_data": [%s]' in script
