"""Failed imports: what is kept, how long for, when Kaya retries and how History shows them."""
from datetime import datetime, timedelta

import pytest

from app.models.models import (
    SecurityCentrePatchMonHost, SecurityCentrePatchMonPackage, SecurityCentrePatchMonSnapshot as Snapshot,
    SecurityCentreSource, SecurityCentreSyncState,
)
from app.services import patchmon
from app.services.security_centre import acquire_lease, get_or_create_configuration, request_sync, set_source_enabled
from app.services.security_centre_evidence import evidence_snapshot, import_history
from tests.test_security_centre_sync import _provider, _run_loop, _source, _state, clock, db  # noqa: F401 - shared fixtures


@pytest.fixture()
def imported(db, monkeypatch):  # noqa: F811
    """One source with a successful import, and a switch that makes PatchMon fail."""
    source = _source(db)
    _provider(monkeypatch, hosts=1)
    monkeypatch.setattr(patchmon.PatchMonClient, "packages", lambda *_: [patchmon._normalise_package({
        "name": "openssl", "current_version": "1", "available_version": "2", "needs_update": True, "is_security_update": True,
    })])
    working = patchmon.PatchMonClient.hosts

    def fail(code="connection_failed"):
        def hosts(_client):
            raise patchmon.PatchMonError("Detail at 192.0.2.9 for administrators", code)
        monkeypatch.setattr(patchmon.PatchMonClient, "hosts", hosts)

    def recover():
        monkeypatch.setattr(patchmon.PatchMonClient, "hosts", working)

    assert patchmon.sync_patchmon_source(db, source.id, "first")["status"] == "complete"
    return source, fail, recover


def _attempt(db, source, status):  # noqa: F811
    db.query(SecurityCentreSyncState).update({"next_attempt_at": None})
    db.commit()
    assert patchmon.sync_patchmon_source(db, source.id, "again")["status"] == status


def test_a_failure_keeps_only_status_times_and_code(db, imported):  # noqa: F811
    source, fail, _ = imported
    host = db.query(SecurityCentrePatchMonHost).one()
    before = (source.last_success_at, host.last_synced_at, host.stats_json, evidence_snapshot(db, host).id)
    fail()
    _attempt(db, source, "failed")
    db.expire_all()
    failed = db.query(Snapshot).filter_by(status="failed").one()
    assert failed.error_code == "connection_failed" and failed.error_message is None
    assert failed.started_at <= failed.completed_at and failed.host_count == 0
    assert not db.query(SecurityCentrePatchMonPackage).filter_by(snapshot_id=failed.id).count()
    assert before == (source.last_success_at, host.last_synced_at, host.stats_json, evidence_snapshot(db, host).id)
    assert db.query(SecurityCentrePatchMonPackage).count() == 1


def test_retry_delay_doubles_to_sixteen_minutes_and_resets(db, imported, clock):  # noqa: F811
    source, fail, recover = imported
    fail()
    delays = []
    for _ in range(7):
        clock.elapsed += 2000
        assert patchmon.sync_patchmon_source(db, source.id, "again")["status"] == "failed"
        delays.append((_state(db, source).next_attempt_at - clock.now()).total_seconds() / 60)
    assert delays == [1, 2, 4, 8, 16, 16, 16]
    # Changed settings are tried at once; success clears the history of failures.
    set_source_enabled(db, source.id, True)
    db.commit()
    assert _state(db, source).next_attempt_at is None and _state(db, source).failure_count == 0
    recover()
    assert patchmon.sync_patchmon_source(db, source.id, "again")["status"] == "complete"
    assert _state(db, source).failure_count == 0 and _state(db, source).last_error_code is None


def test_retry_does_not_wait_for_the_sync_interval(db, imported, security_centre_engine, monkeypatch):  # noqa: F811
    source, fail, recover = imported
    fail()
    _attempt(db, source, "failed")
    recover()
    _run_loop(monkeypatch, security_centre_engine, passes=1)
    assert _state(db, source).last_error_code == "connection_failed"  # the delay is still running
    db.query(SecurityCentreSyncState).update({"next_attempt_at": datetime.utcnow() - timedelta(seconds=1)})
    db.commit()
    _run_loop(monkeypatch, security_centre_engine, passes=1)
    assert _state(db, source).last_error_code is None


def test_retention_removes_old_failures_but_never_successful_evidence(db, imported):  # noqa: F811
    source, fail, _ = imported
    get_or_create_configuration(db).retention_days = 7
    old = datetime.utcnow() - timedelta(days=8)
    db.query(Snapshot).update({"completed_at": old})
    other = _source(db, "other")
    db.add_all([
        Snapshot(source_id=source.id, status="failed", completed_at=old, error_code="time_limit"),
        Snapshot(source_id=other.id, status="failed", completed_at=old, error_code="time_limit"),
    ])
    db.commit()
    fail()
    _attempt(db, source, "failed")
    kept = {(row.source_id, row.status, row.error_code) for row in db.query(Snapshot)}
    assert kept == {(source.id, "complete", None), (source.id, "failed", "connection_failed"), (other.id, "failed", "time_limit")}
    assert db.query(SecurityCentrePatchMonPackage).count() == 1


def test_an_interrupted_run_is_recorded_once_and_retried(db, imported, security_centre_engine, monkeypatch):  # noqa: F811
    source, _, _ = imported
    db.query(SecurityCentreSyncState).update({"last_started_at": datetime.utcnow() - timedelta(minutes=5)})
    assert request_sync(db, source.id) == "queued"
    lease = acquire_lease(db, source.id, "lost-worker")
    db.commit()
    patchmon.record_interrupted_syncs(db)
    assert _state(db, source).worker_id == "lost-worker"  # still within its lease
    db.query(SecurityCentreSyncState).update({"lease_expires_at": datetime.utcnow() - timedelta(seconds=1)})
    db.commit()
    patchmon.record_interrupted_syncs(db)
    patchmon.record_interrupted_syncs(db)
    state = _state(db, source)
    assert state.last_error_code == "interrupted" and state.failure_count == 1 and state.requested_at is None
    assert state.next_attempt_at > datetime.utcnow() and state.worker_id is None
    assert [row.error_code for row in db.query(Snapshot).filter_by(status="failed")] == ["interrupted"]
    assert not patchmon.complete_lease(db, lease)
    db.rollback()
    db.query(SecurityCentreSyncState).update({"next_attempt_at": None})
    db.commit()
    _run_loop(monkeypatch, security_centre_engine, passes=1)
    assert _state(db, source).last_error_code is None


def test_history_groups_failures_between_successful_imports(db, imported):  # noqa: F811
    source, fail, recover = imported
    host = db.query(SecurityCentrePatchMonHost).one()
    db.add(SecurityCentreSource(source_key="noise", provider_key="patchmon", display_name="noise"))
    db.flush()
    fail("credentials_rejected")
    _attempt(db, source, "failed")
    recover()
    _attempt(db, source, "complete")
    fail("time_limit")
    _attempt(db, source, "failed")
    fail("connection_failed")
    for _ in range(11):
        _attempt(db, source, "failed")
    rows = import_history(db, host)
    assert [row["result"] for row in rows] == ["failed", "imported", "failed", "imported"]
    assert rows[0]["change"] == "Previous evidence kept (12 attempts) · Couldn't reach PatchMon"
    assert rows[2]["change"] == "Previous evidence kept · Credential rejected"
    assert "192.0.2.9" not in str(rows)


def test_an_outage_never_hides_successful_imports(db, imported):  # noqa: F811
    source, _, _ = imported
    host = db.query(SecurityCentrePatchMonHost).one()
    db.add_all([Snapshot(source_id=source.id, status="failed", completed_at=datetime.utcnow() + timedelta(seconds=number),
                         error_code="connection_failed") for number in range(300)])
    db.commit()
    rows = import_history(db, host)
    assert len(rows) == 2 and rows[0]["attempts"] == 300 and rows[1]["result"] == "imported"
