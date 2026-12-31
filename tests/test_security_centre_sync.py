"""Synchronisation reliability: recorded failures, lease renewal and the polling loop."""
import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.models.models import (
    SecurityCentrePatchMonHost, SecurityCentrePatchMonSnapshot, SecurityCentreSource, SecurityCentreSyncState,
)
from app.services import patchmon, security_centre
from app.services.security_centre import acquire_lease, get_or_create_configuration, request_sync

SECRET = "fixture-secret-never-stored"


class Clock:
    """Move wall-clock and monotonic time together without waiting."""

    def __init__(self, monkeypatch):
        clock, self.start, self.elapsed = self, datetime.utcnow(), 0

        class FakeDatetime(datetime):
            @classmethod
            def utcnow(cls):
                return clock.now()

        monkeypatch.setattr(patchmon, "datetime", FakeDatetime)
        monkeypatch.setattr(security_centre, "datetime", FakeDatetime)
        monkeypatch.setattr(patchmon, "time", SimpleNamespace(monotonic=lambda: 1000 + self.elapsed))

    def now(self):
        return self.start + timedelta(seconds=self.elapsed)


@pytest.fixture()
def clock(monkeypatch):
    return Clock(monkeypatch)


@pytest.fixture()
def db(security_centre_engine, monkeypatch):
    monkeypatch.setattr(patchmon, "_resolved_addresses", lambda _host: ("93.184.216.34",))
    with Session(security_centre_engine) as session:
        get_or_create_configuration(session).lifecycle_state = "active"
        session.commit()
        yield session


def _source(db, key="fixture"):
    source = SecurityCentreSource(
        source_key=key, provider_key="patchmon", display_name=key, is_enabled=True, validation_state="validated",
        validation_method="production_provider", endpoint_url="https://patchmon.example.invalid",
        encrypted_credentials=patchmon.encode_patchmon_credentials("patchmon_ae_fixture", SECRET),
    )
    db.add(source)
    db.commit()
    return source


def _state(db, source):
    db.expire_all()
    return db.query(SecurityCentreSyncState).filter_by(source_id=source.id).one()


def _provider(monkeypatch, *, hosts, each_host=lambda number: None):
    """A fake PatchMon. each_host runs while one host's packages are being read."""
    calls = []
    rows = [patchmon._normalise_host({
        "id": f"550e8400-e29b-41d4-a716-4466554400{number:02}", "hostname": f"fixture-{number}",
    }) for number in range(hosts)]

    def packages(_client, host_id):
        calls.append(host_id)
        each_host(len(calls))
        return []

    monkeypatch.setattr(patchmon.PatchMonClient, "hosts", lambda _client: rows)
    monkeypatch.setattr(patchmon.PatchMonClient, "packages", packages)
    return calls


@pytest.mark.parametrize("cause", ["dns", "credentials"])
def test_failures_before_the_first_request_are_recorded(db, monkeypatch, cause):
    source = _source(db)
    _provider(monkeypatch, hosts=1)
    assert patchmon.sync_patchmon_source(db, source.id, "first")["status"] == "complete"
    evidence = (source.last_success_at, db.query(SecurityCentrePatchMonHost).one().last_synced_at)
    if cause == "dns":
        def unresolved(_host):
            raise patchmon.PatchMonError("PatchMon server DNS resolution failed.", "connection_failed")
        monkeypatch.setattr(patchmon, "_resolved_addresses", unresolved)
    else:
        source.encrypted_credentials = f"not-decryptable-{SECRET}"
        db.commit()

    assert patchmon.sync_patchmon_source(db, source.id, "worker")["status"] == "failed"
    state = _state(db, source)
    assert state.last_error_code == {"dns": "connection_failed", "credentials": "configuration_invalid"}[cause]
    assert state.failure_count == 1
    assert state.next_attempt_at > datetime.utcnow() and state.worker_id is None and state.lease_expires_at is None
    assert source.validation_error and SECRET not in source.validation_error
    # The retry delay applies, and the last successful evidence is untouched.
    assert patchmon.sync_patchmon_source(db, source.id, "too-soon")["status"] == "not_claimed"
    assert evidence == (source.last_success_at, db.query(SecurityCentrePatchMonHost).one().last_synced_at)
    assert db.query(SecurityCentrePatchMonSnapshot).filter_by(status="complete").count() == 1


def test_a_sync_close_to_the_time_limit_is_still_saved(db, monkeypatch, clock):
    source = _source(db)

    def read_host(_number):
        clock.elapsed += 28

    _provider(monkeypatch, hosts=4, each_host=read_host)  # 112 of the 120 seconds
    complete = patchmon.complete_lease

    def slow_save(*args, **kwargs):
        clock.elapsed += 60
        return complete(*args, **kwargs)

    monkeypatch.setattr(patchmon, "complete_lease", slow_save)
    assert patchmon.sync_patchmon_source(db, source.id, "worker")["status"] == "complete"
    assert _state(db, source).last_error_code is None and db.query(SecurityCentrePatchMonHost).count() == 4


def test_a_run_past_the_time_limit_stops_renewing_and_is_recorded(db, monkeypatch, clock):
    source = _source(db)
    renewed_at = []
    renew = getattr(patchmon, "renew_lease", None)

    def recording(*args, **kwargs):
        renewed_at.append(clock.elapsed)
        return renew(*args, **kwargs)

    monkeypatch.setattr(patchmon, "renew_lease", recording, raising=False)

    def read_host(_number):
        clock.elapsed += 50

    calls = _provider(monkeypatch, hosts=10, each_host=read_host)
    result = patchmon.sync_patchmon_source(db, source.id, "worker")
    assert result == {"status": "failed", "error": "PatchMon synchronisation exceeded its time limit."}
    assert len(calls) == 3
    state = _state(db, source)
    assert state.last_error_code == "time_limit" and state.worker_id is None
    assert max(renewed_at) < patchmon.MAX_SYNC_SECONDS
    assert not db.query(SecurityCentrePatchMonHost).count()


def test_an_expired_lease_is_never_revived(db, monkeypatch, clock):
    source = _source(db)

    def one_very_slow_request(_number):
        clock.elapsed += 115 if clock.elapsed == 0 else 0
        db.query(SecurityCentreSyncState).update({"lease_expires_at": clock.now() - timedelta(seconds=1)})
        db.commit()

    calls = _provider(monkeypatch, hosts=5, each_host=one_very_slow_request)
    assert patchmon.sync_patchmon_source(db, source.id, "worker")["status"] == "fenced"
    assert len(calls) == 1 and _state(db, source).lease_expires_at is None
    assert not db.query(SecurityCentrePatchMonHost).count()


@pytest.mark.parametrize("change", ["paused", "reconfigured", "taken_over"])
def test_losing_the_lease_stops_reading_from_the_provider(db, monkeypatch, clock, change):
    source = _source(db)

    def lose_lease(number):
        clock.elapsed += 20
        if number == 2:
            if change == "taken_over":
                db.query(SecurityCentreSyncState).update({"worker_id": "other", "lease_generation": 99})
            elif change == "paused":
                get_or_create_configuration(db).lifecycle_state = "paused"
            else:
                get_or_create_configuration(db).configuration_generation += 1
            db.commit()

    calls = _provider(monkeypatch, hosts=5, each_host=lose_lease)
    assert patchmon.sync_patchmon_source(db, source.id, "worker")["status"] == "fenced"
    assert len(calls) == 2
    assert not db.query(SecurityCentrePatchMonHost).count() and not db.query(SecurityCentrePatchMonSnapshot).count()
    if change == "taken_over":
        assert _state(db, source).worker_id == "other"


def test_renewal_needs_the_same_ownership_as_completion(db, clock):
    source = _source(db)
    lease = acquire_lease(db, source.id, "worker")
    db.commit()
    clock.elapsed = 100
    assert security_centre.renew_lease(db, lease, lease_seconds=120)
    db.commit()
    assert _state(db, source).lease_expires_at == clock.now() + timedelta(seconds=120)
    clock.elapsed = 221
    assert not security_centre.renew_lease(db, lease, lease_seconds=120)


def _run_loop(monkeypatch, engine, *, passes, session_factory=None):
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) > passes:
            raise asyncio.CancelledError

    monkeypatch.setattr(patchmon.asyncio, "sleep", sleep)
    monkeypatch.setattr("app.db.session.SessionLocal", session_factory or (lambda: Session(engine)))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(patchmon.patchmon_poll_loop())


def test_polling_survives_a_database_error(db, security_centre_engine, monkeypatch):
    source = _source(db)
    _provider(monkeypatch, hosts=1)
    attempts = []

    def sessions():
        attempts.append(1)
        if len(attempts) == 1:
            raise OperationalError("SELECT 1", {}, Exception("database unavailable"))
        return Session(security_centre_engine)

    _run_loop(monkeypatch, security_centre_engine, passes=2, session_factory=sessions)
    assert _state(db, source).last_completed_at is not None


def test_one_broken_source_does_not_stop_the_others(db, security_centre_engine, monkeypatch):
    broken, working = _source(db, "broken"), _source(db, "working")
    _provider(monkeypatch, hosts=1)
    sync = patchmon.sync_patchmon_source

    def sometimes(session, source_id, worker_id):
        if source_id == broken_id:
            raise OperationalError("UPDATE", {}, Exception("database unavailable"))
        return sync(session, source_id, worker_id)

    broken_id = broken.id
    monkeypatch.setattr(patchmon, "sync_patchmon_source", sometimes)
    _run_loop(monkeypatch, security_centre_engine, passes=1)
    db.expire_all()
    assert working.last_success_at is not None and broken.last_success_at is None


def test_the_worker_claims_a_request_before_the_next_scheduled_run(db, security_centre_engine, monkeypatch):
    source = _source(db)
    _provider(monkeypatch, hosts=2)
    _run_loop(monkeypatch, security_centre_engine, passes=1)
    first = _state(db, source).last_completed_at
    _run_loop(monkeypatch, security_centre_engine, passes=2)
    assert _state(db, source).last_completed_at == first  # nothing is due yet
    db.query(SecurityCentreSyncState).update({"last_started_at": datetime.utcnow() - timedelta(minutes=2)})
    assert request_sync(db, source.id) == "queued"
    db.commit()
    _run_loop(monkeypatch, security_centre_engine, passes=1)
    state = _state(db, source)
    assert state.last_completed_at > first and state.requested_at is None
    assert state.progress_done is None and state.progress_total is None


def test_progress_counts_only_hosts_already_read(db, monkeypatch, clock):
    source, seen = _source(db), []

    def read_host(_number):
        state = _state(db, source)
        seen.append((state.progress_done, state.progress_total))
        clock.elapsed += 5

    _provider(monkeypatch, hosts=3, each_host=read_host)
    assert patchmon.sync_patchmon_source(db, source.id, "worker")["status"] == "complete"
    assert seen == [(0, 3), (1, 3), (2, 3)]


@pytest.mark.parametrize(("status", "code"), [(401, "credentials_rejected"), (403, "credentials_rejected"), (500, "provider_error")])
def test_http_errors_have_fixed_codes(db, monkeypatch, status, code):
    source = _source(db)
    response = SimpleNamespace(status=status, getheader=lambda _name: None, read=lambda _size: b"upstream detail")
    monkeypatch.setattr(patchmon, "_PinnedHTTPSConnection", lambda *_: SimpleNamespace(
        request=lambda *_a, **_k: None, getresponse=lambda: response, close=lambda: None, expire=lambda: None, expired=False,
    ))
    assert patchmon.sync_patchmon_source(db, source.id, "worker")["status"] == "failed"
    assert _state(db, source).last_error_code == code and "upstream" not in source.validation_error
