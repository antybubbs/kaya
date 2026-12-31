"""Manual synchronisation: queueing, status, auditing, the rate limit and cancellation."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import json
import re

import pytest
from sqlalchemy.orm import Session

from app.models.models import AuditLog, SecurityCentreSource, SecurityCentreSyncState, User
from app.routers import auth, security_centre as routes
from app.services import patchmon
from app.services.security_centre import (
    acquire_lease, get_or_create_configuration, mark_restored_requires_revalidation, request_sync, set_source_enabled,
)
from app.services.security_centre_views import SYNC_ERRORS, sync_status
from tests.test_security_centre_overview import SECRET, site  # noqa: F401 - shared fixture

STATUS = "/security-centre/sync-status"
SYNC = "/security-centre/sources/1/sync"
FIELDS = {"id", "state", "phase", "processed", "total", "started_at", "finished_at", "error_code", "error_summary"}


@pytest.fixture()
def ready(site, monkeypatch):  # noqa: F811
    monkeypatch.setattr(patchmon.PatchMonClient, "__init__", lambda *_: pytest.fail("PatchMon was contacted"))
    monkeypatch.setattr(auth, "current_user", lambda *_: site.user)
    return site


def _request(client):
    response = client.post(SYNC, data={"csrf_token": "fixture-csrf"})
    assert response.status_code == 303
    return response.headers["location"].split("sync=")[1]


def _status(client):
    client.db.expire_all()
    response = client.get(STATUS)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    for hidden in (SECRET, "example.invalid", "source</b>", "fixture-host"):
        assert hidden not in response.text
    (row,) = response.json()["integrations"]
    assert set(row) == FIELDS
    return row


def _state(client, **values):
    client.db.query(SecurityCentreSyncState).update(values)
    client.db.commit()


def _shown(client, path="/security-centre"):
    """The synchronisation states visible without JavaScript: the button's, then the panel's."""
    return re.findall(r'data-sync-when="(\w+)">', client.get(path).text)


def _generation(client):
    return get_or_create_configuration(client.db).configuration_generation


def test_request_queues_without_contacting_patchmon_and_is_audited(ready):
    assert _status(ready)["state"] == "idle"
    assert _request(ready) == "queued"
    row = _status(ready)
    assert row["state"] == "queued" and row["error_code"] is None and row["started_at"] is None
    entry = ready.db.query(AuditLog).filter_by(action="security_centre_sync_requested").one()
    assert (entry.user_id, entry.entity_id) == (ready.user.id, "1") and SECRET not in str(entry.detail)
    # A second click, or a second person, joins the same request.
    ready.user = User(email="second@example.invalid", role="admin", is_active=True)
    ready.db.add(ready.user)
    ready.db.commit()
    assert _request(ready) == "already_queued"
    assert ready.db.query(AuditLog).filter_by(action="security_centre_sync_requested").count() == 1
    assert _shown(ready) == ["queued", "queued"] and 'data-sync-button="1" disabled>' in ready.get("/security-centre").text
    for path in ("/security-centre", "/security-centre/patch-compliance"):
        assert re.search(r'class="sc-sync-pill" href="/security-centre" [^>]*[^n]>.*Sync queued', ready.get(path).text)


def test_request_is_not_saved_when_it_cannot_be_audited(ready, monkeypatch):
    def failed(db, *_args, **_kwargs):
        db.rollback()

    monkeypatch.setattr(routes, "write_audit", failed)
    assert ready.post(SYNC, data={"csrf_token": "fixture-csrf"}).status_code == 500
    assert _status(ready)["state"] == "idle"


def test_csrf_permission_and_sign_in_are_required(ready, monkeypatch):
    assert ready.post(SYNC, data={"csrf_token": "wrong"}).status_code != 303
    assert _status(ready)["state"] == "idle"
    ready.app.dependency_overrides = {routes.get_db: ready.app.dependency_overrides[routes.get_db]}
    for user in (User(id=99, email="viewer@example.invalid", role="user", is_active=True), None):
        ready.user = user
        for call in (lambda: ready.get(STATUS), lambda: ready.post(SYNC, data={"csrf_token": "fixture-csrf"})):
            with pytest.raises(PermissionError):
                call()


def test_running_phases_only_count_hosts_while_reading_packages(ready):
    now = datetime.utcnow()
    _request(ready)
    _state(ready, worker_id="worker", lease_expires_at=now + timedelta(minutes=1), last_started_at=now - timedelta(minutes=4))
    assert _status(ready)["phase"] == "hosts"
    _state(ready, progress_done=3, progress_total=9)
    row = _status(ready)
    assert (row["state"], row["phase"], row["processed"], row["total"]) == ("running", "packages", 3, 9)
    assert row["started_at"].endswith("Z") and "Started <span data-sync-started>4 min ago<" in ready.get("/security-centre").text
    assert "Reading packages · 3 of 9 hosts" in ready.get("/security-centre").text and 'aria-valuenow="3"' in ready.get("/security-centre").text
    _state(ready, progress_done=9)
    row = _status(ready)
    assert (row["phase"], row["processed"], row["total"]) == ("saving", None, None)
    page = ready.get("/security-centre").text
    assert "Saving the import" in page and " of 9 hosts" not in page and "progressbar" not in page
    assert _shown(ready) == ["running", "running"]
    assert _request(ready) == "already_running"


def test_unclaimed_request_says_the_worker_may_not_be_running(ready):
    _request(ready)
    _state(ready, requested_at=datetime.utcnow() - timedelta(seconds=50))
    assert _status(ready)["error_code"] is None and _shown(ready)[-1] == "queued"
    _state(ready, requested_at=datetime.utcnow() - timedelta(seconds=70))
    row = _status(ready)
    assert row["state"] == "queued" and row["error_code"] == "worker_not_responding"
    assert row["error_summary"] == "Waiting for the sync worker. It may not be running."
    page = ready.get("/security-centre").text
    assert row["error_summary"] in page and "worker or service logs" in page and _shown(ready)[-1] == "waiting"
    ready.user.role = "user"
    ready.db.commit()
    page = ready.get("/security-centre").text
    assert row["error_summary"] in page and "worker or service logs" not in page


def test_a_busy_worker_is_not_reported_as_missing(ready):
    _request(ready)
    other = SecurityCentreSource(source_key="other", provider_key="patchmon", display_name="other", is_enabled=True,
                                 validation_state="validated")
    ready.db.add(other)
    ready.db.flush()
    _state(ready, requested_at=datetime.utcnow() - timedelta(minutes=2))
    ready.db.add(SecurityCentreSyncState(source_id=other.id, worker_id="worker", configuration_generation=_generation(ready),
                                         lease_expires_at=datetime.utcnow() + timedelta(minutes=1)))
    ready.db.commit()
    rows = {row["id"]: row for row in ready.get(STATUS).json()["integrations"]}
    assert rows[1]["state"] == "queued" and rows[1]["error_code"] is None
    # Other providers' sources are not PatchMon integrations and are never listed.
    other.provider_key = "wazuh"
    ready.db.commit()
    assert [row["id"] for row in ready.get(STATUS).json()["integrations"]] == [1]


def test_manual_requests_are_limited_to_one_a_minute(ready):
    ready.db.add(SecurityCentreSyncState(source_id=1, last_started_at=datetime.utcnow() - timedelta(seconds=30)))
    ready.db.commit()
    assert _request(ready) == "too_soon"
    assert not ready.db.query(AuditLog).filter_by(action="security_centre_sync_requested").count()
    # An older attempt is allowed, and skips the wait after a failure.
    _state(ready, last_started_at=datetime.utcnow() - timedelta(seconds=61), last_error_code="connection_failed",
           next_attempt_at=datetime.utcnow() + timedelta(minutes=10))
    assert _request(ready) == "queued"
    assert ready.db.query(SecurityCentreSyncState).one().next_attempt_at is None


@pytest.mark.parametrize("change", ["edited", "paused", "restored"])
def test_changed_settings_cancel_the_request_and_say_so(ready, change):
    _request(ready)
    if change == "edited":
        get_or_create_configuration(ready.db).configuration_generation += 1
    elif change == "paused":
        set_source_enabled(ready.db, 1, False)
    else:
        mark_restored_requires_revalidation(ready.db)
    ready.db.commit()
    row = _status(ready)
    assert row["state"] == "cancelled" and row["error_summary"] == "Sync request cancelled: settings changed"
    assert _shown(ready)[-1] == "cancelled" and row["error_summary"] in ready.get("/security-centre").text
    # It is not revived when the source is enabled again, and the message does not stay for ever.
    if change == "paused":
        set_source_enabled(ready.db, 1, True)
        ready.db.commit()
        assert _status(ready)["state"] == "cancelled"
    get_or_create_configuration(ready.db).updated_at = datetime.utcnow() - timedelta(minutes=11)
    ready.db.commit()
    assert _status(ready)["state"] != "cancelled" and "cancelled" not in _shown(ready)


def test_unready_integrations_cannot_be_queued(ready):
    ready.source.is_enabled = False
    ready.db.commit()
    assert _request(ready) == "unavailable"
    assert ready.post("/security-centre/sources/99/sync", data={"csrf_token": "fixture-csrf"}).headers["location"].endswith("unavailable")


def test_error_wording_comes_only_from_the_fixed_table(ready):
    ready.db.add(SecurityCentreSyncState(source_id=1, last_completed_at=datetime.utcnow()))
    ready.source.validation_error = "Detail for administrators"
    ready.db.commit()
    for code in ("credentials_rejected", "provider_failure", "<b>upstream</b> 192.0.2.1"):
        _state(ready, last_error_code=code)
        row = _status(ready)
        assert row["state"] == "failed" and row["error_summary"] == SYNC_ERRORS.get(code, "Synchronisation failed")
        assert row["error_code"] in SYNC_ERRORS and "upstream" not in json.dumps(row)
        for page in ("/security-centre", "/security-centre/patch-compliance"):
            text = ready.get(page).text
            assert "Detail for administrators" not in text and "upstream" not in text


def test_a_lost_lease_can_be_claimed_again(ready):
    _request(ready)
    assert acquire_lease(ready.db, 1, "lost-worker")
    ready.db.commit()
    assert _status(ready)["state"] == "running"
    _state(ready, lease_expires_at=datetime.utcnow() - timedelta(seconds=1))
    assert _status(ready)["state"] == "queued"
    assert acquire_lease(ready.db, 1, "next-worker")


def test_status_without_any_state():
    status = sync_status(None, can_sync=True, generation=1, settings_changed_at=None, worker_seen_at=None, now=datetime.utcnow())
    assert status["state"] == "idle" and set(status) == FIELDS - {"id"}


def test_simultaneous_requests_make_one(ready, security_centre_engine):
    if security_centre_engine.dialect.name != "postgresql":
        pytest.skip("Row locks need PostgreSQL")

    def ask(_):
        with Session(security_centre_engine) as db:
            outcome = request_sync(db, 1)
            db.commit()
            return outcome

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sorted(pool.map(ask, range(4))) == ["already_queued"] * 3 + ["queued"]
