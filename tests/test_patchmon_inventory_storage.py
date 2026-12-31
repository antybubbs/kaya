"""An unchanged package list is stored once, without losing any import's evidence, history or retention behaviour."""
from datetime import datetime, timedelta
import json

import pytest
from sqlalchemy.orm import Session

from app.models.models import (
    SecurityCentrePatchMonHost, SecurityCentrePatchMonHostImport as HostImport, SecurityCentrePatchMonPackage as Package,
    SecurityCentrePatchMonSnapshot as Snapshot,
)
from app.services import patchmon
from app.services.patchmon import PatchMonClient, encode_patchmon_credentials, sync_patchmon_source
from app.services.security_centre import get_or_create_configuration, save_source, set_source_enabled
from app.services.security_centre_evidence import evidence_snapshot, import_history, list_packages, package_counts
from app.services.vulnerability import feeds

HOST = "550e8400-e29b-41d4-a716-4466554400aa"


@pytest.fixture()
def db(security_centre_engine):
    if security_centre_engine.dialect.name == "sqlite":
        with security_centre_engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")  # as Kaya's own SQLite connections do
    with Session(security_centre_engine) as session:
        yield session


@pytest.fixture()
def provider(db, monkeypatch):
    source = save_source(db, provider_key="patchmon", display_name="Synthetic PatchMon", source_key="patchmon_storage", enabled=True,
                         credentials=json.dumps({"api_key": "patchmon_ae_fake", "api_secret": "synthetic-secret"}),
                         endpoint_url="https://patchmon.example.invalid", network_scope="[]")
    source.encrypted_credentials = encode_patchmon_credentials("patchmon_ae_fake", "synthetic-secret")
    source.validation_state, source.validation_method = "validated", "production_provider"
    set_source_enabled(db, source.id, True)
    get_or_create_configuration(db).lifecycle_state = "active"
    db.commit()
    monkeypatch.setattr("app.services.patchmon.socket.getaddrinfo", lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))])
    state = {"packages": [], "checked": 0}

    def fake_get_json(self, path, params=None):
        if path.endswith("/hosts"):
            return {"hosts": [{"id": HOST, "hostname": "storage-1", "os_type": "Ubuntu", "os_version": "24.04", "last_update": "2026-12-20T10:00:00Z",
                               "effective_status": "active", "reporting_state": "reporting", "update_state": "updates_pending",
                               "updates_count": 1, "security_updates_count": 1, "total_packages": 3}]}
        state["checked"] += 1  # PatchMon's per-package check time changes on every report
        return {"packages": [{**item, "last_checked": f"2026-12-20T10:{state['checked']:02d}:00Z"} for item in state["packages"]]}

    monkeypatch.setattr(PatchMonClient, "_get_json", fake_get_json)

    def sync(packages):
        state["packages"] = packages
        assert sync_patchmon_source(db, source.id, "storage-worker")["status"] == "complete"
        db.expire_all()
        return db.query(Snapshot).order_by(Snapshot.id.desc()).first().id

    return sync


OLD = [
    {"name": "openssl", "current_version": "3.0.13-0ubuntu3", "available_version": "3.0.13-0ubuntu3.4", "needs_update": True, "is_security_update": True},
    {"name": "bash", "current_version": "5.2.21-2ubuntu4", "needs_update": False, "is_security_update": False},
    {"name": "linux-image-6.8.0-45-generic", "current_version": "6.8.0-45.45", "needs_update": False, "is_security_update": False},
]
NEW = [{**OLD[0], "current_version": "3.0.13-0ubuntu3.4", "available_version": None, "needs_update": False, "is_security_update": False}, *OLD[1:]]


def _host(db):
    return db.query(SecurityCentrePatchMonHost).filter_by(provider_host_id=HOST).one()


def test_an_unchanged_list_is_stored_once_and_every_import_still_reads_it(db, provider):
    first = provider(OLD)
    second = provider(OLD)
    assert db.query(Package).count() == 3
    assert [(row.snapshot_id, row.packages_snapshot_id) for row in db.query(HostImport).order_by(HostImport.snapshot_id)] == [(first, first), (second, first)]
    host = _host(db)
    assert evidence_snapshot(db, host).id == second
    assert package_counts(db, host.id, second) == {"installed": 3, "updates": 1, "security": 1, "other": 0}
    assert [item["name"] for item in list_packages(db, host.id, second)[0]] == ["openssl", "bash", "linux-image-6.8.0-45-generic"]
    assert [(row["result"], row["total"], row["security"], row["change"]) for row in import_history(db, host)] == [
        ("imported", 1, 1, "No change"), ("imported", 1, 1, "Oldest shown")]
    assert all("last_checked" not in row.evidence_json for row in db.query(Package))


def test_a_changed_list_is_stored_again_and_history_shows_the_change(db, provider):
    provider(OLD)
    latest = provider(NEW)
    assert db.query(Package).count() == 6
    host = _host(db)
    assert package_counts(db, host.id, latest)["updates"] == 0
    assert [row["change"] for row in import_history(db, host)] == ["-1 security, -1 total", "Oldest shown"]
    # A return to an earlier list compares with the latest one only, so it is stored again: correctness over size.
    provider(OLD)
    assert db.query(Package).count() == 9


def test_retention_keeps_rows_that_newer_imports_still_use(db, provider):
    first = provider(OLD)
    second = provider(OLD)
    db.get(Snapshot, first).completed_at = datetime.utcnow() - timedelta(days=400)
    db.commit()
    third = provider(OLD)
    assert db.get(Snapshot, first) is None
    assert {row.snapshot_id for row in db.query(Package)} == {second}
    assert [(row.snapshot_id, row.packages_snapshot_id) for row in db.query(HostImport).order_by(HostImport.snapshot_id)] == [(second, second), (third, second)]
    host = _host(db)
    assert package_counts(db, host.id, third)["installed"] == 3
    assert [row["total"] for row in import_history(db, host)] == [1, 1]


def test_retention_still_removes_lists_no_import_uses(db, provider):
    first = provider(OLD)
    db.get(Snapshot, first).completed_at = datetime.utcnow() - timedelta(days=400)
    db.commit()
    latest = provider(NEW)
    assert {row.snapshot_id for row in db.query(Package)} == {latest}
    assert db.query(HostImport).count() == 1


def test_installed_kernels_are_found_in_a_shared_list(db, provider):
    feeds._flavours.clear()
    provider(OLD)
    provider(OLD)
    assert feeds.kernel_flavours(db, "ubuntu") == ["24.04/6.8.0/generic"]


def test_a_host_without_packages_has_no_evidence_for_that_import(db, provider):
    provider(OLD)
    provider([])
    host = _host(db)
    assert [row["result"] for row in import_history(db, host)] == ["missing", "imported"]
    assert patchmon.SecurityCentrePatchMonHostImport is HostImport


def test_removing_the_integration_removes_shared_package_lists_too(db, provider):
    """Imports that point at an earlier import's rows go with it, in one deletion, on both databases."""
    from app.models.models import SecurityCentreSource
    provider(OLD)
    provider(OLD)
    provider(NEW)
    db.delete(db.query(SecurityCentreSource).one())  # as the Remove integration action does
    db.commit()
    assert db.query(Package).count() == 0 and db.query(HostImport).count() == 0 and db.query(Snapshot).count() == 0
