"""Optional compaction of package history saved before Kaya compared imports: nothing visible may change."""
from datetime import datetime, timedelta
import json

import pytest
from sqlalchemy.orm import Session

from app.models.models import (
    SecurityCentreConfiguration, SecurityCentrePatchMonHost as Host, SecurityCentrePatchMonHostImport as HostImport,
    SecurityCentrePatchMonPackage as Package, SecurityCentrePatchMonSnapshot as Snapshot, SecurityCentreSource, SecurityCentreSyncState,
)
from app.services.security_centre_compaction import compact
from app.services.security_centre_evidence import import_history, list_packages


@pytest.fixture()
def db(security_centre_engine):
    if security_centre_engine.dialect.name == "sqlite":
        with security_centre_engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
    with Session(security_centre_engine) as session:
        yield session


def _legacy(db, lists):
    """Imports as Kaya stored them before: every import has its own rows, with PatchMon's check time in each."""
    db.add(SecurityCentreConfiguration(id=1, lifecycle_state="active"))
    source = SecurityCentreSource(source_key="legacy", provider_key="patchmon", display_name="Legacy", is_enabled=True, validation_state="validated")
    db.add(source)
    db.flush()
    host = Host(source_id=source.id, provider_host_id="host-1", friendly_name="host-1", effective_status="active")
    db.add(host)
    db.flush()
    start = datetime(2026, 12, 1)
    for number, packages in enumerate(lists):
        snapshot = Snapshot(source_id=source.id, status="complete", completed_at=start + timedelta(hours=number), host_count=1)
        db.add(snapshot)
        db.flush()
        for name, (version, update) in packages.items():
            evidence = {"source": "patchmon", "provider_host_id": "host-1", "needs_update": update, "is_security_update": update,
                        "last_checked": f"2026-12-01T{number:02d}:00:00"}
            db.add(Package(snapshot_id=snapshot.id, host_id=host.id, package_name=name, installed_version=version, available_version=None,
                           is_security_update=update, evidence_json=json.dumps(evidence, separators=(",", ":"))))
        db.add(HostImport(snapshot_id=snapshot.id, host_id=host.id, packages_snapshot_id=snapshot.id, package_count=len(packages),
                          update_count=sum(update for _, update in packages.values()), security_count=sum(update for _, update in packages.values())))
        host.last_synced_at = snapshot.completed_at
    db.commit()
    return host


SAME = {"openssl": ("3.0.13-0ubuntu3", True), "bash": ("5.2.21-2ubuntu4", False)}
LATER = {"openssl": ("3.0.13-0ubuntu3.4", False), "bash": ("5.2.21-2ubuntu4", False)}


def _visible(db, host):
    imports = [row.snapshot_id for row in db.query(HostImport).order_by(HostImport.snapshot_id)]
    return import_history(db, host), {item: [(p["name"], p["installed"], p["needs_update"]) for p in list_packages(db, host.id, item)[0]] for item in imports}


def test_a_dry_run_changes_nothing(db):
    host = _legacy(db, [SAME, SAME, SAME, LATER])
    result = compact(db, apply=False)
    assert (result.folded, result.rows_removed) == (2, 4)
    assert db.query(Package).count() == 8 and all(row.inventory_digest is None for row in db.query(HostImport))
    assert "last_checked" in db.query(Package).first().evidence_json
    assert import_history(db, host)


def test_compaction_keeps_history_and_every_imports_packages(db):
    host = _legacy(db, [SAME, SAME, SAME, LATER, LATER])
    before = _visible(db, host)
    result = compact(db, apply=True)
    assert (result.folded, result.rows_removed, result.rows_kept) == (3, 6, 4)
    db.expire_all()
    assert db.query(Package).count() == 4
    assert _visible(db, host) == before
    assert all("last_checked" not in row.evidence_json for row in db.query(Package))
    assert compact(db, apply=True).folded == 0  # running it again changes nothing


def test_compaction_waits_for_a_running_import(db):
    _legacy(db, [SAME, SAME])
    db.add(SecurityCentreSyncState(source_id=db.query(SecurityCentreSource.id).scalar(), worker_id="worker",
                                   lease_expires_at=datetime.utcnow() + timedelta(minutes=1)))
    db.commit()
    with pytest.raises(RuntimeError):
        compact(db, apply=True)
    assert db.query(Package).count() == 4
