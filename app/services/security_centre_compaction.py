"""Store each unchanged PatchMon package list once in history saved before Kaya compared imports.

New imports already do this. This handles older ones, and only when an administrator runs it with
--apply: a dry run is the default. A host's import is folded into the previous one only when its
packages are exactly the same, apart from PatchMon's per-package check time, which Kaya never
shows and no longer keeps. Every import keeps its own summary, so History and compliance figures
don't change, and the latest package list of every host is untouched apart from that check time.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json

from sqlalchemy import delete, exists, select
from sqlalchemy.orm import Session

from app.models.models import (
    SecurityCentrePatchMonHostImport as HostImport, SecurityCentrePatchMonPackage as Package, SecurityCentrePatchMonSnapshot as Snapshot,
    SecurityCentreSyncState,
)
from app.services.security_centre import locked_configuration


@dataclass
class Result:
    hosts: int = 0
    imports: int = 0
    folded: int = 0
    rows_removed: int = 0
    rows_kept: int = 0


def _evidence(text: str) -> str:
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return text
    if not isinstance(data, dict):
        return text
    data.pop("last_checked", None)
    return json.dumps(data, separators=(",", ":"))


def _rows(db: Session, snapshot_id: int, host_id: int) -> list[dict]:
    rows = [{
        "package_name": row.package_name, "installed_version": row.installed_version, "available_version": row.available_version,
        "package_type": row.package_type, "is_security_update": bool(row.is_security_update), "evidence_json": _evidence(row.evidence_json),
    } for row in db.query(Package).filter(Package.snapshot_id == snapshot_id, Package.host_id == host_id)]
    rows.sort(key=lambda row: json.dumps(row, sort_keys=True))
    return rows


def _digest(rows: list[dict]) -> str:
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compact(db: Session, *, apply: bool, now: datetime | None = None) -> Result:
    """Fold repeated package lists into the earlier import's copy. Without apply, only counts what would change."""
    now = now or datetime.utcnow()
    locked_configuration(db)  # an import saving at the same time waits for this
    if db.scalar(select(exists().where(SecurityCentreSyncState.worker_id.isnot(None), SecurityCentreSyncState.lease_expires_at > now))):
        raise RuntimeError("A PatchMon import is running. Try again when it has finished.")
    result = Result()
    hosts = [host_id for (host_id,) in db.query(HostImport.host_id).distinct().order_by(HostImport.host_id)]
    for host_id in hosts:
        result.hosts += 1
        previous: HostImport | None = None
        previous_digest = None
        imports = db.query(HostImport).join(Snapshot, Snapshot.id == HostImport.snapshot_id).filter(
            HostImport.host_id == host_id, Snapshot.status == "complete").order_by(HostImport.snapshot_id).all()
        for item in imports:
            result.imports += 1
            own = item.packages_snapshot_id == item.snapshot_id
            rows = _rows(db, item.packages_snapshot_id, host_id)
            digest = item.inventory_digest if item.inventory_digest and not own else _digest(rows)
            if own and previous is not None and digest == previous_digest:
                result.folded += 1
                result.rows_removed += len(rows)
                if apply:
                    db.execute(delete(Package).where(Package.snapshot_id == item.snapshot_id, Package.host_id == host_id))
                    item.packages_snapshot_id = previous.packages_snapshot_id
            else:
                result.rows_kept += len(rows) if own else 0
                if apply and own:
                    # Kept rows lose only the per-package check time, so they compare equal to later imports.
                    for package in db.query(Package).filter(Package.snapshot_id == item.snapshot_id, Package.host_id == host_id):
                        package.evidence_json = _evidence(package.evidence_json)
            if apply:
                item.inventory_digest = digest
            previous, previous_digest = item, digest
        if apply:
            db.flush()
    if apply:
        db.commit()
    else:
        db.rollback()
    return result
