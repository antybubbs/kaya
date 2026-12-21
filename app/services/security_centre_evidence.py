"""Read retained package evidence for one host. Queries only: no writes, no network."""
from __future__ import annotations

from sqlalchemy import and_, case, func
from sqlalchemy.orm import Session

from app.models.models import (
    SecurityCentrePatchMonHost,
    SecurityCentrePatchMonPackage as Package,
    SecurityCentrePatchMonSnapshot as Snapshot,
    SecurityCentreSyncState,
)

PACKAGES_PER_PAGE = 20
PREVIEW_LIMIT = 5
HISTORY_LIMIT = 20

# The importer writes this evidence as compact JSON, with a real boolean or null.
_NEEDS_UPDATE = Package.evidence_json.contains('"needs_update":true', autoescape=True)
_SECURITY = and_(_NEEDS_UPDATE, Package.is_security_update.is_(True))


def _counts():
    return (
        func.count(Package.id),
        func.coalesce(func.sum(case((_NEEDS_UPDATE, 1), else_=0)), 0),
        func.coalesce(func.sum(case((_SECURITY, 1), else_=0)), 0),
    )


def evidence_snapshot(db: Session, host: SecurityCentrePatchMonHost) -> Snapshot | None:
    """The import that last updated this host, which may be older than the source's latest one."""
    if host.last_synced_at is None:
        return None
    return db.query(Snapshot).filter(
        Snapshot.source_id == host.source_id,
        Snapshot.status == "complete",
        Snapshot.completed_at == host.last_synced_at,
    ).order_by(Snapshot.id.desc()).first()


def package_counts(db: Session, host_id: int, snapshot_id: int) -> dict[str, int]:
    installed, updates, security = db.query(*_counts()).filter(
        Package.host_id == host_id, Package.snapshot_id == snapshot_id,
    ).one()
    return {"installed": installed, "updates": updates, "security": security, "other": updates - security}


def _package(row: Package, needs_update: bool) -> dict[str, object]:
    return {
        "name": row.package_name,
        "installed": row.installed_version,
        "available": row.available_version if needs_update else None,
        "category": row.package_type,
        "needs_update": needs_update,
        "is_security": needs_update and row.is_security_update,
    }


def list_packages(
    db: Session, host_id: int, snapshot_id: int, *, kind: str = "", q: str = "", limit: int | None = None, offset: int = 0,
) -> tuple[list[dict[str, object]], int]:
    """Packages and the number matching, security updates first, then other updates, then by name."""
    query = db.query(Package, _NEEDS_UPDATE).filter(Package.host_id == host_id, Package.snapshot_id == snapshot_id)
    if kind == "security":
        query = query.filter(_SECURITY)
    elif kind == "other":
        query = query.filter(_NEEDS_UPDATE, Package.is_security_update.is_(False))
    elif kind == "updates":
        query = query.filter(_NEEDS_UPDATE)
    if q:
        query = query.filter(Package.package_name.icontains(q, autoescape=True))
    total = query.count()
    rows = query.order_by(
        case((_SECURITY, 0), (_NEEDS_UPDATE, 1), else_=2), func.lower(Package.package_name), Package.id,
    ).offset(offset).limit(limit).all()
    return [_package(row, bool(needs_update)) for row, needs_update in rows], total


def _change(current: dict[str, object], older: dict[str, object] | None) -> str:
    if older is None:
        return "Oldest shown"
    parts = [
        f"{current[key] - older[key]:+d} {key}" for key in ("security", "total") if current[key] != older[key]
    ]
    return ", ".join(parts) or "No change"


def import_history(db: Session, host: SecurityCentrePatchMonHost) -> list[dict[str, object]]:
    """Recent imports for this host, newest first, counted from the packages each one retained.

    Failed imports leave no snapshot, so only the source's latest failure can be listed.
    """
    snapshots = db.query(Snapshot.id, Snapshot.completed_at).filter(
        Snapshot.source_id == host.source_id, Snapshot.status == "complete", Snapshot.completed_at.isnot(None),
    ).order_by(Snapshot.completed_at.desc(), Snapshot.id.desc()).limit(HISTORY_LIMIT).all()
    counts = {
        snapshot_id: (updates, security)
        for snapshot_id, _, updates, security in db.query(Package.snapshot_id, *_counts()).filter(
            Package.host_id == host.id, Package.snapshot_id.in_([row.id for row in snapshots]),
        ).group_by(Package.snapshot_id)
    }
    rows: list[dict[str, object]] = []
    older = None
    for snapshot in reversed(snapshots):
        if snapshot.id in counts:
            total, security = counts[snapshot.id]
            row = {"at": snapshot.completed_at, "result": "imported", "security": security, "total": total}
            row["change"] = _change(row, older)
            older = row
        elif older is None:
            continue  # before this host first appeared in the imports shown
        else:
            row = {"at": snapshot.completed_at, "result": "missing", "security": None, "total": None,
                   "change": "No package evidence for this host"}
        rows.append(row)
    rows.reverse()
    state = db.query(SecurityCentreSyncState).filter_by(source_id=host.source_id).one_or_none()
    if rows and state and state.last_error_code and state.last_completed_at and state.last_completed_at > rows[0]["at"]:
        rows.insert(0, {"at": state.last_completed_at, "result": "failed", "security": None, "total": None,
                        "change": "Previous evidence kept"})
    return rows
