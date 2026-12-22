"""Read retained package evidence for one host. Queries only: no writes, no network."""
from __future__ import annotations

from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session, aliased

from app.models.models import (
    SecurityCentrePatchMonHost,
    SecurityCentrePatchMonHostImport as HostImport,
    SecurityCentrePatchMonPackage as Package,
    SecurityCentrePatchMonSnapshot as Snapshot,
    SecurityCentreSyncState,
)
from app.services.security_centre_views import SYNC_ERRORS, SYNC_FAILED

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


def packages_snapshot_id(db: Session, host_id: int, snapshot_id: int) -> int:
    """The import that holds this host's package rows for an import. An unchanged list is stored only once."""
    holder = db.query(HostImport.packages_snapshot_id).filter(
        HostImport.snapshot_id == snapshot_id, HostImport.host_id == host_id).scalar()
    return snapshot_id if holder is None else holder


def package_counts(db: Session, host_id: int, snapshot_id: int) -> dict[str, int]:
    installed, updates, security = db.query(*_counts()).filter(
        Package.host_id == host_id, Package.snapshot_id == packages_snapshot_id(db, host_id, snapshot_id),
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
    query = db.query(Package, _NEEDS_UPDATE).filter(
        Package.host_id == host_id, Package.snapshot_id == packages_snapshot_id(db, host_id, snapshot_id))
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


def _failure_groups(db: Session, source_id: int, after_id: int) -> list[dict[str, object]]:
    """Failed imports since a snapshot, one group for each run of failures between successful imports."""
    success = aliased(Snapshot)
    previous = select(func.max(success.id)).where(
        success.source_id == source_id, success.status == "complete", success.id < Snapshot.id,
    ).correlate(Snapshot).scalar_subquery()
    failed = select(Snapshot.id, previous.label("previous_id")).where(
        Snapshot.source_id == source_id, Snapshot.status == "failed", Snapshot.id > after_id,
    ).subquery()
    groups = db.query(func.max(failed.c.id).label("latest_id"), func.count().label("attempts")).group_by(
        failed.c.previous_id,
    ).subquery()
    return [
        {"at": at, "result": "failed", "security": None, "total": None, "attempts": attempts, "error_code": code}
        for at, code, attempts in db.query(Snapshot.completed_at, Snapshot.error_code, groups.c.attempts).join(
            groups, Snapshot.id == groups.c.latest_id,
        )
    ]


def import_history(db: Session, host: SecurityCentrePatchMonHost) -> list[dict[str, object]]:
    """Recent imports for this host, newest first, counted from the packages each one retained.

    Repeated failures share one row, so an outage never hides the successful imports.
    """
    snapshots = db.query(Snapshot.id, Snapshot.completed_at).filter(
        Snapshot.source_id == host.source_id, Snapshot.status == "complete", Snapshot.completed_at.isnot(None),
    ).order_by(Snapshot.completed_at.desc(), Snapshot.id.desc()).limit(HISTORY_LIMIT).all()
    shown = [row.id for row in snapshots]
    counts = {
        snapshot_id: (updates, security)
        for snapshot_id, updates, security in db.query(HostImport.snapshot_id, HostImport.update_count, HostImport.security_count).filter(
            HostImport.host_id == host.id, HostImport.snapshot_id.in_(shown))
    }
    # Imports recorded without a summary are counted from their own rows.
    counts.update({
        snapshot_id: (updates, security)
        for snapshot_id, _, updates, security in db.query(Package.snapshot_id, *_counts()).filter(
            Package.host_id == host.id, Package.snapshot_id.in_([item for item in shown if item not in counts]),
        ).group_by(Package.snapshot_id)
    })
    rows: list[dict[str, object]] = []
    older = None
    first_shown = 0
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
        first_shown = first_shown or snapshot.id
        rows.append(row)
    if not rows:
        return rows
    rows += _failure_groups(db, host.source_id, first_shown)
    rows.sort(key=lambda row: row["at"], reverse=True)
    # A failure from before Kaya kept failed imports exists only on the sync state.
    state = db.query(SecurityCentreSyncState).filter_by(source_id=host.source_id).one_or_none()
    if state and state.last_error_code and state.last_completed_at and state.last_completed_at > rows[0]["at"]:
        rows.insert(0, {"at": state.last_completed_at, "result": "failed", "security": None, "total": None,
                        "attempts": 1, "error_code": state.last_error_code})
    for row in rows:
        if row["result"] == "failed":
            attempts = f" ({row['attempts']} attempts)" if row["attempts"] > 1 else ""
            row["change"] = f"Previous evidence kept{attempts} · {SYNC_ERRORS.get(row['error_code'], SYNC_FAILED)}"
    return rows
