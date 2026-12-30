"""Retire, reinstate and delete PatchMon hosts in Kaya. PatchMon itself is only ever read.

A host is known only by its integration and PatchMon's own host ID, never by its name or address,
so a reinstalled machine's new record is a different host from its old one.

Every change here takes the configuration lock. An import takes the same lock before it saves, and
only then reads which hosts are retired or deleted, so one that was already running can't undo a change.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.models import (
    SecurityCentreDeletedHost as DeletedHost, SecurityCentrePatchMonHost as Host, SecurityCentrePatchMonHostImport as HostImport,
    SecurityCentrePatchMonPackage as Package, SecurityCentreSource, SecurityFinding, SecurityIntelligenceFeed as Feed,
    SecurityInventorySubject as Subject,
)
from app.services.audit import write_audit
from app.services.security_centre import locked_configuration
from app.services.vulnerability.feeds import ensure_feeds


class HostChanged(Exception):
    """The host is gone, or isn't in the state the administrator saw."""


class ResultsUpdating(Exception):
    """Vulnerability matching is running, so a host's evidence can't be deleted yet."""


def host_name(host: Host) -> str:
    return host.friendly_name or host.hostname or host.provider_host_id


def _locked_host(db: Session, host_id: int, provider_host_id: str, *, retired: bool) -> Host:
    """The host the administrator saw. The PatchMon ID is checked too, because SQLite can reuse a deleted row's number."""
    locked_configuration(db)
    host = db.query(Host).join(SecurityCentreSource).filter(
        Host.id == host_id, Host.provider_host_id == provider_host_id, SecurityCentreSource.provider_key == "patchmon",
    ).populate_existing().with_for_update(of=Host).one_or_none()
    if host is None or (host.retired_at is not None) is not retired:
        raise HostChanged
    return host


def _refresh_results(db: Session) -> None:
    """Count vulnerabilities again without waiting for the next check. Skipped while there are no results to count."""
    from app.services.vulnerability.matching import refresh_totals  # matching uses the PatchMon module, which uses this one

    db.flush()
    if ensure_feeds(db)["matching"].is_ready:
        refresh_totals(db)


def retire_host(db: Session, host_id: int, provider_host_id: str) -> Host:
    """Leave a host out of every current figure and keep its evidence. The caller audits and commits."""
    host = _locked_host(db, host_id, provider_host_id, retired=False)
    host.retired_at, host.reported_again_at = datetime.utcnow(), None
    _refresh_results(db)
    return host


def reinstate_host(db: Session, host_id: int, provider_host_id: str) -> Host:
    """Make a retired host active again. Its evidence is out of date until the next import."""
    host = _locked_host(db, host_id, provider_host_id, retired=True)
    host.retired_at = host.reported_again_at = None
    _refresh_results(db)
    return host


def stored_evidence(db: Session, host: Host) -> dict[str, int]:
    """What deleting a host removes, for the confirmation page and the audit log."""
    return {
        "imports": db.query(func.count(HostImport.id)).filter(HostImport.host_id == host.id).scalar(),
        "packages": db.query(func.count(Package.id)).filter(Package.host_id == host.id).scalar(),
        "findings": db.query(func.count(SecurityFinding.id)).join(Subject, Subject.id == SecurityFinding.subject_id).filter(
            Subject.patchmon_host_id == host.id).scalar(),
    }


def delete_host(db: Session, host_id: int, provider_host_id: str) -> tuple[str, int, dict[str, int]]:
    """Delete a retired host with its own evidence, and remember not to import it again.

    The database deletes the host's imports, package lists and findings with it. Those rows belong to this
    host alone. Assets, other hosts, imports as a whole and package versions shared between hosts stay.
    """
    host = _locked_host(db, host_id, provider_host_id, retired=True)
    ensure_feeds(db)
    # Matching writes rows that refer to hosts. Holding its row stops a run from starting until this is saved.
    matching = db.query(Feed).filter_by(key="matching").populate_existing().with_for_update().one()
    if matching.worker_id and matching.lease_expires_at and matching.lease_expires_at > datetime.utcnow():
        raise ResultsUpdating
    name, source_id, removed = host_name(host), host.source_id, stored_evidence(db, host)
    db.add(DeletedHost(source_id=source_id, provider_host_id=host.provider_host_id, name=name, deleted_at=datetime.utcnow()))
    db.delete(host)
    _refresh_results(db)
    return name, source_id, removed


def allow_import(db: Session, deleted_id: int, provider_host_id: str) -> DeletedHost:
    """Let PatchMon's record of a deleted host be imported again, as a new host."""
    locked_configuration(db)
    record = db.query(DeletedHost).filter_by(id=deleted_id, provider_host_id=provider_host_id).with_for_update().one_or_none()
    if record is None:
        raise HostChanged
    db.delete(record)
    return record


def held_back(db: Session, source_id: int) -> dict[str, Host | DeletedHost]:
    """Retired and deleted hosts of one integration, by PatchMon host ID. Imports leave these alone."""
    retired = db.query(Host).filter(Host.source_id == source_id, Host.retired_at.isnot(None)).populate_existing()
    deleted = db.query(DeletedHost).filter(DeletedHost.source_id == source_id).populate_existing()
    return {record.provider_host_id: record for record in (*deleted, *retired)}


def note_report(db: Session, record: Host | DeletedHost, checked_in_at: datetime | None) -> None:
    """Remember that a retired or deleted host's agent has checked in since. Part of the import's own transaction."""
    since = record.retired_at if isinstance(record, Host) else record.deleted_at
    if checked_in_at is None or checked_in_at <= since:
        return
    if record.reported_again_at is None:
        retired = isinstance(record, Host)
        write_audit(
            db, None, "security_centre_host_reporting_again",
            "security_centre_patchmon_host" if retired else "security_centre_deleted_host", str(record.id),
            detail=f"PatchMon reports a {'retired' if retired else 'deleted'} host again. It was not imported.", severity="warning",
            metadata={"source_id": record.source_id, "provider_host_id": record.provider_host_id}, force=True, commit=False,
        )
    record.reported_again_at = checked_in_at


def reporting_again(db: Session) -> int:
    """How many retired or deleted hosts have checked in with PatchMon since."""
    return (
        db.query(func.count(Host.id)).filter(Host.retired_at.isnot(None), Host.reported_again_at.isnot(None)).scalar()
        + db.query(func.count(DeletedHost.id)).filter(DeletedHost.reported_again_at.isnot(None)).scalar()
    )
