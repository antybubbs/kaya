"""Delete stale DHCP and discovery rows from an asset's network assignment history.

``asset_network_assignments`` holds current assignments (``ended_at`` is empty)
and closed ones. Only closed rows are ever deleted, and only when Kaya doesn't
need them to run. Stored Network Traffic usage never keeps a row: it gets its
own record of who held the address. See docs/asset-assignment-history.md.
"""

from collections import Counter
from datetime import datetime, timedelta
import ipaddress
import json
import logging

from sqlalchemy import and_, or_, text
from sqlalchemy.orm import Session

from app.db.dialect import begin_serialised_write
from app.db.session import SessionLocal, database_write_context
from app.models.models import (
    AssetIdentityEvidence, AssetNetworkAssignment, DHCPLeaseHistory, RemoteManagerSetting, TrafficAddressOwner,
    TrafficDeviceAggregate, TrafficDeviceMonitoring, TrafficDeviceMonitoringPeriod, TrafficEndpointAggregate,
)
from app.services.asset_identity import ADOPTION_PROVENANCE, DHCP_RECONCILIATION_PROVENANCE, _dhcp_lease_identifiers
from app.services.audit import write_audit
from app.services.modules import MODULE_BY_KEY, module_is_enabled
from app.services.site_settings import get_site_setting


logger = logging.getLogger(__name__)
ENABLED_SETTING = "asset_assignment_purge_enabled"
DAYS_SETTING = "asset_assignment_purge_days"
# Written by Kaya only: the last result, and when the daily run last started.
LAST_RESULT_KEY = "asset_assignment_purge_last_result"
LAST_SCHEDULED_KEY = "asset_assignment_purge_last_scheduled"
DAY_CHOICES = {"7": "7 days", "15": "15 days", "30": "30 days"}
# Written automatically from DHCP and discovery. Static, traffic-context and
# manually confirmed assignments have other values and are never deleted.
TEMPORARY_PROVENANCES = (DHCP_RECONCILIATION_PROVENANCE, ADOPTION_PROVENANCE)
# Why a row stayed, in the order the result lists them.
KEPT_REASONS = {
    "current": "Current or latest assignment of an asset",
    "active_lease": "Needed for an active DHCP lease",
    "managed": "Manual, static or managed IP record",
    "identity": "Needed to recognise a device",
    "tracked": "Set up for Network Traffic device tracking",
    "recent": "Ended too recently to remove",
    "busy": "In use during the purge",
}
PURGE_LOCK = 739_184_401
CHUNK = 500
TRAFFIC_BUCKET_SECONDS = (300, 3600, 86400)


class PurgeBusy(RuntimeError):
    """Another purge is running."""


def clean_days(value: object) -> str:
    """Return a permitted retention period, or raise ``ValueError``."""
    days = str(value or "").strip()
    if days not in DAY_CHOICES:
        raise ValueError("Choose 7, 15 or 30 days for network assignment history.")
    return days


def _saved_days(db: Session) -> str:
    """The saved period. A damaged value falls back to the longest one."""
    days = get_site_setting(db, DAYS_SETTING)
    return days if days in DAY_CHOICES else "30"


def _write_setting(db: Session, key: str, value: str) -> None:
    row = db.query(RemoteManagerSetting).filter(RemoteManagerSetting.key == key).first()
    if not row:
        row = RemoteManagerSetting(key=key)
        db.add(row)
    row.value = value


def purge_status(db: Session) -> dict:
    """What the settings card shows."""
    try:
        last = json.loads(get_site_setting(db, LAST_RESULT_KEY) or "null")
        last = {**last, "at": datetime.fromisoformat(last["at"])} if last else None
        if last:
            # Results from before the reasons were recorded hold only a number.
            kept = last["kept"] if isinstance(last["kept"], dict) else {}
            last["kept"] = [(label, kept[key]) for key, label in KEPT_REASONS.items() if kept.get(key)]
    except (KeyError, TypeError, ValueError):
        last = None
    return {"enabled": get_site_setting(db, ENABLED_SETTING) == "1", "days": _saved_days(db), "choices": DAY_CHOICES, "last": last}


def _chunks(values):
    values = list(values)
    return (values[index:index + CHUNK] for index in range(0, len(values), CHUNK))


def _active_leases(db: Session) -> tuple[set[int], dict[str, datetime]]:
    """Active lease ids, and since when each address has had an active lease."""
    ids, since = set(), {}
    for lease_id, address, first_seen in db.query(DHCPLeaseHistory.id, DHCPLeaseHistory.ip_address, DHCPLeaseHistory.first_seen_at).filter(DHCPLeaseHistory.is_active.is_(True)):
        ids.add(lease_id)
        try:
            address = ipaddress.ip_address(address.strip()).compressed
        except ValueError:
            continue
        since[address] = min(first_seen, since.get(address, first_seen))
    return ids, since


def _needed_ids(db: Session) -> dict[int, str]:
    """The newest row for each thing that Kaya looks up in closed rows, and why."""
    active, active_since = _active_leases(db)
    proven = {(kind, value) for kind, value in db.query(AssetIdentityEvidence.evidence_type, AssetIdentityEvidence.normalised_value).filter(
        AssetIdentityEvidence.evidence_type.in_(("mac", "dhcp_client_id")), AssetIdentityEvidence.status == "confirmed",
        AssetIdentityEvidence.revoked_at.is_(None), AssetIdentityEvidence.asset_id.isnot(None),
    )}
    rows = db.query(
        AssetNetworkAssignment.id, AssetNetworkAssignment.asset_id, AssetNetworkAssignment.address, AssetNetworkAssignment.started_at,
        AssetNetworkAssignment.ended_at, AssetNetworkAssignment.dhcp_lease_id, DHCPLeaseHistory.provider_id, DHCPLeaseHistory.mac_address,
        DHCPLeaseHistory.provider_lease_id,
    ).outerjoin(DHCPLeaseHistory, DHCPLeaseHistory.id == AssetNetworkAssignment.dhcp_lease_id).filter(
        AssetNetworkAssignment.status == "confirmed", AssetNetworkAssignment.asset_id.isnot(None),
    )
    newest: dict[tuple, tuple] = {}
    for row in rows:
        ended = row.ended_at or datetime.max
        rank = (ended, row.started_at, row.id)
        # An empty interval says nothing about where the asset was, so it is the
        # latest only if there is nothing else.
        ranks = {("current", row.asset_id): (ended > row.started_at, *rank)}
        if row.dhcp_lease_id in active:
            ranks["active_lease", row.asset_id, "lease", row.dhcp_lease_id] = rank
        if row.address in active_since:
            # Reconciliation must not date a new assignment back over this one.
            ranks["active_lease", row.asset_id, "address", row.address] = rank
        if row.dhcp_lease_id and not row.mac_address:
            # Discovery recognises a device without a MAC address only by this
            # link, and uses the one that started last.
            ranks["identity", "lease", row.dhcp_lease_id] = (row.started_at, row.id)
        if row.dhcp_lease_id:
            # Without confirmed evidence, an earlier lease is how reconciliation
            # finds the asset of a MAC address or DHCP client ID.
            mac, clients = _dhcp_lease_identifiers(row)
            for kind, value in [("mac", mac), *(("dhcp_client_id", client) for client in clients)]:
                if value and (kind, value) not in proven:
                    ranks["identity", row.asset_id, row.provider_id, kind, value] = rank
        for key, value in ranks.items():
            if key not in newest or value > newest[key]:
                newest[key] = value
    needed: dict[int, str] = {}
    for reason in ("current", "active_lease", "identity"):
        for key, rank in newest.items():
            if key[0] == reason and not (key[2:3] == ("address",) and rank[0] <= active_since[key[3]]):
                needed.setdefault(rank[-1], reason)
    return needed


def _stored_usage(db: Session, row) -> bool:
    """Whether Network Traffic holds usage for this address and time."""
    return db.query(TrafficEndpointAggregate.endpoint_ip).filter(
        TrafficEndpointAggregate.endpoint_ip == row.address,
        or_(*(and_(
            TrafficEndpointAggregate.bucket_seconds == seconds,
            TrafficEndpointAggregate.bucket_start > row.started_at - timedelta(seconds=seconds),
            TrafficEndpointAggregate.bucket_start < row.ended_at,
        ) for seconds in TRAFFIC_BUCKET_SECONDS)),
    ).first() is not None


def _stale_rows(db: Session, cutoff: datetime) -> tuple[list, dict[str, int]]:
    """Lock the old rows, and return those that can go and why each other row stays."""
    row_type = (
        AssetNetworkAssignment.id, AssetNetworkAssignment.asset_id, AssetNetworkAssignment.address, AssetNetworkAssignment.vlan_id,
        AssetNetworkAssignment.network_cidr, AssetNetworkAssignment.started_at, AssetNetworkAssignment.ended_at,
    )
    temporary = and_(
        AssetNetworkAssignment.status == "confirmed", AssetNetworkAssignment.provenance.in_(TEMPORARY_PROVENANCES),
        AssetNetworkAssignment.ip_address_id.is_(None), AssetNetworkAssignment.source_id.is_(None),
    )
    old = db.query(*row_type).filter(temporary, AssetNetworkAssignment.ended_at < cutoff).order_by(
        AssetNetworkAssignment.id
    ).with_for_update(skip_locked=True).all()
    # Everything below is read after the rows are locked, so a reference that
    # was added in the meantime is seen and no new one can appear.
    needed = _needed_ids(db)
    tracked: set[int] = set()
    for chunk in _chunks(row.id for row in old):
        # Device tracking needs a source, which these rows never have. Its foreign
        # keys would delete usage with the row, so make sure.
        for model in (TrafficDeviceMonitoring, TrafficDeviceMonitoringPeriod, TrafficDeviceAggregate):
            tracked.update(found for (found,) in db.query(model.assignment_id).filter(model.assignment_id.in_(chunk)).distinct())
    removable = [row for row in old if row.id not in needed and row.id not in tracked]
    kept = Counter(needed.get(row.id, "tracked") for row in old if row.id in needed or row.id in tracked)
    total = db.query(AssetNetworkAssignment.id).count()
    kept["current"] += db.query(AssetNetworkAssignment.id).filter(temporary, AssetNetworkAssignment.ended_at.is_(None)).count()
    kept["recent"] = db.query(AssetNetworkAssignment.id).filter(temporary, AssetNetworkAssignment.ended_at >= cutoff).count()
    kept["managed"] = total - db.query(AssetNetworkAssignment.id).filter(temporary).count()
    kept["busy"] = total - len(removable) - sum(kept.values())
    return removable, {reason: kept[reason] for reason in KEPT_REASONS if kept[reason] > 0}


def _remove(db: Session, rows: list) -> None:
    """Delete the rows. Stored usage keeps the asset, address and time it belongs to."""
    db.add_all([TrafficAddressOwner(
        asset_id=row.asset_id, address=row.address, vlan_id=row.vlan_id, network_cidr=row.network_cidr,
        started_at=row.started_at, ended_at=row.ended_at,
    ) for row in rows if _stored_usage(db, row)])
    db.flush()
    for chunk in _chunks(row.id for row in rows):
        db.query(AssetNetworkAssignment).filter(AssetNetworkAssignment.id.in_(chunk)).delete(synchronize_session=False)


def _scheduled_run_due(db: Session, now: datetime) -> bool:
    if get_site_setting(db, ENABLED_SETTING) != "1" or not module_is_enabled(db, MODULE_BY_KEY["asset_manager"]):
        return False
    try:
        last = datetime.fromisoformat(get_site_setting(db, LAST_SCHEDULED_KEY))
    except ValueError:
        return True
    return not now - timedelta(days=1) < last <= now


def _begin(db: Session) -> None:
    """One purge at a time: the writer lock on SQLite, an advisory lock on PostgreSQL."""
    begin_serialised_write(db)
    if db.get_bind().dialect.name == "postgresql" and not db.execute(
        text("SELECT pg_try_advisory_xact_lock(:lock_key)"), {"lock_key": PURGE_LOCK}
    ).scalar():
        db.rollback()
        raise PurgeBusy("A purge is already running.")


def _record(db: Session, user, ip_address: str | None, now: datetime, days: int, removed: int, kept: dict[str, int], *, ok: bool) -> None:
    """Store the result for the settings card and, where needed, audit it."""
    trigger = "manual" if user else "scheduled"
    _write_setting(db, LAST_RESULT_KEY, json.dumps({
        "at": now.isoformat(timespec="seconds"), "trigger": trigger, "days": days, "removed": removed, "kept": kept, "ok": ok,
    }))
    if not user:
        _write_setting(db, LAST_SCHEDULED_KEY, now.isoformat(timespec="seconds"))
    if user or removed or not ok:
        audit = write_audit(
            db, user, "purge" if ok else "purge_failed", "asset_network_assignment", trigger, ip_address,
            detail=f"Removed {removed} stale network assignment record(s) older than {days} days" if ok else "Network assignment history could not be purged; nothing was removed",
            category="data", severity="warning", capture_tier="essential",
            metadata={"trigger": trigger, "retention_days": days, "removed": removed, "kept": kept},
            force=True, commit=False,
        )
        if audit is None:
            raise RuntimeError("The purge could not be audited.")


def _purge(db: Session, days: str | None, user, ip_address: str | None, now: datetime) -> dict | None:
    """Purge once in one transaction. ``user`` is empty for the daily run, which uses the saved period."""
    try:
        with database_write_context("asset_manager", "assignment_history_purge"):
            _begin(db)
            if not user:
                if not _scheduled_run_due(db, now):
                    db.rollback()
                    return None
                days = _saved_days(db)
            removable, kept = _stale_rows(db, now - timedelta(days=int(days)))
            _remove(db, removable)
            _record(db, user, ip_address, now, int(days), len(removable), kept, ok=True)
            db.commit()
    except PurgeBusy:
        raise
    except Exception:
        db.rollback()
        logger.exception("asset_manager.assignment_purge.failed trigger=%s", "manual" if user else "scheduled")
        try:
            begin_serialised_write(db)
            _record(db, user, ip_address, now, int(days or _saved_days(db)), 0, {}, ok=False)
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("asset_manager.assignment_purge.result_not_recorded")
        raise
    logger.info("asset_manager.assignment_purge.completed trigger=%s days=%s removed=%s kept=%s", "manual" if user else "scheduled", days, len(removable), kept)
    return {"removed": len(removable), "kept": kept, "days": int(days)}


def purge_now(db: Session, user, days: object, *, ip_address: str | None = None, now: datetime | None = None) -> dict:
    if not user or user.role != "admin":
        raise PermissionError("Administrator access is required.")
    return _purge(db, clean_days(days), user, ip_address, now or datetime.utcnow())


def run_scheduled_purge(session_factory=SessionLocal, *, now: datetime | None = None) -> dict | None:
    """Called hourly by the retention loop; purges at most once a day."""
    now = now or datetime.utcnow()
    with session_factory() as db:
        if not _scheduled_run_due(db, now):
            return None
        try:
            return _purge(db, None, None, None, now)
        except PurgeBusy:
            return None
