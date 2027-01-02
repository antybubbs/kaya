"""Delete stale DHCP and discovery rows from an asset's network assignment history.

``asset_network_assignments`` holds current assignments (``ended_at`` is empty)
and closed ones. Only closed rows are ever deleted, and only when nothing in
Kaya still reads them. See docs/asset-assignment-history.md for each rule.
"""

from datetime import datetime, timedelta
import ipaddress
import json
import logging

from sqlalchemy import and_, or_, text
from sqlalchemy.orm import Session

from app.db.dialect import begin_serialised_write
from app.db.session import SessionLocal, database_write_context
from app.models.models import (
    AssetNetworkAssignment, DHCPLeaseHistory, RemoteManagerSetting, TrafficDeviceAggregate,
    TrafficDeviceMonitoring, TrafficDeviceMonitoringPeriod, TrafficEndpointAggregate,
)
from app.services.asset_identity import ADOPTION_PROVENANCE, DHCP_RECONCILIATION_PROVENANCE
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
    except (KeyError, TypeError, ValueError):
        last = None
    return {"enabled": get_site_setting(db, ENABLED_SETTING) == "1", "days": _saved_days(db), "choices": DAY_CHOICES, "last": last}


def _chunks(values):
    values = list(values)
    return (values[index:index + CHUNK] for index in range(0, len(values), CHUNK))


def _latest_ids(db: Session) -> set[int]:
    """The newest real assignment of every asset, address and DHCP identity."""
    rows = db.query(
        AssetNetworkAssignment.id, AssetNetworkAssignment.asset_id, AssetNetworkAssignment.address,
        AssetNetworkAssignment.vlan_id, AssetNetworkAssignment.started_at, AssetNetworkAssignment.ended_at,
        DHCPLeaseHistory.provider_id, DHCPLeaseHistory.mac_address, DHCPLeaseHistory.provider_lease_id,
    ).outerjoin(DHCPLeaseHistory, DHCPLeaseHistory.id == AssetNetworkAssignment.dhcp_lease_id).filter(
        AssetNetworkAssignment.status == "confirmed",
        or_(AssetNetworkAssignment.ended_at.is_(None), AssetNetworkAssignment.ended_at > AssetNetworkAssignment.started_at),
    )
    newest: dict[tuple, tuple] = {}
    for row in rows:
        rank = (row.ended_at or datetime.max, row.started_at, row.id)
        keys = [("address", row.address, row.vlan_id)]
        if row.asset_id is not None:
            keys.append(("asset", row.asset_id))
            if row.mac_address:
                keys.append(("mac", row.asset_id, row.provider_id, row.mac_address))
            if row.provider_lease_id:
                keys.append(("client", row.asset_id, row.provider_id, row.provider_lease_id))
        for key in keys:
            if key not in newest or rank > newest[key]:
                newest[key] = rank
    return {rank[2] for rank in newest.values()}


def _needed_by_traffic(db: Session, row) -> bool:
    """Whether stored usage for this address and time still relies on the row."""
    return db.query(TrafficEndpointAggregate.endpoint_ip).filter(
        TrafficEndpointAggregate.endpoint_ip == row.address,
        or_(*(and_(
            TrafficEndpointAggregate.bucket_seconds == seconds,
            TrafficEndpointAggregate.bucket_start > row.started_at - timedelta(seconds=seconds),
            TrafficEndpointAggregate.bucket_start < row.ended_at,
        ) for seconds in TRAFFIC_BUCKET_SECONDS)),
    ).first() is not None


def _stale_rows(db: Session, cutoff: datetime) -> tuple[list[int], int]:
    """Lock the old rows, and return the ids that can go and how many must stay."""
    old = db.query(
        AssetNetworkAssignment.id, AssetNetworkAssignment.address, AssetNetworkAssignment.started_at,
        AssetNetworkAssignment.ended_at, AssetNetworkAssignment.dhcp_lease_id,
    ).filter(
        AssetNetworkAssignment.status == "confirmed",
        AssetNetworkAssignment.ended_at < cutoff,
        # An empty interval is an adoption marker, not history.
        AssetNetworkAssignment.ended_at > AssetNetworkAssignment.started_at,
        AssetNetworkAssignment.provenance.in_(TEMPORARY_PROVENANCES),
        AssetNetworkAssignment.ip_address_id.is_(None),
    ).order_by(AssetNetworkAssignment.id).with_for_update(skip_locked=True).all()
    # Everything below is read after the rows are locked, so a reference that
    # was added in the meantime is seen and no new one can appear.
    keep = _latest_ids(db)
    for chunk in _chunks(row.id for row in old):
        # These tables delete their own rows when the assignment goes.
        for model in (TrafficDeviceMonitoring, TrafficDeviceMonitoringPeriod, TrafficDeviceAggregate):
            keep.update(found for (found,) in db.query(model.assignment_id).filter(model.assignment_id.in_(chunk)).distinct())
    unidentified_leases: set[int] = set()
    for chunk in _chunks({row.dhcp_lease_id for row in old if row.dhcp_lease_id}):
        unidentified_leases.update(found for (found,) in db.query(DHCPLeaseHistory.id).filter(
            DHCPLeaseHistory.id.in_(chunk), or_(DHCPLeaseHistory.mac_address.is_(None), DHCPLeaseHistory.mac_address == ""),
        ))
    active_since: dict[str, datetime] = {}
    for address, first_seen in db.query(DHCPLeaseHistory.ip_address, DHCPLeaseHistory.first_seen_at).filter(DHCPLeaseHistory.is_active.is_(True)):
        try:
            address = ipaddress.ip_address(address.strip()).compressed
        except ValueError:
            continue
        active_since[address] = min(first_seen, active_since.get(address, first_seen))
    removable = [
        row.id for row in old
        if row.id not in keep
        # Discovery recognises a device without a MAC address only by this link.
        and row.dhcp_lease_id not in unidentified_leases
        # Reconciliation must not date a new assignment back over this one.
        and not (row.address in active_since and active_since[row.address] < row.ended_at)
        and not _needed_by_traffic(db, row)
    ]
    return removable, len(old) - len(removable)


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


def _record(db: Session, user, ip_address: str | None, now: datetime, days: int, removed: int, kept: int, *, ok: bool) -> None:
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
            for chunk in _chunks(removable):
                db.query(AssetNetworkAssignment).filter(AssetNetworkAssignment.id.in_(chunk)).delete(synchronize_session=False)
            _record(db, user, ip_address, now, int(days), len(removable), kept, ok=True)
            db.commit()
    except PurgeBusy:
        raise
    except Exception:
        db.rollback()
        logger.exception("asset_manager.assignment_purge.failed trigger=%s", "manual" if user else "scheduled")
        try:
            begin_serialised_write(db)
            _record(db, user, ip_address, now, int(days or _saved_days(db)), 0, 0, ok=False)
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
