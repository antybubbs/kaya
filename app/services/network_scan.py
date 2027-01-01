"""Native Network Scan: which addresses in an authorised VLAN answer.

Observations are evidence, never managed records. The background part of a scan uses a database connection
that can read, but can write only to ``network_scans`` and ``network_scan_observations``. See ADR-0007.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
import logging
import re
import socket
import struct
import threading

from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.session import SessionLocal, database_write_context
from app.models.models import DHCPRange, IPAddress, NetworkScan, NetworkScanObservation, User, VLAN
from app.services.network_scan_probe import ScanResults, probe
from app.services.site_settings import get_site_setting

logger = logging.getLogger(__name__)

MAX_ADDRESSES = 1024
SCANS_KEPT_PER_VLAN = 20
ADDRESSES_KEPT_PER_VLAN = 4096
COOLDOWN = timedelta(seconds=10)
STALE_AFTER = timedelta(seconds=60)
IDLE_POLL_SECONDS = 30
SCAN_SLOT = "scan"
HOSTNAME_SETTING = "network_scan_hostname_lookup"
PRIVATE_NETWORKS = tuple(IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
STATUS_LABELS = {
    "queued": "Waiting to start", "running": "Running", "completed": "Completed", "partial": "Partly completed",
    "cancelled": "Cancelled", "interrupted": "Interrupted", "failed": "Failed",
}
STAGE_LABELS = {"ping": "Sending pings", "tcp": "Checking addresses that didn't answer a ping", "names": "Looking up host names"}
_WRITABLE = re.compile(
    r'\s*(?:SELECT\b|(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+"?(?:network_scans|network_scan_observations)"?[\s(])',
    re.IGNORECASE,
)
_wake = threading.Event()
_stopping = threading.Event()


class ScanRefused(ValueError):
    """A scan cannot start. The message is safe to show."""


class ScanStopped(Exception):
    def __init__(self, status: str, message: str, *, save: bool):
        super().__init__(message)
        self.status, self.message, self.save = status, message, save


@contextmanager
def scan_session(session_factory=SessionLocal):
    """A session whose connection refuses to write to anything except the two scan tables."""
    with session_factory() as probe_session:
        engine = probe_session.get_bind()
    with engine.connect() as connection:
        def refuse_other_writes(_connection, _cursor, statement, _parameters, _context, _executemany):
            if not _WRITABLE.match(statement):
                raise PermissionError("Native Network Scan may write only to its own tables.")

        event.listen(connection, "before_cursor_execute", refuse_other_writes)
        session = Session(bind=connection, autoflush=False, expire_on_commit=False)
        try:
            yield session
        except BaseException:
            session.rollback()
            raise
        finally:
            session.close()


def own_networks() -> list[IPv4Network]:
    """Networks that Kaya's container is attached to. They hold its database, so they are never scanned."""
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            lines = routes.read().splitlines()[1:]
        networks = []
        for line in lines:
            _name, destination, gateway, flags, _ref, _use, _metric, mask = line.split()[:8]
            if int(flags, 16) & 1 and int(gateway, 16) == 0 and int(mask, 16):
                address, netmask = (socket.inet_ntoa(struct.pack("<I", int(value, 16))) for value in (destination, mask))
                networks.append(IPv4Network(f"{address}/{netmask}"))
    except (OSError, ValueError) as exc:
        raise ScanRefused("Kaya couldn't read its own network details, so it can't scan safely.") from exc
    if not networks:
        raise ScanRefused("Kaya couldn't read its own network details, so it can't scan safely.")
    return networks


def vlan_network(db: Session, vlan: VLAN) -> IPv4Network:
    """The VLAN's subnet when it is safe to scan. Raises ScanRefused with the reason when it is not."""
    if not vlan.subnet_cidr:
        raise ScanRefused(f"{vlan.name} has no subnet. Add one before scanning it.")
    try:
        network = ip_network(vlan.subnet_cidr, strict=False)
    except ValueError as exc:
        raise ScanRefused(f"{vlan.name} doesn't have a valid subnet.") from exc
    if not isinstance(network, IPv4Network):
        raise ScanRefused("Network Scan supports IPv4 subnets only.")
    if not any(network.subnet_of(private) for private in PRIVATE_NETWORKS):
        raise ScanRefused("Network Scan supports private subnets only: 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16.")
    for name, subnet in db.query(VLAN.name, VLAN.subnet_cidr).filter(VLAN.id != vlan.id, VLAN.subnet_cidr.isnot(None)):
        try:
            other = ip_network(subnet, strict=False)
        except ValueError:
            continue
        if other.version == 4 and other.overlaps(network):
            raise ScanRefused(f"{vlan.name} overlaps {name} ({other}), so Kaya can't tell which VLAN an address belongs to.")
    if any(own.overlaps(network) for own in own_networks()):
        raise ScanRefused(f"{network} overlaps a network that Kaya's own containers use, so it can't be scanned.")
    return network


def usable_range(network: IPv4Network) -> tuple[IPv4Address, IPv4Address]:
    if network.prefixlen >= 31:
        return network[0], network[-1]
    return network[1], network[-2]


def scan_range(network: IPv4Network, start: str = "", end: str = "") -> tuple[IPv4Address, IPv4Address]:
    """Check the requested range. A subnet over the limit needs an explicit range; it is never shortened."""
    first, last = usable_range(network)
    start, end = start.strip(), end.strip()
    if bool(start) != bool(end):
        raise ScanRefused("Enter both a first and a last address, or leave both empty.")
    if start:
        try:
            chosen = ip_address(start), ip_address(end)
        except ValueError as exc:
            raise ScanRefused("Enter valid IPv4 addresses for the range.") from exc
        if any(not isinstance(value, IPv4Address) or not first <= value <= last for value in chosen):
            raise ScanRefused(f"The range must be between {first} and {last}.")
        first, last = chosen
        if first > last:
            raise ScanRefused("The last address must not be before the first address.")
    count = int(last) - int(first) + 1
    if count > MAX_ADDRESSES:
        raise ScanRefused(f"That is {count:,} addresses. One scan can check up to {MAX_ADDRESSES:,}, so enter a smaller range.")
    return first, last


def recover_stale_scans(db: Session, *, now: datetime | None = None) -> int:
    """Close scans whose worker stopped reporting, such as after a restart. Their results were never saved."""
    now, closed = now or datetime.utcnow(), 0
    for scan in db.query(NetworkScan).filter(NetworkScan.active_slot.isnot(None)).all():
        if (scan.heartbeat_at or scan.queued_at) < now - STALE_AFTER:
            closed += db.query(NetworkScan).filter(
                NetworkScan.id == scan.id, NetworkScan.active_slot.isnot(None), NetworkScan.heartbeat_at == scan.heartbeat_at,
            ).update({
                NetworkScan.status: "interrupted", NetworkScan.active_slot: None, NetworkScan.stage: None, NetworkScan.completed_at: now,
                NetworkScan.message: "Kaya stopped before the scan finished. Nothing from it was saved.",
            }, synchronize_session=False)
    return closed


def request_scan(db: Session, vlan: VLAN, start: str, end: str, user: User) -> NetworkScan:
    """Add a scan for the worker. The caller audits it and commits."""
    if not vlan.scan_enabled:
        raise ScanRefused(f"Network Scan is off for {vlan.name}. An administrator can turn it on in settings.")
    first, last = scan_range(vlan_network(db, vlan), start, end)
    now = datetime.utcnow()
    recover_stale_scans(db, now=now)
    if db.query(NetworkScan.id).filter(NetworkScan.active_slot.isnot(None)).first():
        raise ScanRefused("Another scan is running. Wait for it to finish, or cancel it.")
    if db.query(NetworkScan.id).filter(NetworkScan.completed_at > now - COOLDOWN).first():
        raise ScanRefused("A scan has just finished. Wait a few seconds and try again.")
    scan = NetworkScan(
        vlan_id=vlan.id, subnet_cidr=vlan.subnet_cidr, start_address=str(first), end_address=str(last), trigger="manual",
        requested_by=user.id, status="queued", active_slot=SCAN_SLOT, total=int(last) - int(first) + 1, queued_at=now, heartbeat_at=now,
    )
    db.add(scan)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ScanRefused("Another scan is running. Wait for it to finish, or cancel it.") from exc
    # Remove old history here, so that scans which never ran count towards the limit too.
    kept = [row.id for row in db.query(NetworkScan.id).filter_by(vlan_id=vlan.id).order_by(NetworkScan.id.desc()).limit(SCANS_KEPT_PER_VLAN)]
    db.query(NetworkScan).filter(
        NetworkScan.vlan_id == vlan.id, NetworkScan.id.notin_(kept), NetworkScan.active_slot.is_(None),
    ).delete(synchronize_session=False)
    return scan


def wake_worker() -> None:
    _wake.set()


def stop_worker() -> None:
    """Let a running scan finish its current step and close, so Kaya can shut down promptly."""
    _stopping.set()


def request_cancel(db: Session, scan_id: int) -> NetworkScan | None:
    """Ask an active scan to stop. Returns None when it has already finished. The caller commits."""
    now = datetime.utcnow()
    db.query(NetworkScan).filter(NetworkScan.id == scan_id, NetworkScan.status == "queued").update({
        NetworkScan.status: "cancelled", NetworkScan.active_slot: None, NetworkScan.completed_at: now,
        NetworkScan.cancel_requested: True, NetworkScan.message: "Cancelled before it started.",
    }, synchronize_session=False)
    db.query(NetworkScan).filter(NetworkScan.id == scan_id, NetworkScan.status == "running").update(
        {NetworkScan.cancel_requested: True}, synchronize_session=False,
    )
    return db.query(NetworkScan).populate_existing().filter(NetworkScan.id == scan_id, NetworkScan.cancel_requested.is_(True)).first()


def discard_vlan_observations(db: Session, vlan_id: int) -> int:
    """Forget what was seen in a subnet that is about to change. The caller commits."""
    db.query(NetworkScan).filter(NetworkScan.vlan_id == vlan_id, NetworkScan.active_slot.isnot(None)).update(
        {NetworkScan.cancel_requested: True}, synchronize_session=False,
    )
    return db.query(NetworkScanObservation).filter(NetworkScanObservation.vlan_id == vlan_id).delete(synchronize_session=False)


def _require_scope(db: Session, scan: NetworkScan, *, lock: bool = False) -> None:
    """Stop, and save nothing, when the VLAN no longer allows exactly this scan."""
    query = db.query(VLAN).populate_existing().filter(VLAN.id == scan.vlan_id)
    vlan = (query.with_for_update(read=True) if lock else query).first()
    if vlan is None or not vlan.scan_enabled or vlan.subnet_cidr != scan.subnet_cidr:
        raise ScanStopped("failed", "The VLAN was changed or Network Scan was turned off for it. Nothing from this scan was saved.", save=False)
    try:
        scan_range(vlan_network(db, vlan), scan.start_address, scan.end_address)
    except ScanRefused as exc:
        raise ScanStopped("failed", f"{exc} Nothing from this scan was saved.", save=False) from exc


def _active(db: Session, scan_id: int, *, lock: bool = False) -> NetworkScan:
    query = db.query(NetworkScan).populate_existing().filter(NetworkScan.id == scan_id, NetworkScan.status == "running")
    scan = (query.with_for_update() if lock else query).first()
    if scan is None:
        raise ScanStopped("interrupted", "The scan was closed while it was running.", save=False)
    return scan


def _checkpoint(session_factory, scan_id: int, results: ScanResults):
    def report(stage: str, done: int, total: int) -> None:
        if _stopping.is_set():
            raise ScanStopped("interrupted", "Kaya stopped before the scan finished. Nothing from it was saved.", save=False)
        with scan_session(session_factory) as db, database_write_context("network_scan", "progress"):
            scan = _active(db, scan_id)
            # Check the VLAN first: a change to it also asks the scan to stop, and then nothing may be saved.
            _require_scope(db, scan)
            if scan.cancel_requested:
                raise ScanStopped("cancelled", "Addresses that were already checked were saved.", save=True)
            scan.stage, scan.stage_done, scan.stage_total = stage, done, total
            scan.checked, scan.responded, scan.errors = results.checked, len(results.replies), len(results.errors)
            scan.heartbeat_at = datetime.utcnow()
            db.commit()

    return report


def _save_observations(db: Session, scan: NetworkScan, results: ScanResults, now: datetime) -> int:
    """Update only the addresses this scan checked. An address that never replied gets no row.

    Returns how many new addresses didn't fit. Earlier observations are never removed to make room.
    """
    known = {row.address: row for row in db.query(NetworkScanObservation).filter(
        NetworkScanObservation.vlan_id == scan.vlan_id,
        NetworkScanObservation.address_number.between(int(ip_address(scan.start_address)), int(ip_address(scan.end_address))),
    )}
    space = ADDRESSES_KEPT_PER_VLAN - db.query(NetworkScanObservation).filter_by(vlan_id=scan.vlan_id).count()
    left_out = 0
    for address, (method, latency) in results.replies.items():
        row = known.get(address)
        if row is None and space <= 0:
            left_out += 1
            continue
        if row is None:
            space -= 1
            row = NetworkScanObservation(vlan_id=scan.vlan_id, address=address, address_number=int(ip_address(address)), first_seen_at=now)
            db.add(row)
        row.hostname, row.method, row.latency_ms = results.hostnames.get(address), method, latency
        row.last_result, row.last_seen_at, row.last_checked_at = "responded", now, now
    for address, result in results.silent.items():
        if row := known.get(address):
            row.last_result, row.last_checked_at = result, now
    return left_out


def _outcome(scan: NetworkScan, results: ScanResults) -> tuple[str, str | None]:
    if results.errors and len(results.errors) == scan.total:
        return "failed", "Kaya has no network route to this subnet, or a firewall blocks it."
    notes = []
    if results.errors:
        notes.append(f"{len(results.errors):,} of {scan.total:,} addresses couldn't be checked.")
    if not results.ping_available:
        notes.append("Ping isn't available to Kaya here, so only the four TCP ports were used.")
    if results.lookup_stopped:
        notes.append("No DNS server answered, so host names weren't looked up.")
    if scan.total >= 16 and len(results.replies) == scan.total:
        notes.append("Every address replied. A firewall or router may be answering for them.")
    return "partial" if results.errors else "completed", " ".join(notes) or None


def execute_scan(scan_id: int, session_factory=SessionLocal, *, probes=probe) -> str:
    """Run one claimed scan. No database connection is held while addresses are probed."""
    results = ScanResults()
    try:
        with scan_session(session_factory) as db:
            scan = _active(db, scan_id)
            first, last = int(ip_address(scan.start_address)), int(ip_address(scan.end_address))
            hostnames = get_site_setting(db, HOSTNAME_SETTING) == "1"
        addresses = [str(ip_address(number)) for number in range(first, last + 1)]
        stopped = None
        try:
            probes(addresses, results, _checkpoint(session_factory, scan_id, results), hostnames=hostnames)
        except ScanStopped as exc:
            if not exc.save:
                raise
            stopped = exc
        with scan_session(session_factory) as db, database_write_context("network_scan", "save"):
            # Administrators lock the VLAN before its scans, so take the locks in that order too.
            _require_scope(db, _active(db, scan_id), lock=True)
            scan, now = _active(db, scan_id, lock=True), datetime.utcnow()
            left_out = _save_observations(db, scan, results, now)
            status, message = (stopped.status, stopped.message) if stopped else _outcome(scan, results)
            if left_out:
                full = f"{left_out:,} new addresses weren't saved, because Kaya keeps up to {ADDRESSES_KEPT_PER_VLAN:,} for each VLAN."
                message = f"{full} {message or ''}".strip()[:300]
            _finish(db, scan, status, message, results, now)
            db.commit()
    except ScanStopped as exc:
        status = exc.status
        _close(session_factory, scan_id, exc.status, exc.message)
    except Exception:
        logger.exception("network_scan.failed scan_id=%s", scan_id)
        status = "failed"
        _close(session_factory, scan_id, "failed", "The scan stopped because of an unexpected error. Nothing from it was saved.")
    logger.info("network_scan.finished scan_id=%s status=%s checked=%s responded=%s", scan_id, status, results.checked, len(results.replies))
    return status


def _finish(db: Session, scan: NetworkScan, status: str, message: str | None, results: ScanResults | None, now: datetime) -> None:
    if results:
        scan.checked, scan.responded, scan.errors = results.checked, len(results.replies), len(results.errors)
    scan.status, scan.message, scan.completed_at, scan.heartbeat_at = status, message, now, now
    scan.active_slot = scan.stage = None


def _close(session_factory, scan_id: int, status: str, message: str) -> None:
    with scan_session(session_factory) as db, database_write_context("network_scan", "close"):
        scan = db.query(NetworkScan).filter(NetworkScan.id == scan_id, NetworkScan.status == "running").with_for_update().first()
        if scan is not None:
            _finish(db, scan, status, message[:300], None, datetime.utcnow())
            db.commit()


def run_network_scan_pass(session_factory=SessionLocal) -> str | None:
    """Close scans that were cut short, then run the waiting scan if there is one."""
    with scan_session(session_factory) as db, database_write_context("network_scan", "claim"):
        recover_stale_scans(db)
        scan_id = db.query(NetworkScan.id).filter(NetworkScan.status == "queued").order_by(NetworkScan.id).limit(1).scalar()
        now = datetime.utcnow()
        claimed = scan_id and db.query(NetworkScan).filter(NetworkScan.id == scan_id, NetworkScan.status == "queued").update(
            {NetworkScan.status: "running", NetworkScan.started_at: now, NetworkScan.heartbeat_at: now}, synchronize_session=False,
        )
        db.commit()
    return execute_scan(scan_id, session_factory) if claimed else None


async def network_scan_loop() -> None:
    _stopping.clear()
    idle = IDLE_POLL_SECONDS
    while True:
        if _wake.is_set() or idle >= IDLE_POLL_SECONDS:
            _wake.clear()
            idle = 0
            try:
                await asyncio.to_thread(run_network_scan_pass)
            except Exception:
                logger.exception("network_scan.pass_failed")
        await asyncio.sleep(1)
        idle += 1


def latest_scans(db: Session, vlan_id: int) -> tuple[NetworkScan | None, NetworkScan | None]:
    """The newest scan, and the newest one that finished with saved results."""
    query = db.query(NetworkScan).filter(NetworkScan.vlan_id == vlan_id).order_by(NetworkScan.id.desc())
    return query.first(), query.filter(NetworkScan.status.in_(("completed", "partial"))).first()


def method_label(method: str) -> str:
    if method == "icmp":
        return "Ping"
    _tcp, outcome, port = method.split("-")
    return f"TCP port {port} {outcome}"


def result_label(row: NetworkScanObservation) -> str:
    return {"responded": "Replied", "unreachable": "Unreachable at last check"}.get(row.last_result, "No reply at last check")


def dhcp_ranges_for(db: Session, vlan_id: int) -> list[tuple[int, int, DHCPRange]]:
    """Enabled DHCP ranges that can hold addresses of this VLAN."""
    found = []
    for row in db.query(DHCPRange).filter(DHCPRange.is_enabled.is_(True), (DHCPRange.vlan_id == vlan_id) | DHCPRange.vlan_id.is_(None)):
        try:
            found.append((int(IPv4Address(row.start_address)), int(IPv4Address(row.end_address)), row))
        except ValueError:
            continue
    return found


def _same_name(observed: str, managed: str) -> bool:
    return observed.split(".")[0].casefold() == managed.strip().split(".")[0].casefold()


def observation_rows(db: Session, vlan: VLAN, observations: list[NetworkScanObservation]) -> list[dict]:
    """Compare observations with managed records by VLAN and IP address. This reads; it never links or changes."""
    records: dict[str, list[IPAddress]] = {}
    for record in db.query(IPAddress).filter(IPAddress.address.in_([row.address for row in observations])):
        records.setdefault(record.address, []).append(record)
    ranges = dhcp_ranges_for(db, vlan.id)
    rows = []
    for row in observations:
        found = records.get(row.address, [])
        managed = next((record for record in found if record.vlan_id == vlan.id), None)
        elsewhere = None if managed else next(iter(found), None)
        rows.append({
            "observation": row, "managed": managed, "elsewhere": elsewhere,
            "state": "managed" if managed else "review" if elsewhere else "unmanaged",
            "dhcp_range": next((item for start, end, item in ranges if start <= row.address_number <= end), None),
            "name_differs": bool(managed and managed.name and row.hostname and not _same_name(row.hostname, managed.name)),
            "method": method_label(row.method), "result": result_label(row),
        })
    return rows
