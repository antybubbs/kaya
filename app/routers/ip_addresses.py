from collections import defaultdict, deque
from datetime import datetime, timedelta
from ipaddress import ip_address
import threading
import time

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from pydantic import BaseModel
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session, joinedload
from starlette import status

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import (
    AssetNetworkAssignment,
    VLAN,
    ComputeWorkload,
    CustomFieldValue,
    DHCPLeaseHistory,
    DHCPRange,
    DNSClientTrafficEvent,
    DNSProviderConfig,
    DNSRecognisedDevice,
    IPAddress,
    HardwareAsset,
    NetworkMonitor,
    NetworkMonitorCheck,
    NetworkMonitorEvent,
    NetworkMonitorOutage,
    NetworkMonitorStatistic,
    NetworkScan,
    NetworkScanObservation,
    RemoteAccess,
    RemoteSessionRecording,
    TrafficDeviceAggregate,
    User,
)
from app.routers.auth import require_admin, require_editor, require_module_access, require_user
from app.routers.compute_manager import uptime_label, workload_addresses
from app.routers.remote_manager import (
    RDP_SETTING_KEYS,
    VNC_SETTING_KEYS,
    TERMINAL_SETTING_KEYS,
    clean_global_setting,
    decode_settings_blob,
    encode_settings_blob,
    protocol_enabled,
    settings_map,
)
from app.routers.remote_manager import SETTINGS as REMOTE_MANAGER_DEFAULTS
from app.services.audit import write_audit
from app.services.remote_endpoint_trust import update_remote_endpoint
from app.services.custom_fields import (
    active_fields,
    field_values,
    option_list,
    save_custom_values,
    validate_custom_values,
)
from app.services.dns_clients import (
    add_event,
    client_display_name,
    client_status,
    dhcp_range_for_ip,
    normalise_mac,
)
from app.services.managed_lists import list_values
from app.services.network_monitor import (
    MONITOR_THRESHOLD_DEFAULTS,
    effective_monitor_thresholds,
    ping_ipv4,
    validate_monitor_timing,
    validate_threshold_values,
)
from app.services.client_ip import client_ip as trusted_client_ip
from app.services.modules import has_module_access
from app.services.asset_identity import promote_managed_static_record
from app.services.asset_identity_resolution import evidence_for_asset
from app.services.site_settings import get_site_setting
from app.services.table_export import (
    export_row_matches,
    table_export_response,
    validate_export_columns,
    validate_export_filters,
    validate_export_format,
)
from app.services.network_scan import dhcp_ranges_for
from app.services.device_traffic import device_monitoring_status, set_device_monitoring, traffic_monitoring_for

router = APIRouter(prefix="/networking/vlan-ip-manager", dependencies=[Depends(require_module_access("vlan_ip_manager"))])

ASSIGNMENT_TYPES = {"Static", "Dynamic"}
REMOTE_PROTOCOLS = {"ssh", "rdp", "vnc"}

QUICK_PING_TIMEOUT_MS = 2000
QUICK_PING_RATE_WINDOW_SECONDS = 60
QUICK_PING_RATE_LIMIT = 20
QUICK_PING_MAX_CONCURRENT = 8
_quick_ping_guard = threading.Lock()
_quick_ping_attempts: dict[str, deque[float]] = defaultdict(deque)
_quick_ping_in_flight: set[tuple[str, int]] = set()
_quick_ping_slots = threading.BoundedSemaphore(QUICK_PING_MAX_CONCURRENT)


class DeviceMonitoringPayload(BaseModel):
    enabled: bool


def clean_ip(value: str) -> str:
    value = value.strip()
    try:
        return str(ip_address(value))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Enter a valid IP address.") from exc


def clean_assignment_type(value: str) -> str:
    return value if value in ASSIGNMENT_TYPES else "Static"


def clean_vlan_filter(value: str) -> int | None:
    return int(value) if value.isdigit() and int(value) > 0 else None


def dns_link_match(client: DNSRecognisedDevice, record: IPAddress) -> tuple[bool, bool]:
    ip_match = bool(client.current_ip and client.current_ip == record.address)
    managed_mac = normalise_mac(record.mac_address)
    mac_match = bool(managed_mac and client.normalised_mac == managed_mac)
    return ip_match, mac_match


def ip_sort_key(row: IPAddress) -> tuple[int, int]:
    parsed = ip_address(row.address)
    return (parsed.version, int(parsed))


def get_default_vlan(db: Session) -> VLAN:
    vlan = db.query(VLAN).order_by(VLAN.id.asc()).first()
    if vlan:
        return vlan
    vlan = VLAN(name="VLAN 1")
    db.add(vlan)
    db.commit()
    db.refresh(vlan)
    return vlan


def resolve_vlan(db: Session, vlan_id: int | None) -> VLAN:
    vlan = db.get(VLAN, vlan_id) if vlan_id else None
    if vlan_id and not vlan:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Choose a valid VLAN.")
    return vlan or get_default_vlan(db)


def clean_category(value: str, allowed: list[str], current: str | None = None) -> str | None:
    clean = value.strip()
    if clean in allowed or (current and clean == current):
        return clean
    return None


def monitor_for(db: Session, record_id: int | None) -> NetworkMonitor | None:
    if not record_id:
        return None
    return db.query(NetworkMonitor).filter(NetworkMonitor.ip_address_id == record_id).first()


def monitor_threshold_form_values(form) -> tuple[bool, dict[str, int | bool]]:
    use_defaults = str(form.get("monitor_use_default_thresholds") or "") == "1"
    raw_values = {}
    for key, default in MONITOR_THRESHOLD_DEFAULTS.items():
        if key == "recovery_state_enabled":
            raw_values[key] = str(form.get("monitor_recovery_state_enabled") or "") == "1"
            continue
        raw = str(form.get(f"monitor_{key}") or default)
        try:
            raw_values[key] = int(raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"{key.replace('_', ' ').title()} must be a number.") from exc
    try:
        return use_defaults, validate_threshold_values(raw_values)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def monitor_form_context(db: Session, monitor: NetworkMonitor | None) -> dict:
    if monitor:
        values = effective_monitor_thresholds(db, monitor)
        using_defaults = monitor.use_default_thresholds
    else:
        placeholder = NetworkMonitor(use_default_thresholds=True)
        values = effective_monitor_thresholds(db, placeholder)
        using_defaults = True
    return {"monitor_thresholds": values, "monitor_using_default_thresholds": using_defaults}


def save_monitor_settings(
    db: Session,
    record: IPAddress,
    enabled: bool,
    display_name: str,
    interval_seconds: int,
    timeout_ms: int,
    maintenance_mode: bool,
    use_defaults: bool,
    thresholds: dict[str, int | bool],
) -> dict:
    monitor = monitor_for(db, record.id)
    old = {
        "enabled": monitor.is_enabled,
        "display_name": monitor.display_name,
        "interval_seconds": monitor.interval_seconds,
        "timeout_ms": monitor.timeout_ms,
        "use_default_thresholds": monitor.use_default_thresholds,
        "maintenance_mode": monitor.is_in_maintenance,
        **{key: getattr(monitor, key) for key in thresholds},
    } if monitor else None
    if monitor:
        monitor.is_in_maintenance = maintenance_mode
    if not enabled:
        if monitor:
            monitor.is_enabled = False
            monitor.last_status = "paused"
            monitor.state_reason = "Monitoring disabled"
            monitor.state_changed_at = datetime.utcnow()
        return {"old": old, "new": {"enabled": False}}
    if not monitor:
        monitor = NetworkMonitor(ip_address_id=record.id, check_type="icmp")
        db.add(monitor)
    try:
        interval, timeout = validate_monitor_timing(interval_seconds, timeout_ms)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    monitor.display_name = display_name.strip() or None
    monitor.is_enabled = True
    monitor.interval_seconds = interval
    monitor.timeout_ms = timeout
    monitor.is_in_maintenance = maintenance_mode
    if maintenance_mode:
        monitor.last_status = "maintenance"
        monitor.state_reason = "Active maintenance window"
        monitor.state_changed_at = datetime.utcnow()
    elif monitor.last_status == "maintenance":
        monitor.last_status = "unknown"
        monitor.state_reason = "Awaiting first check after maintenance"
        monitor.state_changed_at = datetime.utcnow()
    monitor.use_default_thresholds = use_defaults
    for key, value in thresholds.items():
        setattr(monitor, key, value)
    return {
        "old": old,
        "new": {
            "enabled": True, "display_name": monitor.display_name,
            "interval_seconds": interval, "timeout_ms": timeout,
            "use_default_thresholds": use_defaults, "maintenance_mode": maintenance_mode, **thresholds,
        },
    }


def remote_for(db: Session, record_id: int | None) -> RemoteAccess | None:
    if not record_id:
        return None
    return db.query(RemoteAccess).filter(RemoteAccess.ip_address_id == record_id).first()


def clean_remote_protocol(value: str) -> str:
    value = value.lower().strip()
    return value if value in REMOTE_PROTOCOLS else "ssh"


def clean_remote_port(value: int, protocol: str) -> int:
    if 1 <= value <= 65535:
        return value
    return {"ssh": 22, "rdp": 3389, "vnc": 5900}.get(protocol, 22)


def remote_override_settings(form, keys: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for key in keys:
        value = str(form.get(f"override_{key}", ""))
        if value == "":
            continue
        values[key] = clean_global_setting(key, value)
    return values


def save_remote_settings(db: Session, record: IPAddress, enabled: bool, display_name: str, protocol: str, port: int, username: str, terminal_settings: dict[str, str] | None = None, rdp_settings: dict[str, str] | None = None, *, actor: User | None = None, audit_ip: str | None = None) -> None:
    remote = remote_for(db, record.id)
    if not enabled:
        if remote:
            remote.is_enabled = False
        return
    protocol = clean_remote_protocol(protocol)
    if not protocol_enabled(protocol, settings_map(db)):
        raise HTTPException(status_code=403, detail=f"{protocol.upper()} is disabled by the Remote Manager administrator.")
    if not remote:
        remote = RemoteAccess(ip_address_id=record.id)
        db.add(remote)
        db.flush()
    remote.display_name = display_name.strip() or None
    remote.is_enabled = True
    update_remote_endpoint(
        db, record, remote=remote, protocol=protocol, port=clean_remote_port(port, protocol),
        actor=actor, audit_ip=audit_ip, reason="primary_ip_editor",
    )
    remote.username = username.strip() or None
    remote.terminal_settings = encode_settings_blob(terminal_settings or {})
    remote.rdp_settings = encode_settings_blob(rdp_settings or {})


def remote_settings_context(remote: RemoteAccess | None) -> dict:
    terminal_overrides = decode_settings_blob(remote.terminal_settings if remote else None)
    rdp_overrides = decode_settings_blob(remote.rdp_settings if remote else None)
    return {
        "remote_terminal_setting_keys": TERMINAL_SETTING_KEYS,
        "remote_rdp_setting_keys": RDP_SETTING_KEYS,
        "remote_defaults": REMOTE_MANAGER_DEFAULTS,
        "remote_terminal_overrides": {key: clean_global_setting(key, value) for key, value in terminal_overrides.items()},
        "remote_rdp_overrides": {key: clean_global_setting(key, value) for key, value in rdp_overrides.items()},
    }


@router.get("")
def list_ip_addresses(request: Request, q: str = Query("", max_length=200), category: str = Query("", max_length=120), vlan_id: str = Query("", max_length=20), view: str = Query("managed", max_length=30), db: Session = Depends(get_db), user=Depends(require_user)):
    active_vlan_id = clean_vlan_filter(vlan_id)
    query = db.query(IPAddress).options(joinedload(IPAddress.vlan))
    categories = list_values(db, MODULE).get("category", [])
    active_category = category.strip()
    if active_category:
        query = query.filter(IPAddress.category == active_category)
    if active_vlan_id:
        query = query.filter(IPAddress.vlan_id == active_vlan_id)
    clean_q = q.strip()
    if clean_q:
        like = f"%{clean_q}%"
        query = query.outerjoin(VLAN).filter(or_(IPAddress.address.ilike(like), IPAddress.mac_address.ilike(like), IPAddress.category.ilike(like), IPAddress.name.ilike(like), IPAddress.description.ilike(like), IPAddress.assignment_type.ilike(like), IPAddress.notes.ilike(like), VLAN.name.ilike(like)))
    rows = [] if view in {"observed", "leases"} else sorted(query.limit(500).all(), key=ip_sort_key)
    total = db.query(IPAddress).count()
    vlans = db.query(VLAN).order_by(VLAN.name.asc()).all()
    enrichment_enabled = get_site_setting(db, "dns_vlan_enrichment_enabled") == "1"
    dns_rows = db.query(DNSRecognisedDevice).filter(DNSRecognisedDevice.linked_ip_record_id.in_([row.id for row in rows])).all() if enrichment_enabled and rows else []
    dns_by_ip = {row.linked_ip_record_id: row for row in dns_rows}
    observed_query = db.query(DNSRecognisedDevice).filter(DNSRecognisedDevice.linked_ip_record_id.is_(None), DNSRecognisedDevice.is_ignored == False)  # noqa: E712
    observed_total = observed_query.count()
    if clean_q and view == "observed":
        like = f"%{clean_q}%"
        observed_query = observed_query.filter(or_(DNSRecognisedDevice.friendly_name.ilike(like), DNSRecognisedDevice.hostname.ilike(like), DNSRecognisedDevice.current_ip.ilike(like), DNSRecognisedDevice.mac_address.ilike(like), DNSRecognisedDevice.notes.ilike(like)))
    observed_clients = []
    if view == "observed":
        observed_clients = observed_query.options(joinedload(DNSRecognisedDevice.provider), joinedload(DNSRecognisedDevice.suggested_ip_record)).order_by(DNSRecognisedDevice.last_seen_at.desc()).limit(500).all()
    existing_by_address = {row.address: row for row in db.query(IPAddress).filter(IPAddress.address.in_([client.current_ip for client in observed_clients if client.current_ip])).all()} if observed_clients else {}
    leases = []
    if view == "leases":
        lease_query = db.query(DHCPLeaseHistory).options(joinedload(DHCPLeaseHistory.client), joinedload(DHCPLeaseHistory.dhcp_range).joinedload(DHCPRange.vlan))
        if active_vlan_id:
            lease_query = lease_query.join(DHCPRange, DHCPLeaseHistory.dhcp_range_id == DHCPRange.id).filter(DHCPRange.vlan_id == active_vlan_id)
        if clean_q:
            like = f"%{clean_q}%"
            lease_query = lease_query.filter(or_(DHCPLeaseHistory.ip_address.ilike(like), DHCPLeaseHistory.mac_address.ilike(like), DHCPLeaseHistory.hostname.ilike(like)))
        leases = lease_query.order_by(DHCPLeaseHistory.is_active.desc(), DHCPLeaseHistory.last_seen_at.desc()).limit(500).all()
    active_view = view if view in {"observed", "leases"} else "managed"
    # Someone who already connected Pi-hole or ran a scan has chosen how to start, even without managed records.
    choose_approach = not total and not db.query(DNSProviderConfig.id).first() and not db.query(NetworkScan.id).first()
    return templates.TemplateResponse(request, "ip_addresses.html", {"user": user, "rows": rows, "total": total, "choose_approach": choose_approach, "q": clean_q, "categories": categories, "vlans": vlans, "active_vlan_id": active_vlan_id, "active_category": active_category, "active_view": active_view, "leases": leases, "observed_clients": observed_clients, "observed_total": observed_total, "existing_by_address": existing_by_address, "dns_by_ip": dns_by_ip, "dns_enrichment_enabled": enrichment_enabled, "dns_client_status": client_status, "dns_client_display_name": client_display_name, **csrf_context(request)})


@router.get("/export/{resource}")
def export_ip_addresses_table(
    resource: str,
    request: Request,
    q: str = Query("", max_length=200),
    category: str = Query("", max_length=120),
    vlan_id: str = Query("", max_length=20),
    format: str = Query("csv", max_length=8),
    columns: str = Query("", max_length=300),
    filters: str = Query("", max_length=2000),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    if resource not in {"managed", "observed", "leases"}:
        raise HTTPException(status_code=404, detail="Export table not found")
    format = validate_export_format(format)
    active_vlan_id = clean_vlan_filter(vlan_id)
    clean_q = q.strip()
    active_category = category.strip()

    if resource == "managed":
        query = db.query(IPAddress).options(joinedload(IPAddress.vlan))
        if active_category:
            query = query.filter(IPAddress.category == active_category)
        if active_vlan_id:
            query = query.filter(IPAddress.vlan_id == active_vlan_id)
        if clean_q:
            like = f"%{clean_q}%"
            query = query.outerjoin(VLAN).filter(or_(IPAddress.address.ilike(like), IPAddress.mac_address.ilike(like), IPAddress.category.ilike(like), IPAddress.name.ilike(like), IPAddress.description.ilike(like), IPAddress.assignment_type.ilike(like), IPAddress.notes.ilike(like), VLAN.name.ilike(like)))
        rows = sorted(query.limit(100000).all(), key=ip_sort_key)
        enrichment_enabled = get_site_setting(db, "dns_vlan_enrichment_enabled") == "1"
        dns_rows = db.query(DNSRecognisedDevice).filter(DNSRecognisedDevice.linked_ip_record_id.in_([row.id for row in rows])).all() if enrichment_enabled and rows else []
        dns_by_ip = {row.linked_ip_record_id: row for row in dns_rows}
        column_map = {
            "ip": ("IP", lambda row: row.address),
            "vlan": ("VLAN", lambda row: row.vlan.name if row.vlan else ""),
            "category": ("Category", lambda row: row.category or ""),
            "name": ("Name", lambda row: row.name or ""),
            "mac": ("MAC", lambda row: row.mac_address or ""),
            "description": ("Description", lambda row: row.description or ""),
            "assignment": ("Static/Dynamic", lambda row: row.assignment_type),
            "notes": ("Notes", lambda row: row.notes or ""),
            "dns-status": ("DNS status", lambda row: client_status(dns_by_ip[row.id]) if dns_by_ip.get(row.id) else "Not linked"),
            "dns-seen": ("Last DNS seen", lambda row: dns_by_ip[row.id].last_seen_at.isoformat() if dns_by_ip.get(row.id) and dns_by_ip[row.id].last_seen_at else ""),
            "dns-hostname": ("Observed hostname", lambda row: dns_by_ip[row.id].hostname or "" if dns_by_ip.get(row.id) else ""),
        }
        filters_applied = bool(clean_q or active_category or active_vlan_id)
    elif resource == "observed":
        query = db.query(DNSRecognisedDevice).filter(DNSRecognisedDevice.linked_ip_record_id.is_(None), DNSRecognisedDevice.is_ignored == False)  # noqa: E712
        if clean_q:
            like = f"%{clean_q}%"
            query = query.filter(or_(DNSRecognisedDevice.friendly_name.ilike(like), DNSRecognisedDevice.hostname.ilike(like), DNSRecognisedDevice.current_ip.ilike(like), DNSRecognisedDevice.mac_address.ilike(like), DNSRecognisedDevice.notes.ilike(like)))
        rows = query.options(joinedload(DNSRecognisedDevice.provider)).order_by(DNSRecognisedDevice.last_seen_at.desc()).limit(100000).all()
        column_map = {
            "client": ("Client", client_display_name),
            "ip": ("Observed IP", lambda row: row.current_ip or ""),
            "mac": ("MAC", lambda row: row.normalised_mac or ""),
            "provider": ("Provider", lambda row: row.provider.name if row.provider else row.provider_type),
            "last-seen": ("Last seen", lambda row: row.last_seen_at.isoformat() if row.last_seen_at else ""),
        }
        filters_applied = bool(clean_q)
    else:
        query = db.query(DHCPLeaseHistory).options(joinedload(DHCPLeaseHistory.client), joinedload(DHCPLeaseHistory.dhcp_range).joinedload(DHCPRange.vlan))
        if active_vlan_id:
            query = query.join(DHCPRange, DHCPLeaseHistory.dhcp_range_id == DHCPRange.id).filter(DHCPRange.vlan_id == active_vlan_id)
        if clean_q:
            like = f"%{clean_q}%"
            query = query.filter(or_(DHCPLeaseHistory.ip_address.ilike(like), DHCPLeaseHistory.mac_address.ilike(like), DHCPLeaseHistory.hostname.ilike(like)))
        rows = query.order_by(DHCPLeaseHistory.is_active.desc(), DHCPLeaseHistory.last_seen_at.desc()).limit(100000).all()
        column_map = {
            "status": ("Status", lambda row: "Active" if row.is_active else "Ended"),
            "ip": ("IP", lambda row: row.ip_address),
            "vlan": ("VLAN", lambda row: row.dhcp_range.vlan.name if row.dhcp_range and row.dhcp_range.vlan else ""),
            "range": ("Range", lambda row: row.dhcp_range.name if row.dhcp_range else "Outside configured ranges"),
            "hostname": ("Hostname", lambda row: row.hostname or ""),
            "mac": ("MAC", lambda row: row.mac_address or ""),
            "client": ("Client", lambda row: client_display_name(row.client) if row.client else ""),
            "first-seen": ("First seen", lambda row: row.first_seen_at.isoformat() if row.first_seen_at else ""),
            "last-seen": ("Last seen", lambda row: row.last_seen_at.isoformat() if row.last_seen_at else ""),
            "ended": ("Ended/expires", lambda row: (row.ended_at or row.expires_at).isoformat() if row.ended_at or row.expires_at else ""),
        }
        filters_applied = bool(clean_q or active_vlan_id)

    selected_columns = validate_export_columns(columns, list(column_map))
    active_filters = validate_export_filters(filters, list(column_map))
    rows = [row for row in rows if export_row_matches(row, column_map, active_filters)]
    write_audit(
        db, user, "export", f"ip_addresses_{resource}", None, trusted_client_ip(request),
        detail=f"Exported {len(rows)} rows as {format}; filters applied={filters_applied}",
    )
    return table_export_response(
        table_name=f"ip-addresses-{resource}",
        headers=[column_map[key][0] for key in selected_columns],
        rows=([column_map[key][1](row) for key in selected_columns] for row in rows),
        export_format=format,
    )


MODULE = "ip_addresses"
ENTITY_TYPE = "ip_address"
BULK_NO_CHANGE = "__no_change__"
BULK_CLEAR = "__clear__"


@router.post("/bulk-update")
def bulk_update_ip_addresses(
    request: Request,
    selected_ids: list[int] = Form(...),
    category: str = Form(BULK_NO_CHANGE, max_length=120),
    vlan_id: str = Form(BULK_NO_CHANGE),
    assignment_type: str = Form(BULK_NO_CHANGE),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_editor),
):
    validate_csrf_token(request, csrf_token)
    ids = sorted({record_id for record_id in selected_ids if record_id > 0})[:500]
    if not ids:
        return RedirectResponse("/networking/vlan-ip-manager", status_code=303)
    categories = list_values(db, MODULE).get("category", [])
    category_value: str | None = None
    update_category = category != BULK_NO_CHANGE
    if update_category:
        if category == BULK_CLEAR:
            category_value = None
        elif category in categories:
            category_value = category
        else:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Choose a valid category.")
    update_assignment = assignment_type != BULK_NO_CHANGE
    if update_assignment and assignment_type not in ASSIGNMENT_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Choose Static or Dynamic.")
    update_vlan = vlan_id != BULK_NO_CHANGE
    vlan_value = None
    if update_vlan:
        if not vlan_id.isdigit() or not (vlan_value := db.get(VLAN, int(vlan_id))):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Choose a valid VLAN.")
    if not update_category and not update_assignment and not update_vlan:
        return RedirectResponse("/networking/vlan-ip-manager", status_code=303)
    rows = db.query(IPAddress).filter(IPAddress.id.in_(ids)).all()
    for row in rows:
        if update_category:
            row.category = category_value
        if update_assignment:
            row.assignment_type = assignment_type
        if update_vlan:
            row.vlan_id = vlan_value.id
    db.commit()
    fields = []
    if update_category:
        fields.append(f"category={category_value or 'blank'}")
    if update_assignment:
        fields.append(f"assignment_type={assignment_type}")
    if update_vlan:
        fields.append(f"vlan={vlan_value.name}")
    write_audit(
        db,
        user,
        "bulk_update",
        "ip_address",
        ",".join(str(row.id) for row in rows),
        request.client.host if request.client else None,
        detail=f"Updated {len(rows)} IP addresses: {', '.join(fields)}",
    )
    return RedirectResponse("/networking/vlan-ip-manager", status_code=303)


@router.post("/{record_id}/ping")
def ping_ip_address(request: Request, record_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_user)):
    validate_csrf_token(request, csrf_token)
    row = db.get(IPAddress, record_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    try:
        ip_address(row.address)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The managed record contains an invalid IP address.") from exc
    client_ip = trusted_client_ip(request)
    rate_key = f"user:{user.id}:ip:{client_ip or 'unknown'}"
    flight_key = (rate_key, row.id)
    now = time.monotonic()
    with _quick_ping_guard:
        attempts = _quick_ping_attempts[rate_key]
        while attempts and attempts[0] <= now - QUICK_PING_RATE_WINDOW_SECONDS:
            attempts.popleft()
        if len(attempts) >= QUICK_PING_RATE_LIMIT:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many manual ping requests. Try again shortly.")
        if flight_key in _quick_ping_in_flight:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A ping for this record is already in progress.")
        if not _quick_ping_slots.acquire(blocking=False):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Manual ping capacity is temporarily full. Try again shortly.")
        attempts.append(now)
        _quick_ping_in_flight.add(flight_key)

    try:
        ok, latency_ms, error = ping_ipv4(row.address, QUICK_PING_TIMEOUT_MS)
    finally:
        with _quick_ping_guard:
            _quick_ping_in_flight.discard(flight_key)
            _quick_ping_slots.release()

    checked_at = datetime.utcnow()
    status_value = "success" if ok else "no_response"
    if not ok and any(marker in (error or "").lower() for marker in ("not installed", "execution failed")):
        status_value = "error"
    write_audit(
        db,
        user,
        "ping",
        "ip_address",
        str(row.id),
        client_ip,
        detail=f"Manual ping {row.address} {status_value}{f' {latency_ms}ms' if latency_ms is not None else ''}",
    )
    return JSONResponse({
        "record_id": row.id,
        "target": row.address,
        "ok": ok,
        "status": status_value,
        "latency_ms": latency_ms,
        "reason": error if status_value != "success" else None,
        "error": error,
        "checked_at": checked_at.isoformat(timespec="seconds") + "Z",
    })


@router.get("/new")
def new_ip_address(request: Request, vlan_id: int | None = Query(None), dns_client_id: int | None = Query(None), scan_observation_id: int | None = Query(None, ge=1, le=2_147_483_647), db: Session = Depends(get_db), user=Depends(require_editor)):
    fields = active_fields(db, MODULE)
    categories = list_values(db, MODULE).get("category", [])
    dns_client = db.get(DNSRecognisedDevice, dns_client_id) if dns_client_id else None
    if dns_client and dns_client.linked_ip_record_id:
        return RedirectResponse(f"/networking/vlan-ip-manager/{dns_client.linked_ip_record_id}", status_code=303)
    # A scan result only fills in the form. Saving it is the same as adding any other record by hand.
    observation = db.get(NetworkScanObservation, scan_observation_id) if scan_observation_id and not dns_client else None
    if observation:
        managed = db.query(IPAddress).filter_by(vlan_id=observation.vlan_id, address=observation.address).first()
        if managed:
            return RedirectResponse(f"/networking/vlan-ip-manager/{managed.id}", status_code=303)
        vlan_id = observation.vlan_id
    vlans = db.query(VLAN).order_by(VLAN.name.asc()).all()
    scope = dhcp_range_for_ip(db, dns_client.current_ip) if dns_client else None
    if observation:
        scope = next((row for start, end, row in dhcp_ranges_for(db, vlan_id) if start <= observation.address_number <= end), None)
    inferred_vlan_id = vlan_id or (scope.vlan_id if scope else None)
    return templates.TemplateResponse(request, "ip_address_form.html", {"user": user, "record": None, "dns_client": dns_client, "scan_observation": observation, "monitor": None, "remote": None, "traffic_monitoring": None, "categories": categories, "vlans": vlans, "selected_vlan_id": resolve_vlan(db, inferred_vlan_id).id, "selected_assignment_type": "Dynamic" if scope else "Static", "dhcp_range": scope, "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": {}, "option_list": option_list, "error": None, **monitor_form_context(db, None), **remote_settings_context(None), **csrf_context(request)})


@router.post("/new")
async def create_ip_address(request: Request, address: str = Form(..., max_length=80), vlan_id: int | None = Form(None), mac_address: str = Form("", max_length=40), category: str = Form("", max_length=120), name: str = Form("", max_length=255), description: str = Form("", max_length=5000), assignment_type: str = Form("Static"), dns_client_id: int | None = Form(None), monitor_enabled: str = Form(""), traffic_monitoring_enabled: str = Form(""), monitor_display_name: str = Form("", max_length=255), monitor_interval_seconds: int = Form(300), monitor_timeout_ms: int = Form(2000), remote_enabled: str = Form(""), remote_display_name: str = Form("", max_length=255), remote_protocol: str = Form("ssh"), remote_port: int = Form(22), remote_username: str = Form("", max_length=120), notes: str = Form("", max_length=10000), csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    clean_address = clean_ip(address)
    selected_vlan = resolve_vlan(db, vlan_id)
    fields = active_fields(db, MODULE)
    categories = list_values(db, MODULE).get("category", [])
    vlans = db.query(VLAN).order_by(VLAN.name.asc()).all()
    form = await request.form()
    use_default_thresholds, monitor_thresholds = monitor_threshold_form_values(form)
    try:
        validate_monitor_timing(monitor_interval_seconds, monitor_timeout_ms)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    custom_error = validate_custom_values(fields, form)
    if custom_error:
        return templates.TemplateResponse(request, "ip_address_form.html", {"user": user, "record": None, "dns_client": None, "monitor": None, "remote": None, "categories": categories, "vlans": vlans, "selected_vlan_id": selected_vlan.id, "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": {}, "option_list": option_list, "error": custom_error, "monitor_thresholds": monitor_thresholds, "monitor_using_default_thresholds": use_default_thresholds, **remote_settings_context(None), **csrf_context(request)}, status_code=400)
    if db.query(IPAddress).filter(IPAddress.vlan_id == selected_vlan.id, IPAddress.address == clean_address).first():
        return templates.TemplateResponse(request, "ip_address_form.html", {"user": user, "record": None, "dns_client": None, "monitor": None, "remote": None, "categories": categories, "vlans": vlans, "selected_vlan_id": selected_vlan.id, "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": {}, "option_list": option_list, "error": "That IP address already exists in this VLAN.", "monitor_thresholds": monitor_thresholds, "monitor_using_default_thresholds": use_default_thresholds, **remote_settings_context(None), **csrf_context(request)}, status_code=400)
    clean_mac = normalise_mac(mac_address)
    if mac_address.strip() and not clean_mac:
        raise HTTPException(status_code=400, detail="Enter a valid MAC address.")
    row = IPAddress(vlan_id=selected_vlan.id, address=clean_address, mac_address=clean_mac, category=clean_category(category, categories), name=name.strip() or None, description=description.strip() or None, assignment_type=clean_assignment_type(assignment_type), notes=notes.strip() or None)
    db.add(row)
    db.flush()
    if traffic_monitoring_enabled and user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator permission is required to enable device traffic monitoring.")
    traffic_changes = set_device_monitoring(db, row, bool(traffic_monitoring_enabled)) if user.role == "admin" else {"changed": False, "enabled": False}
    dns_client = db.get(DNSRecognisedDevice, dns_client_id) if dns_client_id else None
    if dns_client:
        if dns_client.linked_ip_record_id:
            db.rollback()
            raise HTTPException(status_code=409, detail="This DNS client is already linked to a managed record.")
        dns_client.linked_ip_record_id = row.id
        dns_client.suggested_ip_record_id = None
        dns_client.is_known = True
        dns_client.match_method = "created_from_dns"
        dns_client.match_confidence = 100
        add_event(db, dns_client, "linked_to_ip_record", "Created and linked VLAN/IP record", new=str(row.id))
    db.commit()
    monitor_changes = save_monitor_settings(db, row, bool(monitor_enabled), monitor_display_name, monitor_interval_seconds, monitor_timeout_ms, str(form.get("monitor_maintenance_mode") or "") == "1", use_default_thresholds, monitor_thresholds)
    save_remote_settings(db, row, bool(remote_enabled), remote_display_name, remote_protocol, remote_port, remote_username, remote_override_settings(form, TERMINAL_SETTING_KEYS), {**remote_override_settings(form, RDP_SETTING_KEYS), **remote_override_settings(form, VNC_SETTING_KEYS)})
    save_custom_values(db, fields, form, ENTITY_TYPE, row.id)
    db.commit()
    write_audit(db, user, "create", "ip_address", str(row.id), request.client.host if request.client else None, detail=clean_address, metadata={"dns_client_id": dns_client.id if dns_client else None, "monitor_settings": monitor_changes, "traffic_monitoring": traffic_changes})
    promote_managed_static_record(db, row.id, actor=user)
    return RedirectResponse(f"/networking/vlan-ip-manager/{row.id}", status_code=303)


@router.get("/{record_id}")
def detail_ip_address(request: Request, record_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    row = db.get(IPAddress, record_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    fields = active_fields(db, MODULE)
    values = field_values(db, MODULE, ENTITY_TYPE, row.id)
    categories = list_values(db, MODULE).get("category", [])
    target_address = str(ip_address(row.address))
    compute_matches = [
        workload
        for workload in db.query(ComputeWorkload).filter(ComputeWorkload.status != "missing").all()
        if any(item["address"] == target_address for item in workload_addresses(workload))
    ]
    compute_matches.sort(key=lambda workload: (workload.host.name.lower(), workload.name.lower()))
    dns_enrichment_enabled = get_site_setting(db, "dns_vlan_enrichment_enabled") == "1"
    dns_clients = db.query(DNSRecognisedDevice).filter_by(linked_ip_record_id=row.id).order_by(DNSRecognisedDevice.last_seen_at.desc()).all() if dns_enrichment_enabled else []
    dns_client_ids = [client.id for client in dns_clients]
    lease_conditions = [DHCPLeaseHistory.ip_address == row.address]
    if dns_client_ids:
        lease_conditions.append(DHCPLeaseHistory.dns_client_id.in_(dns_client_ids))
    lease_history = db.query(DHCPLeaseHistory).options(joinedload(DHCPLeaseHistory.dhcp_range)).filter(or_(*lease_conditions)).order_by(DHCPLeaseHistory.last_seen_at.desc()).limit(100).all() if dns_enrichment_enabled else []
    lease_ids = [lease.id for lease in lease_history]
    traffic_conditions = [DNSClientTrafficEvent.client_ip == row.address]
    if lease_ids:
        traffic_conditions.append(DNSClientTrafficEvent.dhcp_lease_id.in_(lease_ids))
    ip_traffic_history = db.query(DNSClientTrafficEvent).filter(or_(*traffic_conditions)).order_by(DNSClientTrafficEvent.observed_at.desc()).limit(8).all() if dns_enrichment_enabled else []
    dns_link_candidates = []
    if dns_enrichment_enabled:
        match_conditions = [DNSRecognisedDevice.current_ip == row.address]
        managed_mac = normalise_mac(row.mac_address)
        if managed_mac:
            match_conditions.append(DNSRecognisedDevice.normalised_mac == managed_mac)
        candidates = db.query(DNSRecognisedDevice).filter(DNSRecognisedDevice.linked_ip_record_id.is_(None), DNSRecognisedDevice.is_ignored == False, or_(*match_conditions)).order_by(DNSRecognisedDevice.last_seen_at.desc()).all()  # noqa: E712
        dns_link_candidates = [{"client": candidate, "ip_match": dns_link_match(candidate, row)[0], "mac_match": dns_link_match(candidate, row)[1]} for candidate in candidates]
    monitor = monitor_for(db, row.id)
    traffic_monitoring = traffic_monitoring_for(db, row.id)
    traffic_status = device_monitoring_status(db, row.id)
    monitor_observations = None
    if monitor:
        since = datetime.utcnow() - timedelta(hours=24)
        summary = db.query(
            func.count(NetworkMonitorCheck.id),
            func.sum(case((NetworkMonitorCheck.status == "up", 1), else_=0)),
            func.avg(NetworkMonitorCheck.latency_ms),
        ).filter(
            NetworkMonitorCheck.monitor_id == monitor.id,
            NetworkMonitorCheck.checked_at >= since,
        ).one()
        checks = db.query(NetworkMonitorCheck).filter(
            NetworkMonitorCheck.monitor_id == monitor.id,
            NetworkMonitorCheck.checked_at >= since,
        ).order_by(NetworkMonitorCheck.checked_at.desc()).limit(24).all()
        total_checks = int(summary[0] or 0)
        up = int(summary[1] or 0)
        monitor_observations = {
            "checks": checks, "availability": round((up / total_checks) * 100, 1) if total_checks else None,
            "average_latency": round(float(summary[2])) if summary[2] is not None else None,
            "events": db.query(NetworkMonitorEvent).filter(NetworkMonitorEvent.monitor_id == monitor.id).order_by(NetworkMonitorEvent.occurred_at.desc()).limit(5).all(),
            "outages": db.query(NetworkMonitorOutage).filter(NetworkMonitorOutage.monitor_id == monitor.id, NetworkMonitorOutage.started_at >= since).count(),
        }
    asset_parent = None
    if has_module_access(db, user, "asset_manager"):
        assignment = db.query(AssetNetworkAssignment).filter(
            AssetNetworkAssignment.ip_address_id == row.id,
            AssetNetworkAssignment.status == "confirmed",
            AssetNetworkAssignment.asset_id.is_not(None),
        ).order_by(AssetNetworkAssignment.started_at.desc()).first()
        if assignment:
            current = evidence_for_asset(db, assignment.asset_id, limit=100)["current"]
            if any(item.evidence_type == "network_assignment" and item.normalised_reference == row.address for item in current):
                asset_parent = db.get(HardwareAsset, assignment.asset_id)
    return templates.TemplateResponse(request, "ip_address_detail.html", {"user": user, "record": row, "asset_parent": asset_parent, "monitor": monitor, "traffic_monitoring": traffic_monitoring, "traffic_status": traffic_status, "monitor_observations": monitor_observations, "remote": remote_for(db, row.id), "compute_matches": compute_matches, "dns_clients": dns_clients, "dns_link_candidates": dns_link_candidates, "lease_history": lease_history, "ip_traffic_history": ip_traffic_history, "dns_client_status": client_status, "uptime_label": uptime_label, "categories": categories, "vlans": db.query(VLAN).order_by(VLAN.name.asc()).all(), "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": values, "option_list": option_list, **monitor_form_context(db, monitor), **remote_settings_context(remote_for(db, row.id)), **csrf_context(request)})


@router.get("/{record_id}/network-traffic")
def device_traffic_status(request: Request, record_id: int, db: Session = Depends(get_db), user=Depends(require_user), _traffic=Depends(require_module_access("network_monitor"))):
    if not db.get(IPAddress, record_id):
        raise HTTPException(status_code=404, detail="IP address not found")
    return {"ip_address_id": record_id, **device_monitoring_status(db, record_id)}


@router.put("/{record_id}/network-traffic")
def update_device_traffic(request: Request, record_id: int, payload: DeviceMonitoringPayload, db: Session = Depends(get_db), user=Depends(require_admin), _traffic=Depends(require_module_access("network_monitor"))):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    row = db.get(IPAddress, record_id)
    if not row:
        raise HTTPException(status_code=404, detail="IP address not found")
    change = set_device_monitoring(db, row, payload.enabled)
    db.commit()
    write_audit(db, user, "update", "device_traffic_monitoring", str(record_id), request.client.host if request.client else None, detail="Device traffic monitoring state changed", metadata={"enabled": payload.enabled, "period_id": change.get("period_id")})
    return {"ip_address_id": record_id, **device_monitoring_status(db, record_id)}


@router.get("/{record_id}/network-traffic/usage")
def device_traffic_usage(request: Request, record_id: int, hours: int = Query(24, ge=1, le=8760), db: Session = Depends(get_db), user=Depends(require_user), _traffic=Depends(require_module_access("network_monitor"))):
    if not db.get(IPAddress, record_id):
        raise HTTPException(status_code=404, detail="IP address not found")
    since = datetime.utcnow() - timedelta(hours=hours)
    rows = db.query(TrafficDeviceAggregate).filter(TrafficDeviceAggregate.ip_address_id == record_id, TrafficDeviceAggregate.bucket_start >= since).order_by(TrafficDeviceAggregate.bucket_start.desc()).limit(10000).all()
    items = [{"bucket_start": row.bucket_start, "bucket_seconds": row.bucket_seconds, "direction": row.direction, "bytes": int(row.bytes_total or 0), "packets": int(row.packets_total or 0), "samples": row.sample_count, "data_quality": row.data_quality, "confidence": row.attribution_confidence, "source_id": row.source_id, "interface_id": row.interface_id, "period_id": row.period_id} for row in rows]
    summary_items = [item for item in items if item["bucket_seconds"] == 300]
    return {"ip_address_id": record_id, "hours": hours, "summary": {"resolution_seconds": 300, "upload_bytes": sum(i["bytes"] for i in summary_items if i["direction"] == "upload"), "download_bytes": sum(i["bytes"] for i in summary_items if i["direction"] == "download"), "total_bytes": sum(i["bytes"] for i in summary_items)}, "items": items}


@router.post("/{record_id}/link-dns-client")
def link_dns_client_to_ip_record(request: Request, record_id: int, dns_client_id: int = Form(...), csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    row = db.get(IPAddress, record_id)
    client = db.get(DNSRecognisedDevice, dns_client_id)
    if not row or not client:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Managed record or DNS client not found.")
    if client.linked_ip_record_id and client.linked_ip_record_id != row.id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="This DNS client is already linked to another managed record.")
    ip_match, mac_match = dns_link_match(client, row)
    if not ip_match and not mac_match:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The DNS client no longer has an exact IP or MAC match for this record.")
    if ip_match and not mac_match and dhcp_range_for_ip(db, client.current_ip):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An IP-only link cannot be confirmed inside a DHCP range. Add or observe the device MAC address first.")
    old = client.linked_ip_record_id
    client.linked_ip_record_id = row.id
    client.suggested_ip_record_id = None
    client.is_known = True
    client.match_method = "manual"
    client.match_confidence = 100
    reasons = " and ".join(label for label, matched in (("IP", ip_match), ("MAC", mac_match)) if matched)
    add_event(db, client, "linked_to_ip_record", f"Confirmed {reasons} match to managed record {row.name or row.address}", old=str(old or ""), new=str(row.id), source="VLAN/IP Manager")
    db.commit()
    write_audit(db, user, "link", "ip_address", str(row.id), request.client.host if request.client else None, detail=f"Linked DNS client {client_display_name(client)} by exact {reasons} match", metadata={"dns_client_id": client.id, "ip_match": ip_match, "mac_match": mac_match})
    return RedirectResponse(f"/networking/vlan-ip-manager/{row.id}", status_code=303)


@router.get("/{record_id}/edit")
def edit_ip_address(request: Request, record_id: int, db: Session = Depends(get_db), user=Depends(require_editor)):
    row = db.get(IPAddress, record_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    fields = active_fields(db, MODULE)
    values = field_values(db, MODULE, ENTITY_TYPE, row.id)
    categories = list_values(db, MODULE).get("category", [])
    remote = remote_for(db, row.id)
    monitor = monitor_for(db, row.id)
    return templates.TemplateResponse(request, "ip_address_form.html", {"user": user, "record": row, "monitor": monitor, "traffic_monitoring": traffic_monitoring_for(db, row.id), "remote": remote, "categories": categories, "vlans": db.query(VLAN).order_by(VLAN.name.asc()).all(), "selected_vlan_id": row.vlan_id, "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": values, "option_list": option_list, "error": None, **monitor_form_context(db, monitor), **remote_settings_context(remote), **csrf_context(request)})


@router.post("/{record_id}/edit")
async def update_ip_address(request: Request, record_id: int, address: str = Form(..., max_length=80), vlan_id: int | None = Form(None), mac_address: str = Form("", max_length=40), category: str = Form("", max_length=120), name: str = Form("", max_length=255), description: str = Form("", max_length=5000), assignment_type: str = Form("Static"), monitor_enabled: str = Form(""), traffic_monitoring_enabled: str = Form(""), monitor_display_name: str = Form("", max_length=255), monitor_interval_seconds: int = Form(300), monitor_timeout_ms: int = Form(2000), remote_enabled: str = Form(""), remote_display_name: str = Form("", max_length=255), remote_protocol: str = Form("ssh"), remote_port: int = Form(22), remote_username: str = Form("", max_length=120), notes: str = Form("", max_length=10000), csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    row = db.get(IPAddress, record_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    current_traffic = traffic_monitoring_for(db, row.id)
    clean_address = clean_ip(address)
    selected_vlan = resolve_vlan(db, vlan_id or row.vlan_id)
    fields = active_fields(db, MODULE)
    values = field_values(db, MODULE, ENTITY_TYPE, row.id)
    categories = list_values(db, MODULE).get("category", [])
    vlans = db.query(VLAN).order_by(VLAN.name.asc()).all()
    form = await request.form()
    if "traffic_monitoring_enabled" not in form and "traffic_monitoring_control" not in form:
        traffic_monitoring_enabled = "1" if current_traffic and current_traffic.is_enabled else ""
    if user.role != "admin":
        traffic_monitoring_enabled = "1" if current_traffic and current_traffic.is_enabled else ""
    traffic_changes = set_device_monitoring(db, row, bool(traffic_monitoring_enabled)) if user.role == "admin" else {"changed": False}
    use_default_thresholds, monitor_thresholds = monitor_threshold_form_values(form)
    try:
        validate_monitor_timing(monitor_interval_seconds, monitor_timeout_ms)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    custom_error = validate_custom_values(fields, form)
    if custom_error:
        remote = remote_for(db, row.id)
        return templates.TemplateResponse(request, "ip_address_form.html", {"user": user, "record": row, "monitor": monitor_for(db, row.id), "remote": remote, "categories": categories, "vlans": vlans, "selected_vlan_id": selected_vlan.id, "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": values, "option_list": option_list, "error": custom_error, "monitor_thresholds": monitor_thresholds, "monitor_using_default_thresholds": use_default_thresholds, **remote_settings_context(remote), **csrf_context(request)}, status_code=400)
    existing = db.query(IPAddress).filter(IPAddress.vlan_id == selected_vlan.id, IPAddress.address == clean_address, IPAddress.id != row.id).first()
    if existing:
        remote = remote_for(db, row.id)
        return templates.TemplateResponse(request, "ip_address_form.html", {"user": user, "record": row, "monitor": monitor_for(db, row.id), "remote": remote, "categories": categories, "vlans": vlans, "selected_vlan_id": selected_vlan.id, "assignment_types": sorted(ASSIGNMENT_TYPES), "remote_protocols": sorted(REMOTE_PROTOCOLS), "custom_fields": fields, "custom_values": values, "option_list": option_list, "error": "That IP address already exists in this VLAN.", "monitor_thresholds": monitor_thresholds, "monitor_using_default_thresholds": use_default_thresholds, **remote_settings_context(remote), **csrf_context(request)}, status_code=400)
    row.vlan_id = selected_vlan.id
    current_remote = remote_for(db, row.id)
    next_remote_protocol = clean_remote_protocol(remote_protocol)
    next_remote_port = clean_remote_port(remote_port, next_remote_protocol)
    if remote_enabled and current_remote:
        update_remote_endpoint(
            db, row, remote=current_remote, address=clean_address,
            protocol=next_remote_protocol, port=next_remote_port, actor=user,
            audit_ip=request.client.host if request.client else None, reason="primary_ip_editor",
        )
    else:
        update_remote_endpoint(
            db, row, remote=current_remote, address=clean_address, actor=user,
            audit_ip=request.client.host if request.client else None, reason="primary_ip_editor",
        )
    clean_mac = normalise_mac(mac_address)
    if mac_address.strip() and not clean_mac:
        raise HTTPException(status_code=400, detail="Enter a valid MAC address.")
    row.mac_address = clean_mac
    row.category = clean_category(category, categories, row.category)
    row.name = name.strip() or None
    row.description = description.strip() or None
    row.assignment_type = clean_assignment_type(assignment_type)
    row.notes = notes.strip() or None
    monitor_changes = save_monitor_settings(db, row, bool(monitor_enabled), monitor_display_name, monitor_interval_seconds, monitor_timeout_ms, str(form.get("monitor_maintenance_mode") or "") == "1", use_default_thresholds, monitor_thresholds)
    save_remote_settings(
        db, row, bool(remote_enabled), remote_display_name, remote_protocol, remote_port, remote_username,
        remote_override_settings(form, TERMINAL_SETTING_KEYS), {**remote_override_settings(form, RDP_SETTING_KEYS), **remote_override_settings(form, VNC_SETTING_KEYS)},
        actor=user, audit_ip=request.client.host if request.client else None,
    )
    save_custom_values(db, fields, form, ENTITY_TYPE, row.id)
    db.commit()
    write_audit(db, user, "update", "ip_address", str(row.id), request.client.host if request.client else None, detail=clean_address, metadata={"monitor_settings": monitor_changes, "traffic_monitoring": traffic_changes})
    promote_managed_static_record(db, row.id, actor=user)
    return RedirectResponse(f"/networking/vlan-ip-manager/{row.id}", status_code=303)


@router.post("/{record_id}/delete")
def delete_ip_address(request: Request, record_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    row = db.get(IPAddress, record_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    address = row.address
    monitor = monitor_for(db, row.id)
    if monitor:
        db.query(NetworkMonitorCheck).filter(NetworkMonitorCheck.monitor_id == monitor.id).delete(synchronize_session=False)
        db.query(NetworkMonitorEvent).filter(NetworkMonitorEvent.monitor_id == monitor.id).delete(synchronize_session=False)
        db.query(NetworkMonitorOutage).filter(NetworkMonitorOutage.monitor_id == monitor.id).delete(synchronize_session=False)
        db.query(NetworkMonitorStatistic).filter(NetworkMonitorStatistic.monitor_id == monitor.id).delete(synchronize_session=False)
        db.delete(monitor)
    remote = remote_for(db, row.id)
    if remote:
        db.query(RemoteSessionRecording).filter(RemoteSessionRecording.remote_access_id == remote.id).update(
            {RemoteSessionRecording.remote_access_id: None}, synchronize_session=False
        )
        db.delete(remote)
    db.query(CustomFieldValue).filter(
        CustomFieldValue.entity_type == ENTITY_TYPE,
        CustomFieldValue.entity_id == row.id,
    ).delete(synchronize_session=False)
    db.delete(row)
    db.commit()
    write_audit(db, user, "delete", "ip_address", str(record_id), request.client.host if request.client else None, detail=address)
    return RedirectResponse("/networking/vlan-ip-manager", status_code=303)
