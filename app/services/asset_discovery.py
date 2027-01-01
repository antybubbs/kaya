"""Bounded, read-only composition and atomic adoption of discovered devices."""
from __future__ import annotations

from datetime import datetime, timedelta
import ipaddress

from sqlalchemy import and_, false, func, or_, text, true
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, joinedload

from app.models.models import (
    AssetIdentityEvidence,
    AssetNetworkAssignment,
    DHCPLeaseHistory,
    DHCPRange,
    DNSRecognisedDevice,
    HardwareAsset,
    IPAddress,
    NetworkScanObservation,
    TrafficDiscoveryObservation,
    TrafficSource,
    VLAN,
)
from app.services.audit import write_audit
from app.services.asset_identity import (
    ADOPTION_PROVENANCE,
    MANAGED_HOSTNAME_SOURCE,
    MANAGED_STATIC_PROVENANCE,
    _assignment_lock_key,
    _lock_asset_dhcp,
    _normalise_evidence,
    confirmed_mac_owned_elsewhere,
    confirmed_mac_owners,
    dhcp_address_lock_key,
    dhcp_identity_conflict,
    lock_identity_scope,
    managed_record_mac,
    managed_static_record_mac,
    superseded_dhcp_assignments,
)
from app.services.asset_tags import allocate_asset_tag
from app.services.network_scan import HOSTNAME_SETTING, STALE_DAYS, observation_rows
from app.services.site_settings import get_site_setting

MAX_CANDIDATES = 5000
MAX_SOURCE_ROWS = 5000
SCAN_SOURCE = "Network Scan"
SCAN_REVIEW_ONLY = (
    "A scan only shows that an address replied, not which device uses it, so this result can't be adopted. "
    "Add the asset yourself if you know which device it is."
)
MISSING_IDENTIFIER_REQUIRED = (
    "No MAC address or DHCP client identifier was reported. "
    "Confirm that you want to continue without a stable hardware identifier."
)
REVIEW_OUT_OF_DATE = (
    "The managed IP or network details changed after this page was opened. "
    "Check the details below, then adopt again."
)
REVIEW_BUSY = "The managed IP or network details are being changed right now. Try again in a moment."


def lacks_hardware_identifier(candidate: dict) -> bool:
    """Whether the source reported neither a MAC address nor a DHCP client identifier."""
    return not candidate.get("mac_addresses") and not candidate.get("dhcp_client_ids")


def _discovery_lock_key(value: str) -> int:
    """Derive the same stable signed key shape used by identity locking."""
    return _assignment_lock_key(f"discovered:{value}", 0, None, None, None)


def _lock_adoption_keys(db: Session, keys: list[int]) -> None:
    """Serialize one adoption transaction on PostgreSQL; remain a no-op on SQLite."""
    if db.get_bind().dialect.name != "postgresql":
        return
    for key in sorted(set(keys)):
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": key})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _candidate_key(kind: str, value: object) -> str:
    return f"{kind}:{value}"


def _dhcp_identity_scope(provider_id: int | None, dhcp_range_id: int | None) -> str | None:
    if provider_id is None:
        return None
    range_part = str(dhcp_range_id) if dhcp_range_id is not None else "unscoped"
    return f"provider:{provider_id}:range:{range_part}"


def _clean_ip(value: str | None) -> str | None:
    try:
        return _normalise_ip(str(value or "").strip())[0]
    except ValueError:
        return None


def _range_contains(row: DHCPRange, address: str) -> bool:
    try:
        start, end, parsed = (ipaddress.ip_address(str(value).strip()) for value in (row.start_address, row.end_address, address))
    except ValueError:
        return False
    return start.version == end.version == parsed.version and start <= parsed <= end


def lease_vlan_ids(leases: list[DHCPLeaseHistory], ranges: list[DHCPRange], address: str) -> set[int]:
    """The VLANs that DHCP evidence allows for this normalised address.

    Empty means DHCP gives no VLAN, one means it is known, and several means
    DHCP contradicts itself: a lease records only the first range that held its
    address, so overlapping ranges of different VLANs leave it undecided.
    """
    matching = [row for row in leases if _clean_ip(row.ip_address) == address]
    if not matching:
        return set()
    by_id = {row.id: row for row in ranges}
    enabled = {row.vlan_id for row in ranges if row.is_enabled and _range_contains(row, address)}
    found, unknown = set(), False
    for lease in [row for row in matching if row.is_active] or matching:
        own = by_id.get(lease.dhcp_range_id)
        recorded = {own.vlan_id} if own and _range_contains(own, address) else set()
        possible = (recorded | enabled) - {None}
        if len(possible) > 1:
            return possible
        # A range that has moved away, or has no VLAN, no longer vouches for one.
        unknown = unknown or not recorded or None in recorded | enabled
        found |= possible
    return found if len(found) > 1 or not unknown else set()


def match_managed_ip(rows: list[IPAddress], vlan_ids: set[int], mac: str | None) -> tuple[str, IPAddress | None]:
    """Choose the managed record for one address, or say why none can be chosen.

    ``rows`` are all managed records for the normalised address, and
    ``vlan_ids`` comes from ``lease_vlan_ids``. The preview, the review page and
    the adoption all decide here. Returns ``matched`` with the record, or
    ``none``, ``ambiguous`` or ``vlan_conflict`` without one. ``mac_mismatch``
    comes with the record that lists another MAC; ``_match_candidate`` decides
    whether it may still be linked. Record order never decides.
    """
    eligible = rows
    if vlan_ids:
        eligible = [row for row in rows if row.vlan_id in vlan_ids]
        unscoped = [row for row in rows if row.vlan_id is None]
        if len(vlan_ids) > 1:
            eligible = eligible + unscoped
        else:
            eligible = eligible or unscoped
        if rows and not eligible:
            return "vlan_conflict", None
    if not eligible:
        return "none", None
    # A static record carrying this MAC is explicit administrator intent.
    static = [row for row in eligible if mac and managed_static_record_mac(row) == mac]
    if len(static) == 1:
        return "matched", static[0]
    # Being the only record proves nothing while DHCP allows several VLANs.
    if len(eligible) == 1 and len(vlan_ids) < 2:
        listed = managed_record_mac(eligible[0])
        return ("mac_mismatch" if mac and listed and listed != mac else "matched"), eligible[0]
    return "ambiguous", None


def _candidate_mac(candidate: dict) -> str | None:
    if candidate.get("kind") not in {"dns", "dhcp"} or not candidate.get("mac_addresses"):
        return None
    try:
        return _normalise_evidence("mac", candidate["mac_addresses"][0])
    except ValueError:
        return None


def _match_candidate(db: Session, candidate: dict, rows: list[IPAddress], leases: list[DHCPLeaseHistory], vlan_ids: set[int], *, owners: dict[str, int] | None = None, lock: bool = False) -> dict:
    """The managed record to link, after comparing MAC addresses.

    Different MACs are linked only when an administrator has already confirmed
    both for one asset, and no identifier of the device names another. Choosing
    an asset on the review page is never enough. ``listed_mac`` is set only when
    the record lists a different MAC from the device.
    """
    mac = _candidate_mac(candidate)
    state, record = match_managed_ip(rows, vlan_ids, mac)
    result = {"state": state, "record": record, "listed_record": None, "observed_mac": mac, "listed_mac": None, "same_asset_id": None}
    if state != "mac_mismatch":
        return result
    listed = managed_record_mac(record)
    result.update(record=None, listed_record=record, listed_mac=listed)
    if owners is None:
        owners = confirmed_mac_owners(db, [mac, listed], lock=lock)
    owner = owners.get(mac)
    if owner is not None and owners.get(listed) == owner and not candidate.get("identity_conflict") and not any(dhcp_identity_conflict(db, lease) for lease in leases):
        result.update(state="matched", record=record, same_asset_id=owner)
    return result


def _in_network(vlan_id: int | None):
    """Assignments that can be the same address on the same network.

    An assignment without a VLAN could be on any of them.
    """
    if vlan_id is None:
        return true()
    return or_(AssetNetworkAssignment.vlan_id == vlan_id, AssetNetworkAssignment.vlan_id.is_(None))


def managed_ip_match(db: Session, candidate: dict, *, lock: bool = False) -> dict:
    """What adopting this candidate would do with its current address, and why.

    ``key`` identifies the whole answer. The review form returns it, and the
    adoption recomputes it under locks, so a change in between is refused. With
    ``lock``, the records it depends on can't change until the transaction ends.
    Waiting for them could deadlock with DHCP collection, so a busy record is
    refused instead.
    """
    address = _clean_ip((candidate.get("ip_addresses") or [None])[0])
    if address is None:
        return {"state": "none", "record": None, "vlan_id": None, "vlan_name": None, "address": None, "vlans": [], "dhcp_vlans": [], "held_by": None, "observed_mac": None, "listed_mac": None, "listed_record": None, "same_asset_id": None, "same_asset_name": None, "key": "none"}
    lease_ids = candidate.get("dhcp_lease_ids") or []
    queries = (
        db.query(DHCPRange).order_by(DHCPRange.id.asc()),
        db.query(IPAddress).filter(IPAddress.address == address).order_by(IPAddress.id.asc()),
    )
    try:
        ranges, rows = (
            (query.populate_existing().with_for_update(read=True, nowait=True) if lock else query).all() for query in queries
        )
    except OperationalError as exc:
        raise ValueError(REVIEW_BUSY) from exc
    leases = db.query(DHCPLeaseHistory).filter(DHCPLeaseHistory.id.in_(lease_ids)).populate_existing().all() if lease_ids else []
    context = lease_vlan_ids(leases, ranges, address)
    try:
        found = _match_candidate(db, candidate, rows, leases, context, lock=lock)
    except OperationalError as exc:
        raise ValueError(REVIEW_BUSY) from exc
    record = found["record"]
    vlan_id = record.vlan_id if record else next(iter(context)) if len(context) == 1 else None
    vlan = db.get(VLAN, vlan_id) if vlan_id is not None else None
    holder = db.query(AssetNetworkAssignment).filter(
        AssetNetworkAssignment.address == address,
        AssetNetworkAssignment.status == "confirmed",
        AssetNetworkAssignment.ended_at.is_(None),
        AssetNetworkAssignment.asset_id.isnot(None),
        _in_network(vlan_id),
    ).order_by(AssetNetworkAssignment.id.asc()).first() if record else None
    same_asset = db.get(HardwareAsset, found["same_asset_id"]) if found["same_asset_id"] else None
    key = (
        found["state"], address, record.id if record else "-", vlan_id or "-", holder.asset_id if holder else "-",
        found["observed_mac"] or "-", found["listed_mac"] or "-", found["same_asset_id"] or "-",
    )
    return {
        **found, "same_asset_name": same_asset.name if same_asset else None, "vlan_id": vlan_id, "vlan_name": vlan.name if vlan else None, "address": address,
        "vlans": sorted({row.vlan.name if row.vlan else "No VLAN" for row in rows}),
        "dhcp_vlans": sorted(name for (name,) in db.query(VLAN.name).filter(VLAN.id.in_(context))) if context else [],
        "held_by": holder.asset.name if holder and holder.asset else None,
        "key": "|".join(str(value) for value in key),
    }


def _candidate(store: dict[str, dict], key: str, *, kind: str, name: str | None, ip: str | None, first: datetime | None, last: datetime | None) -> dict:
    row = store.setdefault(key, {
        "id": key, "kind": kind, "name": name or ip or "Unidentified device", "ip_addresses": [],
        "mac_addresses": [], "dhcp_client_ids": [], "sources": [], "vlan_context": [],
        "first_seen_at": _iso(first), "last_seen_at": _iso(last), "review_state": "review",
        "asset_id": None, "asset_name": None, "evidence": [], "traffic": [], "dns_client_id": None,
        "provider_name": None,
        "dhcp_identity_scope": None,
        "dhcp_lease_ids": [], "traffic_observation": None,
        "historical_assignments": [], "identity_conflict": False,
        "stale_reason": None, "late_identifier": False, "managed_state": "none",
    })
    if name and row["name"] in {"Unidentified device", ip}:
        row["name"] = name
    if ip and ip not in row["ip_addresses"]:
        row["ip_addresses"].append(ip)
    if first and (not row["first_seen_at"] or first.isoformat() < row["first_seen_at"]):
        row["first_seen_at"] = first.isoformat()
    if last and (not row["last_seen_at"] or last.isoformat() > row["last_seen_at"]):
        row["last_seen_at"] = last.isoformat()
    return row


def _scan_query(db: Session, query: str, source: str, state: str):
    """Scan results that can match the filters. Filtering before the limit means that a search reaches old results too."""
    seen = NetworkScanObservation
    found = db.query(seen).filter(seen.dismissed_at.isnot(None) if state == "dismissed" else seen.dismissed_at.is_(None))
    if (source and source != SCAN_SOURCE) or state == "adopted":
        return found.filter(false())
    if state in {"review", "managed", "no_reply"}:
        current = and_(seen.last_result == "responded", seen.last_seen_at >= datetime.utcnow() - timedelta(days=STALE_DAYS))
        found = found.filter(~current if state == "no_reply" else current)
    if query and query not in f"unknown device {SCAN_SOURCE.casefold()}":
        # The names are checked again afterwards, because they are shown only when the setting is on.
        found = found.filter(or_(seen.address.contains(query, autoescape=True), func.lower(seen.hostname).contains(query, autoescape=True)))
    return found


def _scan_candidates(db: Session, observations: list[NetworkScanObservation]) -> list[dict]:
    """Network Scan results as review-only rows, ordered by VLAN and address.

    An address that replied identifies no device. So these rows carry no MAC
    address, lease or asset, and never take part in matching or adoption.
    """
    now, show_names = datetime.utcnow(), get_site_setting(db, HOSTNAME_SETTING) == "1"
    by_vlan: dict[int, list[NetworkScanObservation]] = {}
    for observation in observations:
        by_vlan.setdefault(observation.vlan_id, []).append(observation)
    items = []
    for vlan in db.query(VLAN).filter(VLAN.id.in_(by_vlan or {-1})).order_by(VLAN.name.asc(), VLAN.id.asc()).all():
        for row in observation_rows(db, vlan, sorted(by_vlan[vlan.id], key=lambda item: item.address_number), now):
            seen = row["observation"]
            item = _candidate({}, _candidate_key("scan", seen.id), kind="scan", name=(seen.hostname if show_names else None) or "Unknown device", ip=seen.address, first=seen.first_seen_at, last=seen.last_seen_at)
            item.update(sources=[SCAN_SOURCE], vlan_context=[vlan.name], vlan_id=vlan.id, scan=row)
            if seen.dismissed_at:
                item["review_state"] = "dismissed"
            elif seen.last_seen_at < now - timedelta(days=STALE_DAYS):
                item["review_state"] = "stale"
                item["stale_reason"] = f"This address hasn't replied for more than {STALE_DAYS} days." if seen.last_result != "responded" else f"Kaya hasn't checked this address for more than {STALE_DAYS} days."
            elif seen.last_result != "responded":
                item["review_state"] = "no_reply"
                item["stale_reason"] = "This address didn't reply when Kaya last checked it."
            elif row["managed"]:
                item["review_state"] = "managed"
            items.append(item)
    return items


def compose_discovered_devices(db: Session, *, query: str = "", source: str = "", state: str = "", page: int = 1, page_size: int = 50, include_scans: bool = False) -> dict:
    """Compose source-owned observations without creating a competing identity store.

    ``include_scans`` adds Network Scan results. Pass it only for someone who
    may open VLAN/IP Manager.
    """
    page_size = max(1, min(int(page_size), MAX_CANDIDATES))
    page = max(1, int(page))
    candidates: dict[str, dict] = {}
    dns_rows = db.query(DNSRecognisedDevice).order_by(DNSRecognisedDevice.last_seen_at.desc()).limit(MAX_SOURCE_ROWS).all()
    hardware_asset_ids = {row.hardware_asset_id for row in dns_rows if row.hardware_asset_id is not None}
    hardware_assets = {
        row.id: row
        for row in db.query(HardwareAsset).filter(HardwareAsset.id.in_(hardware_asset_ids or {-1})).all()
    }
    dns_by_id: dict[int, dict] = {}
    for row in dns_rows:
        key = _candidate_key("dns", row.id)
        item = _candidate(candidates, key, kind="dns", name=row.friendly_name or row.hostname, ip=row.current_ip, first=row.first_seen_at, last=row.last_seen_at)
        item["dns_client_id"] = row.id
        item["sources"] = sorted(set(item["sources"]) | {"DNS Manager"})
        item["provider_name"] = row.provider.name if row.provider else row.provider_type
        item["dhcp_identity_scope"] = _dhcp_identity_scope(row.provider_id, None)
        item["evidence"] = [value for value in (row.hostname, row.mac_address, row.provider_client_id) if value]
        item["asset_id"] = row.hardware_asset_id
        if row.hardware_asset_id:
            asset = hardware_assets.get(row.hardware_asset_id)
            item["asset_name"] = asset.name if asset else None
        mac_address = row.normalised_mac or row.mac_address
        if mac_address:
            item["mac_addresses"] = [mac_address]
        # ``provider_client_id`` is the provider's own client record number (the
        # Pi-hole network table id). It is local to that provider and reusable,
        # never a DHCP client identifier, so it is not adopted as one.
        if row.is_ignored:
            item["review_state"] = "dismissed"
        dns_by_id[row.id] = item

    lease_rows = db.query(DHCPLeaseHistory).order_by(DHCPLeaseHistory.last_seen_at.desc()).limit(MAX_SOURCE_ROWS).all()
    for row in lease_rows:
        item = dns_by_id.get(row.dns_client_id) if row.dns_client_id else None
        if item is None:
            key = _candidate_key("dhcp", row.id)
            item = _candidate(candidates, key, kind="dhcp", name=row.hostname, ip=row.ip_address, first=row.first_seen_at, last=row.last_seen_at)
        item["sources"] = sorted(set(item["sources"]) | {"DHCP"})
        if row.mac_address and row.mac_address not in item["mac_addresses"]:
            item["mac_addresses"].append(row.mac_address)
        item["dhcp_lease_ids"].append(row.id)
        item["dhcp_identity_scope"] = _dhcp_identity_scope(row.provider_id, row.dhcp_range_id) or item["dhcp_identity_scope"]

    observations = db.query(TrafficDiscoveryObservation).order_by(TrafficDiscoveryObservation.last_seen_at.desc()).limit(MAX_SOURCE_ROWS).all()
    source_rows = {row.id: row for row in db.query(TrafficSource).filter(TrafficSource.id.in_({row.source_id for row in observations} or {-1})).all()}
    for row in observations:
        key = _candidate_key("traffic", f"{row.source_id}:{row.exporter_identity}:{row.endpoint_ip}:{row.endpoint_role}")
        source_row = source_rows.get(row.source_id)
        item = _candidate(candidates, key, kind="traffic", name=None, ip=row.endpoint_ip, first=row.first_seen_at, last=row.last_seen_at)
        item["sources"] = sorted(set(item["sources"]) | {source_row.name if source_row else "Network Traffic"})
        item["traffic"].append({"source_id": row.source_id, "source_name": source_row.name if source_row else None, "exporter_identity": row.exporter_identity, "endpoint_role": row.endpoint_role, "classification": row.classification, "confidence": row.confidence, "observation_count": row.observation_count, "first_seen_at": _iso(row.first_seen_at), "last_seen_at": _iso(row.last_seen_at)})
        item["traffic_observation"] = {"source_id": row.source_id, "exporter_identity": row.exporter_identity, "endpoint_ip": row.endpoint_ip, "endpoint_role": row.endpoint_role}

    addresses = {_clean_ip(ip) for item in candidates.values() for ip in item["ip_addresses"]} - {None}
    ip_rows: dict[str, list[IPAddress]] = {}
    for row in db.query(IPAddress).options(joinedload(IPAddress.vlan)).filter(IPAddress.address.in_(addresses or {"0.0.0.0"})).order_by(IPAddress.id.asc()).all():
        ip_rows.setdefault(row.address, []).append(row)
    ip_ids = [row.id for rows in ip_rows.values() for row in rows]
    listed_macs = {managed_record_mac(row) for rows in ip_rows.values() for row in rows} - {None}
    mac_owners = confirmed_mac_owners(db, listed_macs | ({_candidate_mac(item) for item in candidates.values()} - {None})) if listed_macs else {}
    dhcp_ranges = db.query(DHCPRange).all()
    leases_by_id = {row.id: row for row in lease_rows}
    assignments = db.query(AssetNetworkAssignment).options(joinedload(AssetNetworkAssignment.asset)).filter(
        AssetNetworkAssignment.ip_address_id.in_(ip_ids or [-1]),
        AssetNetworkAssignment.status == "confirmed",
    ).order_by(AssetNetworkAssignment.started_at.desc()).limit(MAX_SOURCE_ROWS).all()
    assignment_by_ip: dict[int, AssetNetworkAssignment] = {}
    assignments_by_ip: dict[int, list[AssetNetworkAssignment]] = {}
    for assignment in assignments:
        assignments_by_ip.setdefault(assignment.ip_address_id, []).append(assignment)
        # An address is an assignment at a point in time, not a permanent
        # identity. Only an open assignment can be current evidence. Closed
        # rows remain available below as historical context.
        if assignment.ended_at is None:
            assignment_by_ip.setdefault(assignment.ip_address_id, assignment)

    evidence_values = {
        ("mac", mac)
        for item in candidates.values()
        for mac in item["mac_addresses"]
        if mac
    }
    evidence_values.update(
        ("dhcp_client_id", client_id)
        for item in candidates.values()
        for client_id in item["dhcp_client_ids"]
        if client_id
    )
    confirmed_identity_assets: dict[tuple[str, str], set[int]] = {}
    if evidence_values:
        evidence_rows = db.query(AssetIdentityEvidence).filter(
            AssetIdentityEvidence.status == "confirmed",
            AssetIdentityEvidence.revoked_at.is_(None),
            AssetIdentityEvidence.evidence_type.in_({kind for kind, _value in evidence_values}),
            AssetIdentityEvidence.normalised_value.in_({value.casefold() for _kind, value in evidence_values}),
        ).limit(MAX_SOURCE_ROWS).all()
        for row in evidence_rows:
            if row.asset_id is not None:
                confirmed_identity_assets.setdefault((row.evidence_type, row.normalised_value), set()).add(row.asset_id)

    # Records adopted without a MAC address are recognised by the link that
    # adoption stored, never by their hostname or address alone.
    unidentified_leases = {
        item["dhcp_lease_ids"][0]: item for item in candidates.values()
        if item["kind"] == "dhcp" and not item["mac_addresses"]
    }
    for assignment in db.query(AssetNetworkAssignment).options(joinedload(AssetNetworkAssignment.asset)).filter(
        AssetNetworkAssignment.dhcp_lease_id.in_(unidentified_leases or {-1}),
        AssetNetworkAssignment.status == "confirmed",
        AssetNetworkAssignment.asset_id.isnot(None),
    ).order_by(AssetNetworkAssignment.started_at.asc()).limit(MAX_SOURCE_ROWS).all():
        item = unidentified_leases[assignment.dhcp_lease_id]
        item["asset_id"], item["asset_name"] = assignment.asset_id, assignment.asset.name if assignment.asset else None
    traffic_assignments = {
        (row.source_id, row.exporter_identity, row.address): row
        for row in db.query(AssetNetworkAssignment).options(joinedload(AssetNetworkAssignment.asset)).filter(
            AssetNetworkAssignment.source_id.in_(set(source_rows) or {-1}),
            AssetNetworkAssignment.status == "confirmed",
            AssetNetworkAssignment.ended_at.is_(None),
            AssetNetworkAssignment.asset_id.isnot(None),
        ).limit(MAX_SOURCE_ROWS).all()
    }
    for item in candidates.values():
        observation = item["traffic_observation"]
        if observation:
            assignment = traffic_assignments.get((observation["source_id"], observation["exporter_identity"], observation["endpoint_ip"]))
            if assignment:
                item["asset_id"], item["asset_name"] = assignment.asset_id, assignment.asset.name if assignment.asset else None

    # Linked assets that hold any confirmed hardware identifier of their own.
    identified_assets = {
        asset_id for (asset_id,) in db.query(AssetIdentityEvidence.asset_id).filter(
            AssetIdentityEvidence.asset_id.in_(hardware_asset_ids or {-1}),
            AssetIdentityEvidence.evidence_type.in_(("mac", "dhcp_client_id")),
            AssetIdentityEvidence.status == "confirmed",
            AssetIdentityEvidence.revoked_at.is_(None),
        ).distinct().all()
    }

    for item in candidates.values():
        strong_assets = set()
        for evidence_type, values in (("mac", item["mac_addresses"]), ("dhcp_client_id", item["dhcp_client_ids"])):
            for value in values:
                strong_assets.update(confirmed_identity_assets.get((evidence_type, value.casefold()), set()))
        if item["asset_id"] is not None and (item["mac_addresses"] or item["dhcp_client_ids"]) and item["asset_id"] not in strong_assets:
            # A source-owned link that contradicts confirmed strong identity
            # evidence is not allowed to block review/adoption. Preserve it as
            # historical context instead of altering the source record.
            item["historical_asset_id"] = item["asset_id"]
            item["historical_asset_name"] = item["asset_name"]
            item["asset_id"] = None
            item["asset_name"] = None
            item["identity_conflict"] = True
            # The asset was adopted without a MAC and one is reported now. It is
            # proposed for review and never added to the asset by itself.
            item["late_identifier"] = not strong_assets and item["historical_asset_id"] not in identified_assets
        for address in {_clean_ip(ip): None for ip in item["ip_addresses"]}:
            rows = ip_rows.get(address, [])
            leases = [leases_by_id[lease_id] for lease_id in item["dhcp_lease_ids"]]
            found = _match_candidate(db, item, rows, leases, lease_vlan_ids(leases, dhcp_ranges, address), owners=mac_owners)
            item["managed_state"], managed = found["state"], found["record"]
            if managed and managed.vlan and managed.vlan.name not in item["vlan_context"]:
                item["vlan_context"].append(managed.vlan.name)
            for ip_row in rows:
                assignment = assignment_by_ip.get(ip_row.id)
                # Confirmed hardware identity, not the address, decides this.
                if item["asset_id"] is None and assignment and assignment.asset_id and assignment.asset_id in strong_assets:
                    item["asset_id"] = assignment.asset_id
                    item["asset_name"] = assignment.asset.name if assignment.asset else None
                if managed and ip_row is not managed:
                    continue
                for past in [assignment, *(row for row in assignments_by_ip.get(ip_row.id, []) if row.ended_at is not None)]:
                    if past and past.asset_id and (past.ended_at is not None or past.asset_id not in strong_assets):
                        item["historical_assignments"].append({
                            "asset_id": past.asset_id,
                            "asset_name": past.asset.name if past.asset else None,
                            "address": past.address,
                            "started_at": _iso(past.started_at),
                            "ended_at": _iso(past.ended_at),
                        })
        if item["historical_assignments"]:
            seen = set()
            item["historical_assignments"] = [row for row in item["historical_assignments"] if not ((row["asset_id"], row["started_at"], row["ended_at"]) in seen or seen.add((row["asset_id"], row["started_at"], row["ended_at"])))]

    clean_query = query.strip().casefold()[:120]
    scans, scans_left_out, any_scans = [], 0, False
    if include_scans:
        any_scans = db.query(NetworkScanObservation.id).first() is not None
        matching = _scan_query(db, clean_query, source, state)
        # Newest first, so that a limit leaves out the oldest results.
        scans = _scan_candidates(db, matching.order_by(NetworkScanObservation.last_seen_at.desc(), NetworkScanObservation.id.desc()).limit(MAX_SOURCE_ROWS).all())
        if len(scans) == MAX_SOURCE_ROWS:
            scans_left_out = matching.count() - MAX_SOURCE_ROWS
    rows = [*candidates.values(), *scans]
    if clean_query:
        rows = [row for row in rows if clean_query in " ".join([row["name"], *row["ip_addresses"], *row["mac_addresses"], *row["sources"]]).casefold()]
    if source:
        rows = [row for row in rows if source in row["sources"]]
    if state in {"review", "dismissed", "adopted", "managed", "no_reply"}:
        states = {"no_reply", "stale"} if state == "no_reply" else {state}
        rows = [row for row in rows if ("adopted" if row["asset_id"] else row["review_state"]) in states]
    # Devices with evidence come first. One scan can return hundreds of addresses, which would bury them.
    devices = sorted((row for row in rows if row["kind"] != "scan"), key=lambda row: (row["last_seen_at"] or "", row["name"].casefold()), reverse=True)
    rows = devices + [row for row in rows if row["kind"] == "scan"]
    total = len(rows)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, pages)
    selected = rows[(page - 1) * page_size: page * page_size]
    return {"rows": selected, "total": total, "page": page, "page_size": page_size, "pages": pages, "sources": sorted({source for row in candidates.values() for source in row["sources"]} | ({SCAN_SOURCE} if any_scans else set())), "found_any": bool(candidates) or any_scans, "scans_left_out": scans_left_out}


def get_discovered_device(db: Session, candidate_id: str, *, include_scans: bool = False) -> dict | None:
    """Resolve a candidate through its explicit source namespace."""
    clean_id = candidate_id.strip()
    if clean_id.startswith("scan:"):
        raw_id = clean_id[5:]
        if not include_scans or not raw_id.isdecimal() or not 0 < int(raw_id) <= 2_147_483_647:
            return None
        observation = db.get(NetworkScanObservation, int(raw_id))
        return next(iter(_scan_candidates(db, [observation])), None) if observation else None
    if clean_id.startswith("dhcp:"):
        raw_id = clean_id[5:]
        if not raw_id.isdigit() or int(raw_id) <= 0:
            return None
        lease = db.get(DHCPLeaseHistory, int(raw_id))
        if not lease:
            return None
        item = _candidate(
            {}, clean_id, kind="dhcp", name=lease.hostname, ip=lease.ip_address,
            first=lease.first_seen_at, last=lease.last_seen_at,
        )
        item["sources"] = ["DHCP"]
        item["provider_name"] = lease.provider.name if lease.provider else None
        item["dhcp_identity_scope"] = _dhcp_identity_scope(lease.provider_id, lease.dhcp_range_id)
        item["mac_addresses"] = [lease.mac_address] if lease.mac_address else []
        item["dhcp_client_ids"] = [lease.provider_lease_id] if lease.provider_lease_id else []
        item["dhcp_lease_ids"] = [lease.id]
        item["dns_client_id"] = lease.dns_client_id
        match = managed_ip_match(db, item)
        item["managed_state"] = match["state"]
        if match["vlan_name"]:
            item["vlan_context"] = [match["vlan_name"]]
        if lease.dns_client_id:
            dns_client = db.get(DNSRecognisedDevice, lease.dns_client_id)
            if dns_client:
                item["evidence"] = [value for value in (dns_client.hostname, dns_client.normalised_mac, dns_client.provider_client_id) if value]
                item["asset_id"] = dns_client.hardware_asset_id
        assignment = db.query(AssetNetworkAssignment).filter(
            AssetNetworkAssignment.dhcp_lease_id == lease.id,
            AssetNetworkAssignment.status == "confirmed",
        ).order_by(AssetNetworkAssignment.started_at.desc()).first()
        if assignment:
            item["asset_id"] = assignment.asset_id
            item["asset_name"] = assignment.asset.name if assignment.asset else None
        elif dhcp_identity_conflict(db, lease):
            # Conflicting confirmed identifiers: never present the lease as
            # associated through a MAC-linked DNS client; it needs review.
            item["asset_id"] = None
            item["identity_conflict"] = True
        if lease.expires_at and lease.expires_at < datetime.utcnow():
            item["review_state"] = "stale"
            item["stale_reason"] = "DHCP lease expired."
        elif not lease.is_active:
            item["review_state"] = "stale"
            item["stale_reason"] = "DHCP lease is inactive or superseded."
        return item
    result = compose_discovered_devices(db, page=1, page_size=MAX_CANDIDATES)
    return next((row for row in result["rows"] if row["id"] == candidate_id), None)


def possible_existing_assets(db: Session, candidate: dict) -> list[HardwareAsset]:
    """Assets that share the hostname or current address: hints for review only."""
    name = str(candidate.get("name") or "").strip().casefold()
    asset_ids = {
        asset_id for (asset_id,) in db.query(AssetIdentityEvidence.asset_id).filter(
            AssetIdentityEvidence.evidence_type == "hostname",
            AssetIdentityEvidence.normalised_value == name,
            AssetIdentityEvidence.status == "confirmed",
        ).limit(20).all()
    } | {
        asset_id for (asset_id,) in db.query(AssetNetworkAssignment.asset_id).filter(
            AssetNetworkAssignment.address.in_(candidate.get("ip_addresses") or [""]),
            AssetNetworkAssignment.status == "confirmed",
            AssetNetworkAssignment.ended_at.is_(None),
            _in_network(candidate.get("vlan_id")),
        ).limit(20).all()
    }
    return db.query(HardwareAsset).filter(
        HardwareAsset.id.in_(asset_ids - {None} or {-1}) | (func.lower(HardwareAsset.name) == name)
    ).order_by(HardwareAsset.name.asc()).limit(5).all()


def _normalise_ip(value: str) -> tuple[str, int]:
    parsed = ipaddress.ip_address(value)
    return parsed.compressed, parsed.version


def _add_evidence(db: Session, user, asset_id: int, evidence_type: str, value: str, source: str, source_scope: str | None, now: datetime) -> None:
    normalised = _normalise_evidence(evidence_type, value)
    # MAC ownership is global across discovery sources; the caller already
    # holds the per-MAC adoption lock. Other identifiers stay source-scoped.
    if evidence_type == "mac" and confirmed_mac_owned_elsewhere(db, normalised, asset_id):
        raise ValueError("The selected evidence is already confirmed for another asset.")
    conflict = db.query(AssetIdentityEvidence).filter(
        AssetIdentityEvidence.evidence_type == evidence_type,
        AssetIdentityEvidence.normalised_value == normalised,
        AssetIdentityEvidence.source == source,
        AssetIdentityEvidence.source_scope == source_scope,
        AssetIdentityEvidence.status == "confirmed",
        AssetIdentityEvidence.asset_id != asset_id,
    ).first()
    if conflict:
        raise ValueError("The selected evidence is already confirmed for another asset in this source scope.")
    row = db.query(AssetIdentityEvidence).filter(AssetIdentityEvidence.asset_id == asset_id, AssetIdentityEvidence.evidence_type == evidence_type, AssetIdentityEvidence.normalised_value == normalised, AssetIdentityEvidence.source == source, AssetIdentityEvidence.source_scope == source_scope, AssetIdentityEvidence.status != "revoked").first()
    if row is None:
        row = AssetIdentityEvidence(asset_id=asset_id, evidence_type=evidence_type, normalised_value=normalised, source=source, source_scope=source_scope, first_observed_at=now)
    row.status, row.confirmed_by, row.confirmed_at = "confirmed", user.id, now
    row.last_observed_at = now
    row.conflict_reason = None
    db.add(row)


def _revalidate_source_candidate(db: Session, candidate: dict) -> None:
    """Reload source-owned state after locking and reject stale candidate payloads."""
    kind = candidate.get("kind")
    if kind == "dns":
        raw_id = str(candidate.get("id") or "")
        try:
            source_id = int(raw_id.split(":", 1)[1])
        except (IndexError, ValueError):
            raise ValueError("The discovery source record is invalid.")
        # Read again after locking: without a MAC, this link is what stops a
        # second administrator from adopting the same record twice.
        row = db.get(DNSRecognisedDevice, source_id, populate_existing=True)
        if not row:
            raise ValueError("The discovery source record no longer exists.")
        if row.is_ignored:
            raise ValueError("This discovery is not available for adoption.")
        if row.hardware_asset_id and not (
            candidate.get("identity_conflict")
            and candidate.get("historical_asset_id") == row.hardware_asset_id
        ):
            raise ValueError("This discovery is already associated with an asset.")
        identifier_reported = row.normalised_mac or row.mac_address
        current_address = row.current_ip
    elif kind == "dhcp":
        raw_id = str(candidate.get("id") or "")
        try:
            source_id = int(raw_id.split(":", 1)[1])
        except (IndexError, ValueError):
            raise ValueError("The discovery source record is invalid.")
        row = db.get(DHCPLeaseHistory, source_id, populate_existing=True)
        if not row:
            raise ValueError("The discovery source record no longer exists.")
        # Lease freshness controls whether the address may be assigned as
        # current evidence; it must not prevent adoption of a valid MAC.
        # Confirmed MAC uniqueness is enforced separately by _add_evidence.
        identifier_reported = row.mac_address or row.provider_lease_id
        current_address = row.ip_address
        if lacks_hardware_identifier(candidate) and db.query(AssetNetworkAssignment.id).filter(
            AssetNetworkAssignment.dhcp_lease_id == row.id,
            AssetNetworkAssignment.status == "confirmed",
            AssetNetworkAssignment.asset_id.isnot(None),
        ).first():
            raise ValueError("This discovery is already associated with an asset.")
    elif kind == "traffic":
        observation = candidate.get("traffic_observation") or {}
        row = db.query(TrafficDiscoveryObservation).filter(
            TrafficDiscoveryObservation.source_id == observation.get("source_id"),
            TrafficDiscoveryObservation.exporter_identity == observation.get("exporter_identity"),
            TrafficDiscoveryObservation.endpoint_ip == observation.get("endpoint_ip"),
            TrafficDiscoveryObservation.endpoint_role == observation.get("endpoint_role"),
        ).order_by(TrafficDiscoveryObservation.last_seen_at.desc()).first()
        if not row:
            raise ValueError("The Network Traffic observation is no longer available for adoption; it remains review-only.")
        if row.classification != "internal" or not str(row.endpoint_role).startswith("original"):
            raise ValueError("This observation is ambiguous or translated and requires review.")
        identifier_reported, current_address = None, row.endpoint_ip
    else:
        raise ValueError("This discovery source cannot be adopted.")
    if identifier_reported and lacks_hardware_identifier(candidate):
        raise ValueError("A hardware identifier has just been reported for this discovery. Review it again.")
    if kind in {"dns", "dhcp"} and _candidate_mac(candidate):
        reported_mac = (row.normalised_mac or row.mac_address) if kind == "dns" else row.mac_address
        if reported_mac and _candidate_mac({"kind": kind, "mac_addresses": [reported_mac]}) != _candidate_mac(candidate):
            raise ValueError(REVIEW_OUT_OF_DATE)
    if candidate.get("ip_addresses") and _clean_ip(current_address) != _clean_ip(candidate["ip_addresses"][0]):
        raise ValueError(REVIEW_OUT_OF_DATE)


def _past_lease_link(user, asset_id: int, address: str, family: int, lease: DHCPLeaseHistory, now: datetime) -> AssetNetworkAssignment:
    """Remember which asset a lease was adopted into, without a current assignment.

    The interval is empty, so it never claims the address or past traffic.
    """
    return AssetNetworkAssignment(
        asset_id=asset_id, address=address, address_family=family, dhcp_lease_id=lease.id,
        started_at=now, ended_at=now, provenance="discovered_device_adoption",
        status="confirmed", confirmed_by=user.id, confirmed_at=now,
    )


def adopt_discovered_device(db: Session, user, candidate: dict, *, asset_id: int | None = None, new_name: str | None = None, category: str | None = None, confirm_missing_identifier: bool = False, reviewed_match: str | None = None) -> HardwareAsset:
    """Adopt one reviewed candidate. ``reviewed_match`` is the ``managed_ip_match`` key the administrator saw."""
    if not user or user.role != "admin":
        raise PermissionError("Administrator access is required.")
    if not candidate or candidate.get("review_state") == "dismissed":
        raise ValueError("This discovery is not available for adoption.")
    if candidate.get("kind") == "scan":
        raise ValueError(SCAN_REVIEW_ONLY)
    if candidate.get("asset_id"):
        raise ValueError("This discovery is already associated with an asset.")
    unidentified = lacks_hardware_identifier(candidate)
    if unidentified and confirm_missing_identifier is not True:
        raise ValueError(MISSING_IDENTIFIER_REQUIRED)
    lock_keys = [_discovery_lock_key(str(candidate.get("id") or ""))]
    lock_macs: list[str] = []
    address_keys: list[int] = []
    evidence_values = []
    if candidate.get("mac_addresses"):
        evidence_values.append(("mac", candidate["mac_addresses"][0], "discovery", "dns" if candidate["kind"] == "dns" else "dhcp"))
    if candidate.get("dhcp_client_ids"):
        evidence_values.append(("dhcp_client_id", candidate["dhcp_client_ids"][0], "dhcp", candidate.get("dhcp_identity_scope")))
    if candidate.get("kind") != "traffic" and candidate.get("name") and candidate["name"] != "Unidentified device" and not (unidentified and candidate["name"] in candidate["ip_addresses"]):
        evidence_values.append(("hostname", candidate["name"], "dns" if candidate["kind"] == "dns" else "dhcp", None))
    # An administrator-managed static IP/VLAN Manager record for the candidate's
    # MAC is explicit current intent, outranking DHCP-derived network state.
    match = managed_ip_match(db, candidate)
    candidate_mac = _candidate_mac(candidate)
    managed_static = match["record"] if candidate_mac and managed_static_record_mac(match["record"]) == candidate_mac else None
    if managed_static and managed_static.name and managed_static.name.strip():
        evidence_values.append(("hostname", managed_static.name.strip(), MANAGED_HOSTNAME_SOURCE, None))
    for evidence_type, value, source, scope in evidence_values:
        normalised = _normalise_evidence(evidence_type, value)
        lock_keys.append(_discovery_lock_key(f"evidence:{evidence_type}:{normalised}:{source}:{scope or '<null>'}"))
        if evidence_type == "mac":
            # Serialises every confirmation of this MAC, whatever its source.
            lock_macs.append(normalised)
    if match["listed_mac"]:
        # Ownership of the record's MAC can decide the link, so it must hold still too.
        lock_macs.append(match["listed_mac"])
    if candidate.get("ip_addresses"):
        normalised, family = _normalise_ip(candidate["ip_addresses"][0])
        if match["record"] or unidentified:
            address_keys.append(_assignment_lock_key(normalised, family, match["vlan_id"], None, None))
            # DHCP reconciliation serialises on this key for the same address.
            address_keys.append(dhcp_address_lock_key(normalised, family))
    if candidate.get("kind") == "traffic" and candidate.get("traffic_observation"):
        observation = candidate["traffic_observation"]
        lock_keys.append(_discovery_lock_key(
            f"traffic:{observation.get('source_id')}:{observation.get('exporter_identity')}:{observation.get('endpoint_ip')}:{observation.get('endpoint_role')}"
        ))
    # Adoption-only discovery keys first, then the shared MAC, asset and
    # address tiers in the global order used by DHCP reconciliation and repair.
    _lock_adoption_keys(db, lock_keys)
    lock_identity_scope(db, macs=lock_macs, asset_ids=[asset_id] if asset_id else [], assignment_keys=address_keys)
    _revalidate_source_candidate(db, candidate)
    # Decide again now that nothing can change it, and refuse any other answer
    # than the one reviewed (and used above to choose the evidence and locks).
    locked_match = managed_ip_match(db, candidate, lock=True)
    if locked_match["key"] != match["key"] or reviewed_match not in (None, locked_match["key"]):
        raise ValueError(REVIEW_OUT_OF_DATE)
    if bool(managed_static) != bool(candidate_mac and managed_static_record_mac(locked_match["record"]) == candidate_mac):
        raise ValueError(REVIEW_OUT_OF_DATE)
    now = datetime.utcnow()
    asset = db.get(HardwareAsset, asset_id) if asset_id else HardwareAsset(
        asset_tag=allocate_asset_tag(db, None),
        name=(new_name or candidate["name"]).strip()[:255],
        category=(category or "").strip()[:120] or None,
        status="In use",
    )
    if asset_id and not asset:
        raise ValueError("Hardware asset not found.")
    if not asset_id:
        db.add(asset)
        db.flush()
    if candidate["kind"] in {"dns", "dhcp"}:
        for evidence_type, value, source, scope in evidence_values:
            _add_evidence(db, user, asset.id, evidence_type, value, source, scope, now)
        if candidate.get("dns_client_id"):
            dns_row = db.get(DNSRecognisedDevice, candidate["dns_client_id"])
            # A lease without identifiers may be tied to a DNS client only by its
            # address. A client that has a MAC keeps its own review.
            if dns_row and not (unidentified and dns_row.normalised_mac):
                dns_row.hardware_asset_id = asset.id
    traffic_observation = candidate.get("traffic_observation") if candidate.get("kind") == "traffic" else None
    if traffic_observation:
        normalised, family = _normalise_ip(traffic_observation["endpoint_ip"])
        source_id = int(traffic_observation["source_id"])
        exporter_identity = str(traffic_observation["exporter_identity"]).strip()[:255]
        conflict = db.query(AssetNetworkAssignment).filter(
            AssetNetworkAssignment.address == normalised,
            AssetNetworkAssignment.address_family == family,
            AssetNetworkAssignment.source_id == source_id,
            AssetNetworkAssignment.exporter_identity == exporter_identity,
            AssetNetworkAssignment.status == "confirmed",
            AssetNetworkAssignment.ended_at.is_(None),
            AssetNetworkAssignment.asset_id != asset.id,
        ).first()
        if conflict:
            raise ValueError("The observed Network Traffic endpoint is already assigned to another asset.")
        db.add(AssetNetworkAssignment(
            asset_id=asset.id, address=normalised, address_family=family,
            source_id=source_id, exporter_identity=exporter_identity,
            started_at=now, provenance="network_traffic_adoption", status="confirmed",
            confirmed_by=user.id, confirmed_at=now,
        ))
    current_dhcp_evidence = True
    if candidate["kind"] == "dhcp":
        lease = db.get(DHCPLeaseHistory, candidate["dhcp_lease_ids"][0]) if candidate.get("dhcp_lease_ids") else None
        current_dhcp_evidence = bool(lease and lease.is_active and (not lease.expires_at or lease.expires_at >= now))
    elif candidate.get("dhcp_lease_ids"):
        current_dhcp_evidence = db.query(DHCPLeaseHistory).filter(
            DHCPLeaseHistory.id.in_(candidate["dhcp_lease_ids"]),
            DHCPLeaseHistory.is_active.is_(True),
        ).filter(
            (DHCPLeaseHistory.expires_at.is_(None)) | (DHCPLeaseHistory.expires_at >= now)
        ).first() is not None
    closed_assignment_ids: list[int] = []
    # With no identifier, the lease itself is the only lasting link to the asset.
    linked_lease = lease if candidate["kind"] == "dhcp" and unidentified else None
    vlan = db.get(VLAN, match["vlan_id"]) if match["vlan_id"] is not None else None
    for address in candidate["ip_addresses"][:1] if not traffic_observation else []:
        normalised, family = _normalise_ip(address)
        if candidate.get("dhcp_lease_ids") and not current_dhcp_evidence and managed_static is None:
            # Preserve the lease history without promoting expired/inactive
            # DHCP evidence into a current asset assignment. A managed static
            # record is not DHCP evidence, so stale leases never suppress it.
            if linked_lease:
                db.add(_past_lease_link(user, asset.id, normalised, family, linked_lease, now))
            continue
        ip_row = locked_match["record"]
        if not ip_row and not linked_lease:
            continue
        existing = db.query(AssetNetworkAssignment).filter(AssetNetworkAssignment.asset_id == asset.id, AssetNetworkAssignment.address == normalised, AssetNetworkAssignment.status == "confirmed", AssetNetworkAssignment.ended_at.is_(None), _in_network(match["vlan_id"])).first()
        if not existing:
            conflict = db.query(AssetNetworkAssignment).filter(AssetNetworkAssignment.address == normalised, AssetNetworkAssignment.address_family == family, AssetNetworkAssignment.status == "confirmed", AssetNetworkAssignment.ended_at.is_(None), AssetNetworkAssignment.asset_id != asset.id, _in_network(match["vlan_id"])).first()
            if conflict:
                if candidate.get("mac_addresses"):
                    # IP ownership is temporal. A verified new MAC may be adopted
                    # while the previous open assignment remains intact; current
                    # address reassignment is a separate reviewed action.
                    continue
                raise ValueError("The observed address is already assigned to another asset.")
            provenance = MANAGED_STATIC_PROVENANCE if managed_static else ADOPTION_PROVENANCE
            db.add(AssetNetworkAssignment(asset_id=asset.id, address=normalised, address_family=family, vlan_id=vlan.id if vlan else None, network_cidr=vlan.subnet_cidr if vlan else None, ip_address_id=ip_row.id if ip_row else None, dhcp_lease_id=linked_lease.id if linked_lease else None, started_at=now, provenance=provenance, status="confirmed", confirmed_by=user.id, confirmed_at=now))
        elif linked_lease:
            # Leave the asset's own assignment alone: it may be a static one.
            db.add(_past_lease_link(user, asset.id, normalised, family, linked_lease, now))
        if managed_static:
            # The asset now holds its managed static address: earlier DHCP
            # addresses of the same MAC stop being current but stay as history.
            # Serialise with concurrent DHCP reconciliation of this asset. An
            # existing asset is already locked above, in order; a new asset is
            # invisible to other transactions until commit, so nothing waits on it.
            _lock_asset_dhcp(db, asset.id)
            superseded = superseded_dhcp_assignments(
                db, asset.id, keep_address=normalised, family=family,
                macs=candidate.get("mac_addresses") or [], lease_ids=candidate.get("dhcp_lease_ids") or [],
            )
            for row in superseded:
                row.ended_at = max(row.started_at, now)
            closed_assignment_ids = [row.id for row in superseded]
    metadata = {"asset_id": asset.id, "managed_static_ip_address_id": managed_static.id, "closed_assignment_ids": closed_assignment_ids} if managed_static else None
    detail = "Adopted a reviewed discovery into Asset Manager"
    if unidentified:
        detail += " after confirming that no MAC address or DHCP client identifier was reported"
        metadata = {
            "asset_id": asset.id,
            "asset_action": "linked" if asset_id else "created",
            "override": "missing_hardware_identifier",
            "missing_identifiers": ["mac", "dhcp_client_id"],
            "source_kind": candidate["kind"],
            "sources": candidate.get("sources") or [],
            "provider": candidate.get("provider_name"),
            "observed_name": candidate["name"],
            "ip_addresses": candidate["ip_addresses"],
            "network_context": candidate.get("vlan_context") or [],
            "first_seen_at": candidate.get("first_seen_at"),
            "last_seen_at": candidate.get("last_seen_at"),
        }
    if match["listed_mac"]:
        detail += (
            "; the managed IP record lists another MAC address confirmed for the same asset" if match["same_asset_id"]
            else "; the managed IP record was not linked because it lists a different MAC address"
        )
        metadata = {**(metadata or {"asset_id": asset.id}), "ip_address_id": match["listed_record"].id, "managed_ip_match": "same_asset_interfaces" if match["same_asset_id"] else "mac_mismatch"}
    audit = write_audit(
        db,
        user,
        "adopt",
        "discovered_device",
        candidate["id"],
        detail=detail,
        metadata=metadata,
        force=True,
        commit=False,
    )
    if audit is None:
        db.rollback()
        raise RuntimeError("The adoption could not be audited.")
    db.commit()
    db.refresh(asset)
    return asset
