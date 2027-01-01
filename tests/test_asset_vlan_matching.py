"""Asset Manager matches a discovery to a managed IP by address and VLAN."""
from datetime import datetime

import pytest

from app.models.models import (
    AssetIdentityEvidence, AssetNetworkAssignment, DHCPLeaseHistory, DHCPRange, DNSRecognisedDevice,
    HardwareAsset, IPAddress, User, VLAN,
)
from app.services.asset_discovery import (
    REVIEW_OUT_OF_DATE, adopt_discovered_device, compose_discovered_devices, get_discovered_device, managed_ip_match,
)
from app.services.asset_identity import reconcile_dhcp_assignment
from tests.test_asset_discovery import _client, _post, database

ADDRESS, MAC = "192.0.2.5", "02:00:00:00:00:05"
OFFICE, LAB, GUEST = 1, 2, 3
NAMES = {OFFICE: "Office", LAB: "Lab", GUEST: "Guest", None: None}


def _network(records=(), ranges=(), *, address=ADDRESS, mac=MAC, **lease):
    """Managed records and DHCP ranges by VLAN. The lease uses the first range."""
    db = database()
    db.add_all([
        User(id=1, email="admin@example.invalid", role="admin", is_active=True),
        VLAN(id=OFFICE, name="Office", subnet_cidr="192.0.2.0/24"), VLAN(id=LAB, name="Lab", subnet_cidr="192.0.2.0/24"),
        VLAN(id=GUEST, name="Guest", subnet_cidr="192.0.2.0/24"),
    ])
    for index, vlan_id in enumerate(ranges, 1):
        db.add(DHCPRange(id=index, name=f"Range {index}", vlan_id=vlan_id, start_address="192.0.2.1", end_address="192.0.2.99", is_enabled=True))
    for index, record in enumerate(records, 1):
        values = record if isinstance(record, dict) else {"vlan_id": record}
        db.add(IPAddress(**{"id": index, "address": address, "assignment_type": "Dynamic", **values}))
    _lease(db, id=1, **{"address": address, "mac": mac, "dhcp_range_id": 1 if ranges else None, **lease})
    db.commit()
    return db


def _lease(db, *, address=ADDRESS, mac=MAC, **values):
    now = datetime.utcnow()
    row = DHCPLeaseHistory(**{
        "provider_id": 1, "ip_address": address, "mac_address": mac, "hostname": "lab-box", "lease_started_at": now,
        "first_seen_at": now, "last_seen_at": now, "is_active": True, **values,
    })
    db.add(row)
    return row


def _row(db, key="dhcp:1"):
    return next(row for row in compose_discovered_devices(db)["rows"] if row["id"] == key)


def _adopt(db, key="dhcp:1", **values):
    return adopt_discovered_device(db, db.get(User, 1), get_discovered_device(db, key), **values)


def _links(db, asset):
    return [(row.ip_address_id, NAMES[row.vlan_id]) for row in db.query(AssetNetworkAssignment).filter_by(asset_id=asset.id, ended_at=None)]


@pytest.mark.parametrize("records, ranges, state, shown, linked", [
    pytest.param([OFFICE, LAB], [LAB], "matched", ["Lab"], [(2, "Lab")], id="two-records-lease-in-lab"),
    pytest.param([OFFICE, LAB], [], "ambiguous", [], [], id="two-records-vlan-unknown"),
    pytest.param([LAB], [LAB], "matched", ["Lab"], [(1, "Lab")], id="one-record-same-vlan"),
    pytest.param([OFFICE], [], "matched", ["Office"], [(1, "Office")], id="one-record-vlan-unknown"),
    pytest.param([None], [LAB], "matched", [], [(1, None)], id="one-record-without-vlan"),
    pytest.param([OFFICE], [LAB], "vlan_conflict", [], [], id="one-record-in-another-vlan"),
])
@pytest.mark.parametrize("reverse", [False, True])
def test_six_matching_scenarios_agree_in_list_review_and_adoption(records, ranges, state, shown, linked, reverse):
    # Creating the records in the opposite order must not change the answer.
    rows = [{"id": index, "vlan_id": vlan_id} for index, vlan_id in enumerate(records, 1)]
    if reverse:
        rows = [{**row, "id": len(rows) + 1 - row["id"]} for row in rows]
        linked = [(len(rows) + 1 - record_id, name) for record_id, name in linked]
    db = _network(rows, ranges)
    before = [(row.id, row.vlan_id, row.address, row.name, row.mac_address, row.updated_at) for row in db.query(IPAddress).order_by(IPAddress.id)]
    listed = _row(db)
    assert (listed["managed_state"], listed["vlan_context"]) == (state, shown)
    review = managed_ip_match(db, get_discovered_device(db, "dhcp:1"))
    assert review["state"] == state
    assert (review["record"].id if review["record"] else None) == (linked[0][0] if linked else None)
    asset = _adopt(db, new_name="lab-box", reviewed_match=review["key"])
    assert _links(db, asset) == linked
    assert before == [(row.id, row.vlan_id, row.address, row.name, row.mac_address, row.updated_at) for row in db.query(IPAddress).order_by(IPAddress.id)]


def test_a_record_in_the_lease_vlan_beats_one_without_a_vlan():
    db = _network([None, LAB], [LAB])
    assert _links(db, _adopt(db)) == [(2, "Lab")]


@pytest.mark.parametrize("records, state", [
    ([OFFICE, LAB], "ambiguous"), ([OFFICE], "ambiguous"), ([LAB], "ambiguous"), ([None], "ambiguous"), ([GUEST], "vlan_conflict"), ([], "none"),
])
@pytest.mark.parametrize("lease_range", [1, 2, None])
def test_overlapping_dhcp_ranges_of_different_vlans_never_link_an_only_record(records, state, lease_range):
    # The lease names whichever range was found first, or none at all.
    db = _network(records, [LAB, OFFICE], dhcp_range_id=lease_range)
    review = managed_ip_match(db, get_discovered_device(db, "dhcp:1"))
    assert (_row(db)["managed_state"], review["state"], review["dhcp_vlans"]) == (state, state, ["Lab", "Office"])
    assert get_discovered_device(db, "dhcp:1")["vlan_context"] == []
    assert _links(db, _adopt(db, reviewed_match=review["key"])) == []


def test_overlapping_ranges_keep_static_mac_authority_and_same_vlan_ranges():
    static = {"vlan_id": OFFICE, "assignment_type": "Static", "mac_address": MAC}
    db = _network([static], [LAB, OFFICE])
    assert _links(db, _adopt(db)) == [(1, "Office")]
    # Two ranges of one VLAN agree, and a range without a VLAN names no other one.
    db = _network([LAB], [LAB, LAB])
    assert _links(db, _adopt(db)) == [(1, "Lab")]
    assert _row(_network([OFFICE], [LAB, None]))["managed_state"] == "matched"


def test_a_disabled_or_moved_range_is_not_trusted_over_the_current_one():
    db = _network([OFFICE, LAB], [LAB])
    db.get(DHCPRange, 1).end_address = "192.0.2.4"
    db.commit()
    assert _row(db)["managed_state"] == "ambiguous"
    db.get(DHCPRange, 1).end_address = "192.0.2.99"
    db.add(DHCPRange(id=2, name="Disabled", vlan_id=OFFICE, start_address="192.0.2.1", end_address="192.0.2.99", is_enabled=False))
    db.commit()
    assert _row(db)["managed_state"] == "matched"


def test_static_record_with_the_device_mac_stays_authoritative():
    static = {"vlan_id": LAB, "assignment_type": "Static", "mac_address": MAC, "name": "managed-name"}
    db = _network([OFFICE, static], [])
    asset = _adopt(db)
    assert _links(db, asset) == [(2, "Lab")]
    assert db.query(AssetNetworkAssignment).filter_by(asset_id=asset.id).one().provenance == "managed_static_adoption"
    # A VLAN that DHCP contradicts is left for review, even for a static record.
    db = _network([static], [OFFICE])
    assert _links(db, _adopt(db)) == []


def test_the_same_address_in_another_vlan_does_not_block_this_one():
    db = _network([OFFICE, LAB], [LAB])
    office = HardwareAsset(name="Office printer", status="In use")
    db.add(office)
    db.flush()
    db.add(AssetNetworkAssignment(asset_id=office.id, address=ADDRESS, address_family=4, vlan_id=OFFICE, ip_address_id=1, started_at=datetime(2026, 1, 1), provenance="manual", status="confirmed"))
    db.commit()
    assert managed_ip_match(db, get_discovered_device(db, "dhcp:1"))["held_by"] is None
    assert _links(db, _adopt(db)) == [(2, "Lab")]
    assert _links(db, office) == [(1, "Office")]


@pytest.mark.parametrize("vlan_id", [LAB, None])
def test_an_address_held_in_the_same_or_an_unknown_network_is_never_taken(vlan_id):
    db = _network([LAB], [LAB])
    holder = HardwareAsset(name="Current holder", status="In use")
    db.add(holder)
    db.flush()
    db.add(AssetNetworkAssignment(asset_id=holder.id, address=ADDRESS, address_family=4, vlan_id=vlan_id, started_at=datetime(2026, 1, 1), provenance="manual", status="confirmed"))
    db.commit()
    assert managed_ip_match(db, get_discovered_device(db, "dhcp:1"))["held_by"] == "Current holder"
    assert _links(db, _adopt(db)) == []
    assert len(_links(db, holder)) == 1


def test_dhcp_address_reuse_follows_the_current_lease():
    db = _network([OFFICE, LAB], [OFFICE, LAB], mac="02:00:00:00:00:09", is_active=False)
    db.query(DHCPRange).filter_by(id=1).update({"is_enabled": False})
    client = DNSRecognisedDevice(id=1, provider_id=1, logical_provider_key="synthetic", identity_type="mac", identity_value=MAC, hostname="lab-box", current_ip=ADDRESS, mac_address=MAC, normalised_mac=MAC, first_seen_at=datetime(2026, 1, 1), last_seen_at=datetime.utcnow())
    db.add(client)
    _lease(db, id=2, dns_client_id=1, dhcp_range_id=1, is_active=False)
    _lease(db, id=3, dns_client_id=1, dhcp_range_id=2)
    db.commit()
    assert _row(db, "dns:1")["vlan_context"] == ["Lab"]
    assert _links(db, _adopt(db, "dns:1")) == [(2, "Lab")]


def test_adopted_mac_stays_adopted_when_its_old_link_is_in_another_vlan():
    db = _network([OFFICE], [LAB])
    asset = HardwareAsset(name="Known device", status="In use")
    db.add(asset)
    db.flush()
    db.add_all([
        AssetIdentityEvidence(asset_id=asset.id, evidence_type="mac", normalised_value=MAC, source="discovery", source_scope="dhcp", status="confirmed"),
        AssetNetworkAssignment(asset_id=asset.id, address=ADDRESS, address_family=4, vlan_id=OFFICE, ip_address_id=1, started_at=datetime(2026, 1, 1), provenance="discovered_device_adoption", status="confirmed"),
    ])
    db.commit()
    row = _row(db)
    assert (row["asset_id"], row["managed_state"]) == (asset.id, "vlan_conflict")
    # DHCP reconciliation keeps the assignment as it was.
    assert reconcile_dhcp_assignment(db, db.get(DHCPLeaseHistory, 1), observed_at=datetime.utcnow()) == "renewed"
    assert _links(db, asset) == [(1, "Office")]


def test_conflicting_mac_evidence_still_refuses_adoption():
    db = _network([OFFICE, LAB], [LAB])
    owner = HardwareAsset(name="MAC owner", status="In use")
    db.add(owner)
    db.flush()
    db.add(AssetIdentityEvidence(asset_id=owner.id, evidence_type="mac", normalised_value=MAC, source="manual", status="confirmed"))
    db.commit()
    with pytest.raises(ValueError, match="already confirmed"):
        _adopt(db, new_name="Second asset")
    db.rollback()
    assert db.query(HardwareAsset).count() == 1 and db.query(AssetNetworkAssignment).count() == 0


@pytest.mark.parametrize("observed, managed", [("2001:DB8:0:0::5", "2001:db8::5"), ("192.0.2.5", "192.0.2.5")])
def test_ipv4_and_ipv6_spellings_match_the_same_record(observed, managed):
    db = _network([{"vlan_id": LAB, "address": managed}], [], address=observed)
    assert _row(db)["vlan_context"] == ["Lab"]
    assert _links(db, _adopt(db)) == [(1, "Lab")]


@pytest.mark.parametrize("records, ranges, kept", [
    ([OFFICE, LAB], [LAB], [(2, "Lab")]), ([OFFICE, LAB], [], [(None, None)]), ([OFFICE], [LAB], [(None, "Lab")]),
])
def test_device_without_an_identifier_can_still_be_created(records, ranges, kept):
    # The lease itself stays linked to the asset; only a managed record is withheld.
    db = _network(records, ranges, mac=None)
    with pytest.raises(ValueError, match="Confirm that you want to continue"):
        _adopt(db)
    db.rollback()
    assert _links(db, _adopt(db, confirm_missing_identifier=True)) == kept


@pytest.mark.parametrize("change", ["record_moved", "record_added", "range_moved", "assigned", "lease_address"])
def test_changes_after_review_are_refused_and_shown_again(change, monkeypatch):
    db = _network([LAB], [LAB] if change == "range_moved" else [])
    client = _client(db, "admin", monkeypatch)
    page = client.get("/infrastructure/asset-manager/discovered/review", params={"candidate_id": "dhcp:1"})
    assert f"{ADDRESS} in Lab" in page.text
    if change == "record_moved":
        db.get(IPAddress, 1).vlan_id = OFFICE
    elif change == "record_added":
        db.add(IPAddress(id=2, address=ADDRESS, vlan_id=OFFICE))
    elif change == "range_moved":
        db.get(DHCPRange, 1).vlan_id = OFFICE
    elif change == "lease_address":
        db.get(DHCPLeaseHistory, 1).ip_address = "192.0.2.6"
    else:
        other = HardwareAsset(name="Another device", status="In use")
        db.add(other)
        db.flush()
        db.add(AssetNetworkAssignment(asset_id=other.id, address=ADDRESS, address_family=4, vlan_id=LAB, started_at=datetime.utcnow(), provenance="manual", status="confirmed"))
    db.commit()
    assets = db.query(HardwareAsset).count()
    refused = _post(client, page.text, "dhcp:1", new_name="lab-box")
    assert refused.status_code == 409 and REVIEW_OUT_OF_DATE in refused.text
    assert db.query(HardwareAsset).count() == assets
    # The refreshed page shows the current answer, which can then be adopted.
    assert _post(client, refused.text, "dhcp:1", new_name="lab-box").status_code == 303


def test_a_form_without_the_reviewed_match_is_refused(monkeypatch):
    db = _network([LAB], [LAB])
    client = _client(db, "admin", monkeypatch)
    page = client.get("/infrastructure/asset-manager/discovered/review", params={"candidate_id": "dhcp:1"})
    assert _post(client, page.text, "dhcp:1", managed_match="").status_code == 409
    assert db.query(HardwareAsset).count() == 0


@pytest.mark.parametrize("records, ranges, text", [
    ([OFFICE, LAB], [], "Ambiguous: Lab, Office"), ([OFFICE], [LAB, OFFICE], "The DHCP ranges of Lab and Office overlap at 192.0.2.5"), ([OFFICE], [LAB], "DHCP places this device in Lab, but 192.0.2.5 is managed in Office"),
])
def test_review_page_explains_why_nothing_will_be_linked(records, ranges, text, monkeypatch):
    db = _network(records, ranges)
    page = _client(db, "viewer", monkeypatch).get("/infrastructure/asset-manager/discovered/review", params={"candidate_id": "dhcp:1"})
    assert text in page.text and "no managed IP will be linked" in page.text
