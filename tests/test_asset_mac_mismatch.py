"""A managed IP record that lists another device's MAC address is never linked by mistake."""
from datetime import datetime, timedelta

import pytest

from app.models.models import (
    AssetIdentityEvidence, AssetNetworkAssignment, AuditLog, DHCPLeaseHistory, DHCPRange, DNSRecognisedDevice,
    HardwareAsset, IPAddress, RemoteManagerSetting, User,
)
from app.services.asset_discovery import REVIEW_OUT_OF_DATE, adopt_discovered_device, get_discovered_device, managed_ip_match
from app.services.asset_identity import revoke_identity_evidence
from app.services.data_integrity_checks import _check_assignment_record_mismatch
from app.services.dns_clients import _suggest_managed_record, client_status
from tests.test_asset_discovery import _client, _post
from tests.test_asset_vlan_matching import ADDRESS, LAB, MAC, OFFICE, _adopt, _lease, _links, _network, _row

LISTED = "02:00:00:00:00:aa"
REVIEW = "/infrastructure/asset-manager/discovered/review"
CONFIRMED_AT = datetime(2026, 6, 1)


def _record(**values):
    return {"vlan_id": OFFICE, "assignment_type": "Static", "mac_address": LISTED, "name": "old-printer", **values}


def _asset(db, name, *macs, **evidence):
    asset = HardwareAsset(name=name, status="In use")
    db.add(asset)
    db.flush()
    for mac in macs:
        db.add(AssetIdentityEvidence(**{
            "asset_id": asset.id, "evidence_type": "mac", "normalised_value": mac, "source": "discovery", "source_scope": "dhcp",
            "status": "confirmed", "confirmed_by": 1, "confirmed_at": CONFIRMED_AT, **evidence,
        }))
    db.commit()
    return asset


def _records(db):
    db.expire_all()
    return [tuple(row) for row in db.query(*IPAddress.__table__.columns).order_by(IPAddress.id)]


def _states(db, key="dhcp:1"):
    """The answers of the discovery list and of the review page."""
    return _row(db, key)["managed_state"], managed_ip_match(db, get_discovered_device(db, key))["state"]


def _findings(db):
    return _check_assignment_record_mismatch(db, datetime.utcnow(), 100, None).detections


@pytest.mark.parametrize("kind", ["Static", "Dynamic"])
@pytest.mark.parametrize("ranges", [[], [OFFICE]])
def test_a_record_listing_another_mac_is_not_linked(kind, ranges):
    db = _network([_record(assignment_type=kind)], ranges)
    before = _records(db)
    assert _states(db) == ("mac_mismatch", "mac_mismatch")
    review = managed_ip_match(db, get_discovered_device(db, "dhcp:1"))
    assert (review["record"], review["observed_mac"], review["listed_mac"]) == (None, MAC, LISTED)
    asset = _adopt(db, new_name="New device", reviewed_match=review["key"])
    assert _links(db, asset) == []
    assert [row.normalised_value for row in db.query(AssetIdentityEvidence).filter_by(asset_id=asset.id, evidence_type="mac")] == [MAC]
    assert _records(db) == before and _findings(db) == []
    audit = db.query(AuditLog).filter_by(action="adopt").one()
    assert "not linked because it lists a different MAC address" in audit.detail


@pytest.mark.parametrize("kind", ["Static", "Dynamic"])
def test_choosing_the_asset_that_owns_the_listed_mac_is_not_enough(kind):
    db = _network([_record(assignment_type=kind)], [OFFICE])
    server = _asset(db, "Server", LISTED)
    assert _states(db) == ("mac_mismatch", "mac_mismatch")
    assert _adopt(db, asset_id=server.id).id == server.id
    assert _links(db, server) == []


@pytest.mark.parametrize("kind", ["Static", "Dynamic"])
def test_two_interfaces_already_confirmed_for_one_asset_are_linked(kind):
    db = _network([_record(assignment_type=kind)], [OFFICE])
    server = _asset(db, "Server", MAC, LISTED)
    before = _records(db)
    assert _states(db) == ("matched", "matched")
    review = managed_ip_match(db, get_discovered_device(db, "dhcp:1"))
    assert (review["same_asset_id"], review["same_asset_name"], review["listed_mac"]) == (server.id, "Server", LISTED)
    for values in ({"new_name": "Second asset"}, {"asset_id": _asset(db, "Unrelated").id}):
        with pytest.raises(ValueError, match="already confirmed for another asset"):
            _adopt(db, **values)
        db.rollback()
    _adopt(db, asset_id=server.id, reviewed_match=review["key"])
    assert _links(db, server) == [(1, "Office")]
    assert _records(db) == before and _findings(db) == []


@pytest.mark.parametrize("case", [
    "listed_mac_on_another_asset", "listed_mac_on_both", "listed_mac_revoked", "observed_mac_revoked", "revoked_after_confirmation",
    "pending", "conflict", "not_by_an_administrator", "dhcp_client_id_elsewhere",
])
def test_unreliable_evidence_never_makes_two_macs_one_asset(case):
    db = _network([_record()], [OFFICE], provider_lease_id="client-1")
    server = _asset(db, "Server", MAC)
    other = _asset(db, "Other")
    extra = {"confirmed_by": 1, "confirmed_at": CONFIRMED_AT, "status": "confirmed"}
    if case == "listed_mac_on_another_asset":
        _evidence(db, other, LISTED, **extra)
    elif case == "listed_mac_on_both":
        _evidence(db, server, LISTED, **extra)
        _evidence(db, other, LISTED, **extra)
    elif case == "listed_mac_revoked":
        _evidence(db, server, LISTED, **{**extra, "status": "revoked", "revoked_at": datetime.utcnow()})
    elif case == "observed_mac_revoked":
        _evidence(db, server, LISTED, **extra)
        revoke_identity_evidence(db, db.get(User, 1), db.query(AssetIdentityEvidence).filter_by(normalised_value=MAC).one().id)
    elif case == "revoked_after_confirmation":
        _evidence(db, server, LISTED, **extra)
        _evidence(db, server, LISTED, **{**extra, "source": "manual", "status": "revoked", "revoked_at": CONFIRMED_AT + timedelta(days=1)})
    elif case in {"pending", "conflict"}:
        _evidence(db, server, LISTED, **{**extra, "status": case})
    elif case == "not_by_an_administrator":
        _evidence(db, server, LISTED, **{**extra, "confirmed_by": None})
    else:
        _evidence(db, server, LISTED, **extra)
        _evidence(db, other, "client-1", evidence_type="dhcp_client_id", **extra)
    assert _states(db) == ("mac_mismatch", "mac_mismatch")


def _evidence(db, asset, value, **values):
    db.add(AssetIdentityEvidence(**{"asset_id": asset.id, "evidence_type": "mac", "normalised_value": value, "source": "discovery", **values}))
    db.commit()


def test_confirming_again_after_a_revocation_counts():
    db = _network([_record()], [OFFICE])
    server = _asset(db, "Server", MAC, LISTED)
    _evidence(db, server, LISTED, source="manual", status="revoked", confirmed_by=1, confirmed_at=CONFIRMED_AT, revoked_at=CONFIRMED_AT - timedelta(days=1))
    assert _states(db) == ("matched", "matched")


@pytest.mark.parametrize("ranges, state", [([LAB], "vlan_conflict"), ([OFFICE, LAB], "ambiguous")])
def test_two_interfaces_never_override_a_contradictory_vlan(ranges, state):
    db = _network([_record()], ranges)
    server = _asset(db, "Server", MAC, LISTED)
    assert _states(db) == (state, state)
    assert _links(db, _adopt(db, asset_id=server.id)) == []


def test_several_records_stay_ambiguous_instead_of_choosing_by_elimination():
    db = _network([_record(), {"vlan_id": LAB}], [])
    assert _states(db) == ("ambiguous", "ambiguous")


@pytest.mark.parametrize("listed", ["02-00-00-00-00-05", "0200.0000.0005", "020000000005", "02:00:00:00:00:05", None, "", "unknown"])
@pytest.mark.parametrize("kind", ["Static", "Dynamic"])
def test_same_mac_in_any_format_and_records_without_a_readable_mac_still_link(listed, kind):
    db = _network([_record(mac_address=listed, assignment_type=kind)], [OFFICE])
    assert _states(db) == ("matched", "matched")
    assert _links(db, _adopt(db)) == [(1, "Office")]


@pytest.mark.parametrize("observed, listed", [("02-00-00-00-00-05", LISTED.upper()), ("0200.0000.0005", "0200-0000-00AA")])
def test_different_macs_are_found_in_any_format(observed, listed):
    db = _network([_record(mac_address=listed)], [OFFICE], mac=observed)
    assert _states(db) == ("mac_mismatch", "mac_mismatch")
    assert _links(db, _adopt(db)) == []


def test_a_device_without_a_mac_keeps_the_existing_behaviour():
    db = _network([_record()], [OFFICE], mac=None)
    assert _states(db) == ("matched", "matched")
    assert _links(db, _adopt(db, confirm_missing_identifier=True)) == [(1, "Office")]


@pytest.mark.parametrize("first", ["previous", "new"])
def test_address_reuse_links_only_the_device_that_the_record_lists(first):
    db = _network([_record()], [OFFICE], is_active=first == "new")
    _lease(db, id=2, mac=LISTED, hostname="old-printer", dhcp_range_id=1)
    db.commit()
    keys = {"new": "dhcp:1", "previous": "dhcp:2"}
    assets = {name: _adopt(db, keys[name], new_name=name) for name in (["previous", "new"] if first == "previous" else ["new", "previous"])}
    assert _links(db, assets["previous"]) == [(1, "Office")] and _links(db, assets["new"]) == []
    assert _findings(db) == []


@pytest.mark.parametrize("ranges", [[], [OFFICE]])
def test_pihole_still_moves_a_dynamic_record_and_keeps_its_own_client_links(ranges):
    db = _network([_record(assignment_type="Dynamic")], ranges)
    asset = _adopt(db, new_name="New device")
    for key in ("dns_vlan_integration_enabled", "dns_match_suggestions_enabled", "dns_auto_link_exact_mac", "dns_auto_update_dynamic_ip"):
        db.add(RemoteManagerSetting(key=key, value="1"))
    now = datetime.utcnow()
    client = DNSRecognisedDevice(id=1, provider_id=1, logical_provider_key="synthetic", identity_type="mac", identity_value=LISTED, hostname="old-printer", current_ip="192.0.2.60", mac_address=LISTED, normalised_mac=LISTED, first_seen_at=now, last_seen_at=now)
    db.add(client)
    db.commit()
    _suggest_managed_record(db, client)
    db.commit()
    assert client.linked_ip_record_id == 1 and client_status(client) != "Conflict"
    assert db.get(IPAddress, 1).address == "192.0.2.60"
    assert _links(db, asset) == [] and _findings(db) == []


def test_dns_discoveries_follow_the_same_rule():
    db = _network([_record()], [], is_active=False)
    now = datetime.utcnow()
    db.add(DNSRecognisedDevice(id=1, provider_id=1, logical_provider_key="synthetic", identity_type="mac", identity_value=MAC, hostname="lab-box", current_ip=ADDRESS, mac_address=MAC, normalised_mac=MAC, first_seen_at=now, last_seen_at=now))
    db.commit()
    assert _states(db, "dns:1") == ("mac_mismatch", "mac_mismatch")
    asset = _adopt(db, "dns:1")
    assert _links(db, asset) == [] and db.get(DNSRecognisedDevice, 1).hardware_asset_id == asset.id


# ------------------------------------------------------------- pages and concurrency


def test_pages_show_both_mac_addresses_and_why(monkeypatch):
    db = _network([_record()], [OFFICE])
    client = _client(db, "admin", monkeypatch)
    page = client.get(REVIEW, params={"candidate_id": "dhcp:1"})
    assert "data-mac-mismatch" in page.text and "data-same-asset" not in page.text
    assert MAC in page.text and LISTED in page.text and "no managed IP will be linked" in page.text
    assert "Managed IP lists another MAC address" in client.get("/infrastructure/asset-manager/discovered").text
    assert _post(client, page.text, "dhcp:1", new_name="New device").status_code == 303
    assert db.query(AssetNetworkAssignment).filter(AssetNetworkAssignment.ip_address_id.isnot(None)).count() == 0


def test_review_page_explains_two_interfaces_and_selects_their_asset(monkeypatch):
    db = _network([_record()], [OFFICE])
    server = _asset(db, "Server", MAC, LISTED)
    page = _client(db, "admin", monkeypatch).get(REVIEW, params={"candidate_id": "dhcp:1"})
    assert "data-same-asset" in page.text and "two network interfaces of one asset" in page.text
    assert MAC in page.text and LISTED in page.text
    assert f'<option value="{server.id}" selected>' in page.text


@pytest.mark.parametrize("allowed", [True, False])
def test_the_managed_mac_needs_vlan_ip_manager_access(monkeypatch, allowed):
    db = _network([_record()], [OFFICE])
    client = _client(db, "viewer", monkeypatch)
    monkeypatch.setattr("app.routers.hardware_assets.has_module_access", lambda _db, _user, _module: allowed)
    page = client.get(REVIEW, params={"candidate_id": "dhcp:1"})
    assert "data-mac-mismatch" in page.text
    assert (LISTED in page.text, "/networking/vlan-ip-manager/1" in page.text) == (allowed, allowed)


@pytest.mark.parametrize("change", ["record_mac", "record_mac_now_matches", "observed_mac", "confirmed", "revoked", "moved_to_another_asset"])
def test_a_mac_change_after_review_stops_the_adoption(change, monkeypatch):
    db = _network([_record(mac_address=None) if change == "record_mac" else _record()], [OFFICE])
    server = _asset(db, "Server", MAC, *([LISTED] if change in {"revoked", "moved_to_another_asset"} else []))
    client = _client(db, "admin", monkeypatch)
    page = client.get(REVIEW, params={"candidate_id": "dhcp:1"})
    if change == "record_mac":
        db.get(IPAddress, 1).mac_address = LISTED
    elif change == "record_mac_now_matches":
        db.get(IPAddress, 1).mac_address = MAC
    elif change == "observed_mac":
        db.get(DHCPLeaseHistory, 1).mac_address = "02:00:00:00:00:77"
    elif change == "confirmed":
        _evidence(db, server, LISTED, status="confirmed", confirmed_by=1, confirmed_at=CONFIRMED_AT)
    elif change == "revoked":
        revoke_identity_evidence(db, db.get(User, 1), db.query(AssetIdentityEvidence).filter_by(normalised_value=LISTED).one().id)
    else:
        db.query(AssetIdentityEvidence).filter_by(normalised_value=LISTED).one().asset_id = _asset(db, "Other").id
    db.commit()
    evidence = db.query(AssetIdentityEvidence).count()
    refused = _post(client, page.text, "dhcp:1", asset_id=server.id)
    assert refused.status_code == 409 and REVIEW_OUT_OF_DATE in refused.text
    assert db.query(AssetNetworkAssignment).count() == 0 and db.query(AssetIdentityEvidence).count() == evidence
    assert _post(client, refused.text, "dhcp:1", asset_id=server.id).status_code == 303
    expected = [(1, "Office")] if change in {"record_mac_now_matches", "confirmed"} else []
    assert _links(db, server) == expected


def test_a_mac_reported_after_the_candidate_was_read_is_refused():
    db = _network([_record()], [OFFICE])
    candidate = get_discovered_device(db, "dhcp:1")
    db.get(DHCPLeaseHistory, 1).mac_address = LISTED
    db.commit()
    with pytest.raises(ValueError, match="changed after this page was opened"):
        adopt_discovered_device(db, db.get(User, 1), candidate)


# ------------------------------------------------------------- Data Integrity


def _existing_link(db, asset, **values):
    row = AssetNetworkAssignment(**{"asset_id": asset.id, "address": ADDRESS, "address_family": 4, "vlan_id": OFFICE, "ip_address_id": 1, "started_at": CONFIRMED_AT, "provenance": "discovered_device_adoption", "status": "confirmed", **values})
    db.add(row)
    db.commit()
    return row


@pytest.mark.parametrize("kind", ["Static", "Dynamic"])
@pytest.mark.parametrize("case, found", [
    ("unconfirmed_mac", "isn't confirmed for this asset"), ("owned_elsewhere", "confirmed for another asset"), ("no_mac_but_owned_elsewhere", "confirmed for another asset"),
    ("moved", "has moved to 192.0.2.60"), ("same_mac_moved", "has moved to 192.0.2.60"),
    ("same_mac", None), ("second_interface", None), ("record_without_mac", None), ("asset_without_mac", None), ("closed", None), ("old_leases_only", None),
])
def test_data_integrity_reports_possible_mac_mismatches_and_changes_nothing(kind, case, found):
    listed = {"same_mac": MAC, "same_mac_moved": "02-00-00-00-00-05", "old_leases_only": MAC, "record_without_mac": None}.get(case, LISTED)
    db = _network([_record(mac_address=listed, assignment_type=kind, address="192.0.2.60" if "moved" in case else ADDRESS)], [OFFICE], is_active=False, mac=LISTED)
    macs = [] if case in {"asset_without_mac", "no_mac_but_owned_elsewhere"} else [MAC, LISTED] if case == "second_interface" else [MAC]
    asset = _asset(db, "Linked", *macs)
    if case.endswith("owned_elsewhere"):
        _asset(db, "Rightful owner", LISTED)
    row = _existing_link(db, asset, ended_at=datetime(2026, 7, 1) if case == "closed" else None)

    def snapshot():
        db.expire_all()
        return [[tuple(item) for item in db.query(*model.__table__.columns).order_by(model.id)] for model in (IPAddress, AssetNetworkAssignment, AssetIdentityEvidence, HardwareAsset, DHCPLeaseHistory, DHCPRange)]

    before = snapshot()
    detections = _findings(db)
    assert not db.new and not db.dirty and not db.deleted
    assert snapshot() == before
    if found is None:
        assert detections == []
        return
    [detection] = detections
    assert found in detection.evidence["reason"] and detection.subject == str(row.id)
    assert detection.repairable is False and detection.definition.actions == ()
    assert detection.evidence["managed_record"]["assignment_type"] == kind
    owners = [item["asset_name"] for item in detection.evidence["managed_mac_owners"]]
    assert owners == (["Rightful owner"] if case.endswith("owned_elsewhere") else [])
    assert detection.evidence["asset_confirmed_macs"] == (", ".join(macs) or None)
