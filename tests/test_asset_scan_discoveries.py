"""Network Scan results in Asset Manager's Discovered Devices: shown for review, never used as identity."""
# ruff: noqa: F811 - pytest fixtures are imported by name
from datetime import datetime, timedelta
import re

import pytest
from sqlalchemy import event

from app.models.models import (
    AssetIdentityEvidence, AssetNetworkAssignment, DHCPLeaseHistory, DNSProviderConfig, DNSRecognisedDevice, HardwareAsset,
    IPAddress, NetworkScanObservation, RemoteManagerSetting, TrafficDiscoveryObservation, TrafficSource, User, UserModulePermission, VLAN,
)
from app.services import asset_discovery
from app.services.asset_discovery import adopt_discovered_device, compose_discovered_devices, get_discovered_device, managed_ip_match
from tests.test_network_scan import answering, contents, empty_sqlite, factory, lab, run, seed_managed  # noqa: F401 - fixtures

LIST = "/infrastructure/asset-manager/discovered"
REVIEW = f"{LIST}/review"
MAC = "02:00:5e:00:00:31"
ADMIN, EDITOR, VIEWER, ASSETS_ONLY, ASSETS_ONLY_ADMIN = 1, 2, 3, 4, 5


def _now():
    return datetime.utcnow()


def _seen(factory, last_octet, *, vlan_id=1, subnet="192.168.50", days=0, checked=None, **values):
    with factory.begin() as db:
        when = _now() - timedelta(days=days)
        row = NetworkScanObservation(**{
            "vlan_id": vlan_id, "address": f"{subnet}.{last_octet}", "address_number": last_octet, "method": "icmp", "latency_ms": 1.5,
            "first_seen_at": when, "last_seen_at": when, "last_checked_at": _now() - timedelta(days=days if checked is None else checked), **values,
        })
        db.add(row)
        db.flush()
        return f"scan:{row.id}"


def _dns_client(factory, last_octet=31, mac=MAC, name="laptop"):
    with factory.begin() as db:
        if not db.get(DNSProviderConfig, 1):
            db.add(DNSProviderConfig(id=1, name="Synthetic DNS", base_url="http://198.51.100.20"))
            db.flush()
        address = f"192.168.50.{last_octet}"
        row = DNSRecognisedDevice(provider_id=1, logical_provider_key="synthetic", identity_type="mac", identity_value=mac, hostname=name, current_ip=address, mac_address=mac, normalised_mac=mac, first_seen_at=_now(), last_seen_at=_now())
        db.add(row)
        db.flush()
        db.add(DHCPLeaseHistory(provider_id=1, dns_client_id=row.id, ip_address=address, mac_address=mac, hostname=name, lease_started_at=_now(), first_seen_at=_now(), last_seen_at=_now(), is_active=True))
        return f"dns:{row.id}"


def _rows(factory, **values):
    with factory() as db:
        return {row["id"]: row for row in compose_discovered_devices(db, **{"include_scans": True, "page_size": 5000, **values})["rows"]}


@pytest.fixture
def web(lab, monkeypatch):
    from fastapi import FastAPI
    from fastapi.responses import PlainTextResponse
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    import app.main  # noqa: F401 - registers the template globals
    from app.db.session import get_db
    from app.routers import auth, hardware_assets

    with lab.begin() as db:
        for number, role in ((EDITOR, "editor"), (VIEWER, "viewer"), (ASSETS_ONLY, "viewer"), (ASSETS_ONLY_ADMIN, "admin")):
            db.add(User(id=number, email=f"user{number}@example.invalid", role=role, is_active=True))
        db.flush()
        for number in range(1, 6):
            db.add(UserModulePermission(user_id=number, module_key="asset_manager", allowed=True))
            if number < ASSETS_ONLY:
                db.add(UserModulePermission(user_id=number, module_key="vlan_ip_manager", allowed=True))
    application = FastAPI()
    application.add_middleware(SessionMiddleware, secret_key="synthetic-session-key-for-tests-only")
    application.include_router(hardware_assets.router)

    def sessions():
        with lab() as db:
            yield db

    application.dependency_overrides[get_db] = sessions
    application.add_api_route("/static/{path:path}", lambda: {}, name="static")
    application.add_api_route("/manifest", lambda: {}, name="manifest")
    application.add_exception_handler(PermissionError, lambda request, exc: PlainTextResponse("Forbidden", status_code=403))
    client = TestClient(application, follow_redirects=False)
    client.user_id = ADMIN
    monkeypatch.setattr(auth, "current_user", lambda _connection, db: db.get(User, client.user_id))

    def page(path, user=ADMIN, **params):
        client.user_id = user
        return client.get(path, params=params)

    def post(path, user=ADMIN, **data):
        client.user_id = ADMIN
        token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/infrastructure/asset-manager/new").text).group(1)
        client.user_id = user
        return client.post(path, data={"csrf_token": token, **data})

    client.page, client.submit = page, post
    return client


# The four ways to use discovery


@pytest.mark.parametrize("scan", [True, False])
@pytest.mark.parametrize("pihole", [True, False])
def test_each_discovery_configuration(web, lab, scan, pihole):
    expected = set()
    if pihole:
        expected.add(_dns_client(lab))
    if scan:
        expected.add(_seen(lab, 31))
    rows = _rows(lab)
    assert set(rows) == expected
    page = web.page(LIST)
    assert page.status_code == 200
    assert ("data-guided-empty-state" in page.text) == (not scan and not pihole)
    assert ("An address, not an identified device" in page.text) == scan
    assert (MAC in page.text) == pihole
    sources = {source for row in rows.values() for source in row["sources"]}
    assert sources == ({"Network Scan"} if scan else set()) | ({"DNS Manager", "DHCP"} if pihole else set())


def test_one_address_from_both_sources_stays_two_separate_observations(lab):
    """Pi-hole's device is exactly what it was without the scan."""
    device = _dns_client(lab)
    before = _rows(lab)[device]
    scan = _seen(lab, 31, hostname="laptop")
    rows = _rows(lab)
    assert list(rows) == [device, scan]  # devices with evidence come first
    assert rows[device] == before
    assert rows[scan]["mac_addresses"] == rows[scan]["dhcp_client_ids"] == rows[scan]["dhcp_lease_ids"] == rows[scan]["evidence"] == []
    assert rows[scan]["asset_id"] is rows[scan]["dns_client_id"] is None


def test_network_traffic_observations_are_unchanged(lab):
    with lab.begin() as db:
        db.add(TrafficSource(id=1, name="Synthetic exporter", provider_key="netflow_v9", source_category="flow"))
        db.flush()
        db.add(TrafficDiscoveryObservation(source_id=1, exporter_identity="192.0.2.1", address_family=4, endpoint_ip="192.168.50.31", endpoint_role="original_source", classification="internal", bucket_start=_now(), first_seen_at=_now(), last_seen_at=_now()))
    before = _rows(lab)
    assert len(before) == 1
    _seen(lab, 31)
    after = _rows(lab)
    assert len(after) == 2 and {key: after[key] for key in before} == before


@pytest.mark.parametrize("user, offers", [(ADMIN, {"scan", "pihole", "manual"}), (EDITOR, {"scan", "manual"}), (VIEWER, {"scan"}), (ASSETS_ONLY, set())])
def test_an_empty_list_offers_only_what_the_person_can_open(web, user, offers):
    text = web.page(LIST, user).text
    links = {"scan": "/networking/vlan-ip-manager/network-scan", "pihole": "tab=module-dns-manager", "manual": "Add an asset <"}
    section = text[text.index("data-guided-empty-state"):]
    assert {name for name, link in links.items() if link in section} == offers
    assert "Add an asset yourself" in section


# State and context


@pytest.mark.parametrize("values, state, reason", [
    ({}, "review", None),
    ({"last_result": "no_reply"}, "no_reply", "didn't reply when Kaya last checked"),
    ({"last_result": "no_reply", "days": 8, "checked": 0}, "stale", "hasn't replied for more than 7 days"),
    ({"days": 8}, "stale", "hasn't checked this address for more than 7 days"),
    ({"dismissed_at": datetime(2026, 1, 1)}, "dismissed", None),
])
def test_old_silent_and_dismissed_results_are_not_shown_as_new_devices(web, lab, values, state, reason):
    key = _seen(lab, 20, **values)
    assert (key in _rows(lab)) == (state != "dismissed")
    row = _rows(lab, state="dismissed" if state == "dismissed" else "")[key]
    assert row["review_state"] == state and (reason or "") in (row["stale_reason"] or "")
    assert (key in _rows(lab, state="review")) == (state == "review")
    assert (key in _rows(lab, state="no_reply")) == (state in {"no_reply", "stale"})
    assert (key in _rows(lab, state="dismissed")) == (state == "dismissed")
    # The list says so beside the name, because the state column can be off a narrow screen.
    assert ("data-scan-not-current" in web.page(LIST, state="dismissed" if state == "dismissed" else "").text) == (state != "review")
    page = web.page(REVIEW, candidate_id=key).text
    assert f'data-scan-review="{state}"' in page
    if reason:
        assert reason.replace("'", "&#39;") in page or reason in page
    if state == "dismissed":
        assert "view=dismissed" in page


def test_managed_records_are_compared_by_vlan(web, lab):
    with lab.begin() as db:
        db.add_all([VLAN(id=2, name="Guest", subnet_cidr="192.168.50.0/28"), VLAN(id=3, name="Empty", subnet_cidr="192.168.50.0/28")])
        db.flush()
        db.add_all([IPAddress(id=1, address="192.168.50.5", vlan_id=1, name="Printer"), IPAddress(id=2, address="192.168.50.6", name="No VLAN")])
    same, other = _seen(lab, 5), _seen(lab, 5, vlan_id=2)
    unscoped, unknown = _seen(lab, 6), _seen(lab, 7)
    rows = _rows(lab)
    assert [(rows[key]["review_state"], rows[key]["scan"]["state"], rows[key]["vlan_context"]) for key in (same, other, unscoped, unknown)] == [
        ("managed", "managed", ["Lab"]), ("review", "review", ["Guest"]), ("review", "review", ["Lab"]), ("review", "unmanaged", ["Lab"]),
    ]
    assert set(_rows(lab, state="managed")) == {same}
    text = web.page(LIST).text
    assert "Managed IP in another VLAN" in text and "Managed IP without a VLAN" in text
    for key, record in ((same, 1), (other, 1), (unscoped, 2)):
        assert f'href="/networking/vlan-ip-manager/{record}"' in web.page(REVIEW, candidate_id=key).text
    assert "scan_observation_id=" in web.page(REVIEW, EDITOR, candidate_id=unknown).text
    assert "scan_observation_id=" not in web.page(REVIEW, VIEWER, candidate_id=unknown).text


def test_host_names_follow_the_network_scan_setting(web, lab):
    key = _seen(lab, 20, hostname="private-name.lab.example")
    assert _rows(lab)[key]["name"] == "Unknown device" and "private-name" not in web.page(REVIEW, candidate_id=key).text
    with lab.begin() as db:
        db.add(RemoteManagerSetting(key="network_scan_hostname_lookup", value="1"))
    assert _rows(lab)[key]["name"] == "private-name.lab.example"
    assert key in _rows(lab, query="PRIVATE-NAME")


def test_results_are_ordered_by_vlan_and_address(lab):
    keys = [_seen(lab, number) for number in (12, 9, 100)]
    assert list(_rows(lab)) == [keys[1], keys[0], keys[2]]


def test_a_limit_leaves_out_the_oldest_results_and_says_so(web, lab, monkeypatch):
    monkeypatch.setattr(asset_discovery, "MAX_SOURCE_ROWS", 2)
    oldest = _seen(lab, 3, days=3)
    newer = {_seen(lab, 4), _seen(lab, 5)}
    assert set(_rows(lab)) == newer and oldest not in newer
    assert "1 older Network Scan results" in web.page(LIST).text
    # A filter is applied before the limit, so nothing it asks for is missing.
    assert set(_rows(lab, query="192.168.50.3")) == {oldest}
    assert "older Network Scan results" not in web.page(LIST, q="192.168.50.3").text
    silent, dismissed = _seen(lab, 6, days=4, last_result="no_reply"), _seen(lab, 7, days=5, dismissed_at=_now())
    assert set(_rows(lab, state="no_reply")) == {silent} and set(_rows(lab, state="dismissed")) == {dismissed}
    assert _rows(lab, source="DNS Manager") == {} and _rows(lab, state="adopted") == {}


@pytest.mark.parametrize("text, found", [("%", False), ("_", False), ("network scan", True), ("unknown", True), ("192.168.50.2", True), ("192.168.50.9", False)])
def test_search_treats_wildcards_as_text(lab, text, found):
    _seen(lab, 20, hostname="server")
    assert bool(_rows(lab, query=text)) == found


def test_pages_cover_every_result_once(lab):
    keys = [_seen(lab, number) for number in range(1, 26)]
    with lab() as db:
        pages = [compose_discovered_devices(db, page=page, page_size=10, include_scans=True) for page in (1, 2, 3)]
    assert [row["id"] for page in pages for row in page["rows"]] == keys and {page["total"] for page in pages} == {25}


def test_filters_and_counts_reveal_nothing_without_access(web, lab):
    _seen(lab, 20, hostname="server")
    _seen(lab, 21, dismissed_at=_now())
    plain = web.page(LIST, ASSETS_ONLY).text
    for values in ({}, {"source": "Network Scan"}, {"state": "managed"}, {"state": "no_reply"}, {"state": "dismissed"}, {"q": "192.168.50"}, {"page": 2}):
        text = web.page(LIST, ASSETS_ONLY, **values).text
        assert "192.168.50.2" not in text.replace('value="192.168.50"', "") and "Candidates <strong>0<" in text
    assert "data-guided-empty-state" in plain  # the same page as with no scan results at all


def test_record_and_asset_actions_check_role_and_module(lab):
    from app.routers import hardware_assets, ip_addresses

    for router, path in ((ip_addresses.router, "/networking/vlan-ip-manager/new"), (hardware_assets.router, "/infrastructure/asset-manager/new")):
        routes = [route for route in router.routes if route.path == path]
        assert {method for route in routes for method in route.methods} == {"GET", "POST"}
        for route in routes:
            names = {dependency.call.__qualname__ for dependency in route.dependant.dependencies}
            assert "require_editor" in names and any("require_module_access" in name for name in names)


# Access


@pytest.mark.parametrize("user, allowed", [(ADMIN, True), (EDITOR, True), (VIEWER, True), (ASSETS_ONLY, False), (ASSETS_ONLY_ADMIN, False)])
def test_results_need_vlan_ip_manager_access(web, lab, user, allowed):
    key = _seen(lab, 20)
    device = _dns_client(lab)
    text = web.page(LIST, user).text
    assert ("192.168.50.20" in text, "Network Scan" in text, 'value="no_reply"' in text) == (allowed, allowed, allowed)
    assert "laptop" in text  # other sources are unchanged
    assert web.page(LIST, user, q="192.168.50.20").text.count("An address, not an identified device") == int(allowed)
    assert web.page(REVIEW, user, candidate_id=key).status_code == (200 if allowed else 404)
    assert web.page(REVIEW, user, candidate_id=device).status_code == 200


def test_the_service_leaves_scans_out_unless_asked(lab):
    key = _seen(lab, 20)
    with lab() as db:
        assert compose_discovered_devices(db)["rows"] == [] and get_discovered_device(db, key) is None


@pytest.mark.parametrize("key", ["scan:0", "scan:-1", "scan:999", "scan:99999999999999999999", "scan:²", "scan:", "scan:1 OR 1=1", "scan:../1"])
def test_invalid_scan_references_are_not_found(web, key):
    assert web.page(REVIEW, candidate_id=key).status_code == 404


def test_a_disabled_vlan_module_hides_scan_results(web, lab, monkeypatch):
    key = _seen(lab, 20)
    monkeypatch.setattr("app.services.modules.enabled_module_keys", lambda _db: frozenset({"asset_manager"}))
    assert "192.168.50.20" not in web.page(LIST).text
    assert web.page(REVIEW, candidate_id=key).status_code == 404


# Review only


def test_a_result_cannot_be_adopted_or_dismissed_here_and_changes_nothing(web, lab):
    seed_managed(lab)
    key = _seen(lab, 5)
    page = web.page(REVIEW, candidate_id=key).text
    assert "/discovered/adopt" not in page and "/discovered/dismiss" not in page
    before = contents(lab)
    for values in ({"new_name": "Invented"}, {"asset_id": 1}, {"asset_id": 1, "confirm_missing_identifier": "1", "managed_match": "none"}):
        refused = web.submit(f"{LIST}/adopt", candidate_id=key, **values)
        assert refused.status_code == 409 and "be adopted" in refused.text
    assert web.submit(f"{LIST}/dismiss", candidate_id=key).status_code == 409
    for user in (EDITOR, VIEWER):
        assert web.submit(f"{LIST}/adopt", user, candidate_id=key, new_name="Invented").status_code == 403
    assert web.submit(f"{LIST}/adopt", ASSETS_ONLY_ADMIN, candidate_id=key, new_name="Invented").status_code == 404
    assert contents(lab) == before


def test_the_adoption_service_refuses_a_scan_result(lab):
    key = _seen(lab, 20)
    with lab() as db:
        candidate = get_discovered_device(db, key, include_scans=True)
        with pytest.raises(ValueError, match="can't be adopted"):
            adopt_discovered_device(db, db.get(User, 1), candidate, new_name="Invented", confirm_missing_identifier=True)


def test_scanning_and_viewing_write_nothing_outside_the_scan_tables(web, lab, monkeypatch):
    seed_managed(lab)
    before = contents(lab)
    run(lab, monkeypatch, answering(5, 6, 9, 11))
    rows = _rows(lab)
    assert sum(row["kind"] == "scan" for row in rows.values()) == 4
    for key in rows:
        assert web.page(REVIEW, candidate_id=key).status_code == 200
    web.page(LIST)
    assert contents(lab) == before


def test_matching_names_and_addresses_are_hints_from_the_same_network_only(web, lab):
    with lab.begin() as db:
        db.add(VLAN(id=2, name="Guest", subnet_cidr="192.168.50.0/28"))
        db.add_all([HardwareAsset(id=1, name="Lab server"), HardwareAsset(id=2, name="Guest server")])
        db.flush()
        for asset_id in (1, 2):
            db.add(AssetNetworkAssignment(asset_id=asset_id, vlan_id=asset_id, address="192.168.50.20", address_family=4, started_at=_now(), provenance="manual", status="confirmed"))
    key = _seen(lab, 20)
    page = web.page(REVIEW, candidate_id=key).text
    assert "data-possible-assets" in page and "Lab server" in page and "Guest server" not in page
    assert _rows(lab)[key]["asset_id"] is None


def test_a_pihole_device_is_matched_and_adopted_the_same_with_and_without_scans(lab):
    with lab.begin() as db:
        db.add(IPAddress(id=1, address="192.168.50.31", vlan_id=1, mac_address=MAC, assignment_type="Static"))
    device = _dns_client(lab)
    with lab() as db:
        before = managed_ip_match(db, get_discovered_device(db, device))["key"]
    scan = _seen(lab, 31)
    with lab() as db:
        candidate = get_discovered_device(db, device, include_scans=True)
        assert managed_ip_match(db, candidate)["key"] == before
        asset = adopt_discovered_device(db, db.get(User, 1), candidate, new_name="Laptop", reviewed_match=before)
        assert [row.ip_address_id for row in db.query(AssetNetworkAssignment).filter_by(asset_id=asset.id)] == [1]
        assert [row.normalised_value for row in db.query(AssetIdentityEvidence).filter_by(asset_id=asset.id, evidence_type="mac")] == [MAC]
    assert _rows(lab)[scan]["asset_id"] is None


def test_many_results_use_a_fixed_number_of_queries(lab):
    def count(action):
        statements = []
        engine = lab.kw["bind"]
        listener = lambda *args: statements.append(args[2])  # noqa: E731
        event.listen(engine, "before_cursor_execute", listener)
        try:
            action()
        finally:
            event.remove(engine, "before_cursor_execute", listener)
        return len(statements)

    _seen(lab, 1)
    few = count(lambda: _rows(lab))
    with lab.begin() as db:
        db.add_all(NetworkScanObservation(vlan_id=1, address=f"10.0.{n // 250}.{n % 250 + 1}", address_number=n + 1000, method="icmp", first_seen_at=_now(), last_seen_at=_now(), last_checked_at=_now()) for n in range(500))
    assert len(_rows(lab)) == 501
    assert count(lambda: _rows(lab)) == few


def test_times_are_shown_like_everywhere_else(lab, web):
    _seen(lab, 20)
    _dns_client(lab)
    page = web.get(LIST).text
    assert page.count('data-time-format="minute"') == 4 and not re.search(r">\d{4}-\d\d-\d\dT", page)


def test_review_comes_first_so_that_narrow_screens_show_it(lab, web):
    """Kaya's tables start with the row action. At the end, it was outside the visible part of this one."""
    _seen(lab, 9)
    page = re.sub(r"\s+", " ", web.get(LIST).text)
    assert '<thead><tr><th class="action-col">Action</th>' in page
    assert re.search(r'<tbody><tr><td class="action-col"><a [^>]*>Review</a></td><th scope="row">', page)
