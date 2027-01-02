"""Purging stale network assignment history: what goes, what stays, who may do it. Runs on SQLite and PostgreSQL."""
from datetime import datetime, timedelta
import json
import re
import threading

import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from app.models.models import (
    AssetIdentityEvidence, AssetNetworkAssignment, AuditLog, DHCPLeaseHistory, DNSClientObservation, DNSProviderConfig,
    DNSRecognisedDevice, HardwareAsset, IPAddress, RemoteManagerSetting, TrafficDeviceMonitoring, TrafficDeviceMonitoringPeriod,
    TrafficEndpointAggregate, User, UserModulePermission,
)
from app.services import asset_assignment_purge as purge
from app.services.asset_identity import reconcile_dhcp_assignment

NOW = datetime(2026, 6, 30, 12)
MAC = "02:00:00:00:00:01"
PAGE = "/system/site-administration?tab=module-asset-manager"
SAVE = "/system/site-administration"
PURGE = "/system/site-administration/purge-network-assignments"


def ago(days):
    return NOW - timedelta(days=days)


class Lab:
    """One asset that moved between DHCP addresses, and now holds 192.0.2.200."""

    def __init__(self, engine):
        self.factory = sessionmaker(bind=engine)
        self.db = self.factory()
        self.admin = User(email="admin@example.invalid", role="admin", is_active=True)
        self.asset = HardwareAsset(name="Synthetic laptop")
        self.provider = DNSProviderConfig(name="Synthetic Pi-hole", base_url="https://example.invalid", provider_type="pihole")
        self.db.add_all([self.admin, self.asset, self.provider])
        self.db.flush()
        self.current = self.row(200, 400, None)

    def lease(self, host, started, ended, mac=MAC, client=None):
        lease = DHCPLeaseHistory(
            provider_id=self.provider.id, ip_address=f"192.0.2.{host}", mac_address=mac, provider_lease_id=client, lease_started_at=ago(started),
            first_seen_at=ago(started), last_seen_at=ago(ended or 0), ended_at=ago(ended) if ended is not None else None, is_active=ended is None,
        )
        self.db.add(lease)
        self.db.flush()
        return lease

    def row(self, host, started, ended, *, mac=MAC, lease=True, asset=None, **values):
        values = {"provenance": "dhcp_reconciliation", "status": "confirmed", "confirmed_at": ago(started), **values}
        if lease is True:
            lease = self.lease(host, started, ended, mac)
        row = AssetNetworkAssignment(
            asset_id=(asset or self.asset).id, address=f"192.0.2.{host}", address_family=4, dhcp_lease_id=lease.id if lease else None,
            started_at=ago(started), ended_at=ago(ended) if ended is not None else None, **values,
        )
        self.db.add(row)
        self.db.flush()
        return row

    def newer(self, host):
        """Another device used the address later, so an older row isn't the address's latest."""
        other = HardwareAsset(name=f"Synthetic device {host}")
        self.db.add(other)
        self.db.flush()
        return self.row(host, 2, 1, mac=f"02:00:00:00:01:{host:02x}", asset=other)

    def stale(self, host, started=60, ended=50, **values):
        """A row that only its age protects."""
        row = self.row(host, started, ended, **values)
        self.newer(host)
        return row

    def purge(self, days=7):
        self.db.commit()
        return purge.purge_now(self.db, self.admin, days, now=NOW)

    def ids(self):
        with self.factory() as db:
            return {row_id for (row_id,) in db.query(AssetNetworkAssignment.id)}

    def set(self, **values):
        for key, value in values.items():
            purge._write_setting(self.db, key, value)
        self.db.commit()

    def setting(self, key):
        with self.factory() as db:
            row = db.query(RemoteManagerSetting).filter_by(key=key).first()
            return row.value if row else None

    def audits(self):
        with self.factory() as db:
            return [(row.action, row.user_id, json.loads(row.metadata_json)) for row in db.query(AuditLog).filter_by(entity="asset_network_assignment").filter(AuditLog.action.like("purge%")).order_by(AuditLog.id)]


@pytest.fixture
def lab(security_centre_engine):
    made = Lab(security_centre_engine)
    yield made
    made.db.close()


# --------------------------------------------------------------------- what goes and what stays

@pytest.mark.parametrize("days", [7, 15, 30])
def test_only_rows_that_ended_before_the_cutoff_go(lab, days):
    second = timedelta(seconds=1)
    older, exact, newer = (lab.stale(host, 90) for host in (10, 11, 12))
    older.ended_at, exact.ended_at, newer.ended_at = ago(days) - second, ago(days), ago(days) + second
    gone = older.id
    lab.db.commit()
    before = lab.ids()
    assert lab.purge(days)["removed"] == 1
    assert before - lab.ids() == {gone}


def test_a_long_assignment_that_ended_recently_is_not_old(lab):
    row = lab.stale(10, 300, 3)
    lab.purge()
    assert row.id in lab.ids()


def test_current_assignments_stay_however_old(lab):
    lab.stale(10)
    lab.purge()
    assert lab.current.id in lab.ids()


def test_the_latest_row_of_an_asset_an_address_and_a_dhcp_identity_stays(lab):
    asset = HardwareAsset(name="Synthetic retired printer")
    lab.db.add(asset)
    lab.db.flush()
    mac = "02:00:00:00:00:09"
    first = lab.stale(20, 200, 190, mac=mac, asset=asset)
    last = lab.stale(21, 180, 170, mac=mac, asset=asset)  # the asset's latest, though not the address's
    other_mac = lab.stale(22, 260, 250, mac="02:00:00:00:00:0a", asset=asset)  # the only trace of a second MAC
    only = lab.row(23, 60, 50)  # nobody used this address afterwards
    first_id = first.id
    assert lab.purge()["removed"] == 1
    left = lab.ids()
    assert first_id not in left and {last.id, other_mac.id, only.id} <= left


@pytest.mark.parametrize("values", [
    {"provenance": "managed_static_adoption"}, {"provenance": "managed_static_repair"}, {"provenance": "network_traffic_adoption"},
    {"provenance": "administrator traffic context"}, {"provenance": "manual"}, {"status": "pending"},
])
def test_other_kinds_of_assignment_stay(lab, values):
    row = lab.stale(10, **values)
    assert lab.purge() == {"removed": 0, "kept": 0, "days": 7}
    assert row.id in lab.ids()


def test_discovery_adoptions_go_but_their_markers_stay(lab):
    adopted = lab.stale(10, provenance="discovered_device_adoption").id
    marker = lab.row(11, 60, 60, provenance="discovered_device_adoption")
    lab.newer(11)
    lab.purge()
    assert adopted not in lab.ids() and marker.id in lab.ids()


def test_a_device_without_a_mac_keeps_the_link_that_recognises_it(lab):
    row = lab.stale(10, mac=None, provenance="discovered_device_adoption")
    assert lab.purge()["kept"] == 1
    assert row.id in lab.ids()


def test_a_row_linked_to_a_managed_ip_stays(lab):
    record = IPAddress(address="192.0.2.10", name="synthetic-host")
    lab.db.add(record)
    lab.db.flush()
    row = lab.stale(10, ip_address_id=record.id)
    lab.purge()
    assert row.id in lab.ids()


def test_traffic_monitoring_is_never_deleted_with_an_assignment(lab):
    """Its foreign keys cascade, so deleting the assignment would delete it silently."""
    monitored, period_only = lab.stale(10), lab.stale(11)
    monitor = TrafficDeviceMonitoring(asset_id=lab.asset.id, assignment_id=monitored.id)
    lab.db.add(monitor)
    lab.db.flush()
    lab.db.add(TrafficDeviceMonitoringPeriod(monitoring_id=monitor.id, assignment_id=period_only.id, started_at=ago(55)))
    assert lab.purge() == {"removed": 0, "kept": 2, "days": 7}
    assert lab.db.query(TrafficDeviceMonitoring).count() == 1 and lab.db.query(TrafficDeviceMonitoringPeriod).count() == 1


@pytest.mark.parametrize("seconds, start, kept", [
    (300, ago(55), True), (3600, ago(60) - timedelta(minutes=30), True), (86400, ago(60) - timedelta(hours=12), True),
    (86400, ago(61), False), (300, ago(50), False), (300, ago(49), False),
])
def test_a_row_stays_while_stored_usage_is_credited_through_it(lab, seconds, start, kept):
    row = lab.stale(10).id
    lab.db.add(TrafficEndpointAggregate(endpoint_ip="192.0.2.10", bucket_seconds=seconds, bucket_start=start, source_id=1, exporter_identity="edge-a", direction="download", address_family=4))
    lab.purge()
    assert (row in lab.ids()) is kept


def test_a_row_stays_while_a_running_lease_reaches_back_over_it(lab):
    row = lab.stale(10)
    lab.lease(10, 55, None, mac="02:00:00:00:00:77")
    lab.purge()
    assert row.id in lab.ids()


def test_nothing_else_changes(lab):
    record = IPAddress(address="192.0.2.10", name="synthetic-host")
    client = DNSRecognisedDevice(provider_id=lab.provider.id, logical_provider_key="synthetic", identity_type="mac", identity_value=MAC, normalised_mac=MAC, current_ip="192.0.2.10", first_seen_at=ago(60), last_seen_at=ago(50))
    lab.db.add_all([record, client, AuditLog(action="update", entity="asset_network_assignment", detail="Synthetic"),
                    AssetIdentityEvidence(asset_id=lab.asset.id, evidence_type="mac", normalised_value=MAC, source="synthetic", status="confirmed")])
    lab.db.flush()
    lab.db.add(DNSClientObservation(dns_client_id=client.id, provider_id=lab.provider.id, observation_key="synthetic", logical_provider_key="synthetic", ip_address="192.0.2.10", observed_at=ago(50)))
    lab.stale(10)
    lab.stale(11)
    lab.db.commit()
    tables = ["hardware_assets", "ip_addresses", "dhcp_lease_history", "dns_recognised_devices", "dns_client_observations", "asset_identity_evidence", "dns_providers", "audit_logs"]

    def contents():
        with lab.factory() as db:
            return {name: db.execute(text(f"SELECT * FROM {name} ORDER BY id")).fetchall() for name in tables}

    before = contents()
    assert lab.purge()["removed"] == 2
    after = contents()
    assert after["audit_logs"][:len(before["audit_logs"])] == before["audit_logs"]
    assert {**after, "audit_logs": None} == {**before, "audit_logs": None}


def test_discovery_records_history_again_afterwards(lab):
    """Identity now rests on past assignments alone: the kept rows must still lead to the asset."""
    for host in (10, 11, 12):
        lab.stale(host)
    assert lab.purge()["removed"] == 3
    lab.db.query(AssetNetworkAssignment).filter_by(id=lab.current.id).one().ended_at = ago(1)
    lease = lab.lease(10, 0, None)
    assert reconcile_dhcp_assignment(lab.db, lease, observed_at=NOW) == "reassigned"
    lab.db.commit()
    created = lab.db.query(AssetNetworkAssignment).filter_by(dhcp_lease_id=lease.id).one()
    assert (created.asset_id, created.address, created.started_at, created.ended_at) == (lab.asset.id, "192.0.2.10", NOW, None)


# --------------------------------------------------------------------- running it

def test_nothing_to_remove_and_repeating_are_safe(lab):
    assert lab.purge()["removed"] == 0
    lab.stale(10)
    assert [lab.purge()["removed"], lab.purge()["removed"]] == [1, 0]


def test_more_rows_than_one_batch(lab, monkeypatch):
    monkeypatch.setattr(purge, "CHUNK", 3)
    for host in range(10, 20):
        lab.stale(host)
    assert lab.purge()["removed"] == 10


@pytest.mark.parametrize("where", ["_record", "second_batch"])
def test_a_failure_removes_nothing_and_says_so(lab, monkeypatch, where):
    for host in range(10, 14):
        lab.stale(host)
    lab.db.commit()
    before = lab.ids()
    if where == "_record":
        real = purge._record
        monkeypatch.setattr(purge, "_record", lambda *args, ok, **kw: real(*args, ok=ok, **kw) if not ok else 1 / 0)
    else:
        def chunks(values):
            values = list(values)
            yield values[:2]
            if values and values[0] in before and len(values) < 5 and deleting:
                raise ZeroDivisionError
            yield values[2:]
        deleting = []
        real_rows = purge._stale_rows
        monkeypatch.setattr(purge, "_stale_rows", lambda *args: (real_rows(*args), deleting.append(1))[0])
        monkeypatch.setattr(purge, "_chunks", chunks)
    with pytest.raises(ZeroDivisionError):
        lab.purge()
    assert lab.ids() == before
    last = purge.purge_status(lab.db)["last"]
    assert last["ok"] is False and last["removed"] == 0
    assert [action for action, *_ in lab.audits()] == ["purge_failed"]


def test_an_unaudited_purge_is_undone(lab, monkeypatch):
    lab.stale(10)
    lab.db.commit()
    before = lab.ids()
    monkeypatch.setattr(purge, "write_audit", lambda *args, **kw: None)
    with pytest.raises(RuntimeError):
        lab.purge()
    assert lab.ids() == before


def test_a_manual_purge_is_audited_once(lab):
    lab.stale(10)
    lab.stale(11)
    lab.purge(15)
    assert lab.audits() == [("purge", lab.admin.id, {"trigger": "manual", "retention_days": 15, "removed": 2, "kept": 0})]
    last = purge.purge_status(lab.db)["last"]
    assert (last["at"], last["trigger"], last["days"], last["removed"], last["ok"]) == (NOW, "manual", 15, 2, True)


@pytest.mark.parametrize("days", ["", "0", "1", "-7", "8", "365", "7 days", "7.0", None])
def test_other_periods_are_refused(lab, days):
    with pytest.raises(ValueError):
        purge.purge_now(lab.db, lab.admin, days, now=NOW)


@pytest.mark.parametrize("role", ["editor", "viewer"])
def test_the_service_itself_requires_an_administrator(lab, role):
    lab.stale(10)
    lab.db.commit()
    with pytest.raises(PermissionError):
        purge.purge_now(lab.db, User(email="x@example.invalid", role=role), 7, now=NOW)


# --------------------------------------------------------------------- the daily run

def test_the_daily_run_is_off_by_default(lab):
    lab.stale(10)
    lab.db.commit()
    assert purge.purge_status(lab.db) | {"choices": None} == {"enabled": False, "days": "7", "choices": None, "last": None}
    before = lab.ids()
    assert purge.run_scheduled_purge(lab.factory, now=NOW) is None
    assert lab.ids() == before and lab.setting(purge.LAST_RESULT_KEY) is None


def test_the_daily_run_follows_the_switch_the_period_and_the_clock(lab):
    lab.stale(10, ended=20)
    lab.stale(11, ended=40)
    lab.set(asset_assignment_purge_enabled="1", asset_assignment_purge_days="30")
    assert purge.run_scheduled_purge(lab.factory, now=NOW)["removed"] == 1
    lab.set(asset_assignment_purge_days="15")
    assert purge.run_scheduled_purge(lab.factory, now=NOW + timedelta(hours=23)) is None
    assert purge.run_scheduled_purge(lab.factory, now=NOW + timedelta(hours=24))["removed"] == 1
    lab.stale(12)
    lab.set(asset_assignment_purge_enabled="")
    assert purge.run_scheduled_purge(lab.factory, now=NOW + timedelta(days=5)) is None
    assert lab.audits() == [("purge", None, {"trigger": "scheduled", "retention_days": days, "removed": 1, "kept": kept}) for days, kept in ((30, 0), (15, 0))]


def test_a_daily_run_that_finds_nothing_is_not_audited(lab):
    lab.set(asset_assignment_purge_enabled="1")
    assert purge.run_scheduled_purge(lab.factory, now=NOW)["removed"] == 0
    assert lab.audits() == [] and purge.purge_status(lab.db)["last"]["trigger"] == "scheduled"


def test_a_manual_purge_does_not_replace_the_daily_run(lab):
    lab.set(asset_assignment_purge_enabled="1")
    lab.purge()
    assert purge.run_scheduled_purge(lab.factory, now=NOW) is not None


def test_a_failed_daily_run_waits_for_the_next_day(lab, monkeypatch):
    lab.set(asset_assignment_purge_enabled="1")
    monkeypatch.setattr(purge, "_stale_rows", lambda *args: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        purge.run_scheduled_purge(lab.factory, now=NOW)
    assert purge.run_scheduled_purge(lab.factory, now=NOW + timedelta(hours=1)) is None


def test_the_daily_run_stops_while_asset_manager_is_off(lab, monkeypatch):
    lab.set(asset_assignment_purge_enabled="1")
    monkeypatch.setattr(purge, "module_is_enabled", lambda *args: False)
    assert purge.run_scheduled_purge(lab.factory, now=NOW) is None


def test_a_damaged_period_falls_back_to_the_longest(lab):
    lab.stale(10, ended=20)
    lab.set(asset_assignment_purge_enabled="1", asset_assignment_purge_days="0")
    assert purge.run_scheduled_purge(lab.factory, now=NOW)["days"] == 30


def test_two_daily_runs_at_once_purge_once(security_centre_engine, tmp_path):
    """Two Kaya processes. SQLite uses a file here: threads cannot share the in-memory connection."""
    from sqlalchemy import create_engine
    from app.db.session import Base

    engine = security_centre_engine
    if engine.dialect.name == "sqlite":
        engine = create_engine(f"sqlite:///{tmp_path / 'purge.db'}", connect_args={"timeout": 20})
        Base.metadata.create_all(engine)
    lab = Lab(engine)
    for host in range(10, 40):
        lab.stale(host)
    lab.set(asset_assignment_purge_enabled="1")
    lab.db.close()
    barrier, results = threading.Barrier(4), []

    def run():
        barrier.wait()
        results.append(purge.run_scheduled_purge(lab.factory, now=NOW))

    threads = [threading.Thread(target=run) for _ in range(4)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert sorted(str(item) for item in results) == sorted(["None"] * 3 + [str({"removed": 30, "kept": 0, "days": 7})])
    assert len(lab.audits()) == 1


def test_a_purge_that_meets_another_one_is_refused(lab):
    if lab.db.get_bind().dialect.name != "postgresql":
        pytest.skip("SQLite's writer lock makes the second purge wait instead")
    lab.stale(10)
    lab.db.commit()
    with lab.factory() as other:
        other.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": purge.PURGE_LOCK})
        with pytest.raises(purge.PurgeBusy):
            lab.purge()
    assert lab.purge()["removed"] == 1


def test_a_row_in_use_by_another_transaction_is_left_for_next_time(lab):
    if lab.db.get_bind().dialect.name != "postgresql":
        pytest.skip("SQLite has no row locks")
    row = lab.stale(10).id
    lab.db.commit()
    with lab.factory() as other:
        other.query(AssetNetworkAssignment).filter_by(id=row).with_for_update(read=True).one()
        assert lab.purge()["removed"] == 0
    assert lab.purge()["removed"] == 1


def test_the_hourly_loop_runs_it_and_survives_a_failure():
    import inspect
    from app import main

    source = inspect.getsource(main).split("async def notification_retention_loop")[1].split("worker_started(")[0]
    assert source.index("await asyncio.sleep(3600)") < source.index("await asyncio.to_thread(run_scheduled_purge)") < source.rindex("except Exception")


# --------------------------------------------------------------------- the settings page

@pytest.fixture
def web(monkeypatch, lab):
    from fastapi import FastAPI
    from fastapi.responses import PlainTextResponse
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    import app.main  # noqa: F401 - registers the template globals
    from app.db.session import get_db
    from app.routers import admin, auth

    people = {"admin": lab.admin, "nomodule": User(email="other-admin@example.invalid", role="admin", is_active=True)}
    people |= {role: User(email=f"{role}@example.invalid", role=role, is_active=True) for role in ("editor", "viewer")}
    lab.db.add_all(people.values())
    lab.db.flush()
    lab.db.add_all(UserModulePermission(user_id=person.id, module_key="asset_manager", allowed=True) for name, person in people.items() if name != "nomodule")
    lab.db.commit()
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="synthetic-session-key-for-tests-only")
    app.include_router(admin.router)
    app.dependency_overrides[get_db] = lambda: lab.db
    app.add_api_route("/static/{path:path}", lambda: {}, name="static")
    app.add_api_route("/manifest", lambda: {}, name="manifest")
    app.add_exception_handler(PermissionError, lambda request, exc: PlainTextResponse("Forbidden", status_code=403))
    monkeypatch.setattr(auth, "current_user", lambda *_: lab.who)
    lab.who, lab.people = lab.admin, people
    lab.client = TestClient(app, follow_redirects=False)
    lab.token = re.search(r'name="csrf_token" value="([^"]+)"', lab.client.get(PAGE).text).group(1)
    return lab


def card(page):
    return page.split('id="asset-assignment-history"')[1].split("</section>")[0]


def notice(page):
    found = re.search(r"data-assignment-purge-notice>([^<]+)<", page)
    return found.group(1) if found else None


def post(web, url=PURGE, **values):
    return web.client.post(url, data={"csrf_token": web.token, **values})


def test_the_card_starts_off_with_seven_days(web):
    page = web.client.get(PAGE).text
    shown = card(page)
    switch = re.search(r'<input class="remote-switch" name="asset_assignment_purge_enabled"[^>]*>', shown).group(0)
    assert "checked" not in switch
    assert re.findall(r'<option value="(\d+)" (selected)?', shown.split("data-assignment-purge-days")[1]) == [("7", "selected"), ("15", ""), ("30", "")]
    assert "<dd>Off</dd>" in shown and "Never" in shown and 'form="assignment-purge-form"' in shown
    assert 'data-confirm-action="Remove network assignment history older than 7 days? Current assignments, managed IP records, assets and audit logs will not be affected."' in page


@pytest.mark.parametrize("enabled", ["1", ""])
def test_an_administrator_saves_the_settings(web, enabled):
    saved = post(web, SAVE, asset_assignment_purge_enabled=enabled, asset_assignment_purge_days="15")
    assert saved.status_code == 200
    assert (web.setting(purge.ENABLED_SETTING), web.setting(purge.DAYS_SETTING)) == (enabled, "15")
    assert "older than 15 days?" in saved.text and ("<dd>Off</dd>" in card(saved.text)) is not bool(enabled)
    event = web.db.query(AuditLog).filter_by(entity="asset_assignment_purge_settings").one()
    assert json.loads(event.metadata_json)["new"] == {purge.ENABLED_SETTING: enabled, purge.DAYS_SETTING: "15"}
    post(web, SAVE, asset_assignment_purge_enabled=enabled, asset_assignment_purge_days="15")
    assert web.db.query(AuditLog).filter_by(entity="asset_assignment_purge_settings").count() == 1


@pytest.mark.parametrize("days", ["1", "0", "-1", "90", "abc"])
def test_another_period_is_not_saved(web, days):
    refused = post(web, SAVE, asset_assignment_purge_enabled="1", asset_assignment_purge_days=days)
    assert refused.status_code == 422 and "Choose 7, 15 or 30 days" in refused.text
    assert web.setting(purge.ENABLED_SETTING) in (None, "") and web.setting(purge.DAYS_SETTING) in (None, "7")
    assert post(web, retention_days=days).status_code == 400


def test_a_form_without_the_card_keeps_the_saved_settings(web):
    web.set(asset_assignment_purge_enabled="1", asset_assignment_purge_days="30")
    assert post(web, SAVE).status_code == 200
    assert (web.setting(purge.ENABLED_SETTING), web.setting(purge.DAYS_SETTING)) == ("1", "30")


@pytest.mark.parametrize("name", ["editor", "viewer", "nomodule"])
def test_nobody_else_can_see_change_or_purge(web, name):
    web.stale(10)
    web.db.commit()
    before = web.ids()
    web.who = web.people[name]
    assert web.client.get(PAGE).status_code == 403
    assert post(web, retention_days="7").status_code == 403
    saved = post(web, SAVE, asset_assignment_purge_enabled="1", asset_assignment_purge_days="30")
    assert saved.status_code == (200 if name == "nomodule" else 403)
    assert "asset-assignment-history" not in saved.text and "assignment-purge-form" not in saved.text
    assert web.ids() == before and web.setting(purge.ENABLED_SETTING) is None


def test_a_purge_needs_the_form_token(web):
    web.stale(10)
    web.db.commit()
    before = web.ids()
    assert web.client.post(PURGE, data={"csrf_token": "wrong", "retention_days": "7"}).status_code in (400, 403)
    assert web.client.get(PURGE).status_code == 405
    assert web.ids() == before


def test_purge_now_reports_what_it_did_while_the_switch_is_off(web, monkeypatch):
    from app.routers import admin

    monkeypatch.setattr(admin, "purge_assignment_history", lambda *args, **kw: purge.purge_now(*args, **kw, now=NOW))
    for host in (10, 11):
        web.stale(host, ended=20)
    web.stale(12, ended=20, mac=None)
    web.stale(13, ended=10)  # older than 7 days, but not than the chosen 15
    web.db.commit()
    done = post(web, retention_days="15")
    assert done.status_code == 303
    page = web.client.get(done.headers["location"]).text
    assert notice(page) == "2 stale network assignments removed. 1 older record was kept because Kaya still uses it."
    assert "2 removed · 1 kept because still in use" in card(page) and "Older than 15 days" in card(page)
    assert web.setting(purge.DAYS_SETTING) is None  # a purge saves no setting
    (action, user_id, details), = web.audits()
    assert (action, user_id, details["removed"], details["retention_days"]) == ("purge", web.admin.id, 2, 15)


def test_purge_now_says_when_there_was_nothing(web):
    page = web.client.get(post(web, retention_days="7").headers["location"]).text
    assert notice(page) == "No stale network assignments were found."


@pytest.mark.parametrize("error, words", [(purge.PurgeBusy(), "already running"), (RuntimeError("private detail"), "nothing was removed")])
def test_purge_now_explains_a_problem_without_its_details(web, monkeypatch, error, words):
    from app.routers import admin

    def fail(*args, **kw):
        raise error
    monkeypatch.setattr(admin, "purge_assignment_history", fail)
    page = web.client.get(post(web, retention_days="7").headers["location"]).text
    assert words in notice(page) and "private detail" not in page


@pytest.mark.parametrize("code", ["done", "<script>alert(1)</script>", "99"])
def test_the_address_cannot_invent_a_result(web, code):
    assert notice(web.client.get(PAGE, params={"tab": "module-asset-manager", "assignment_purge": code}).text) is None
