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
    DNSRecognisedDevice, HardwareAsset, IPAddress, RemoteManagerSetting, TrafficAddressOwner, TrafficDeviceMonitoring,
    TrafficDeviceMonitoringPeriod, TrafficEndpointAggregate, TrafficSource, User, UserModulePermission, VLAN,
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
        self.proof = AssetIdentityEvidence(asset_id=self.asset.id, evidence_type="mac", normalised_value=MAC, source="synthetic", status="confirmed")
        self.db.add(self.proof)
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

    def stale(self, host, started=60, ended=50, **values):
        """A row that only its age protects."""
        return self.row(host, started, ended, **values)

    def usage(self, host, start, seconds=3600, direction="download", size=1000):
        self.db.add(TrafficEndpointAggregate(endpoint_ip=f"192.0.2.{host}", bucket_seconds=seconds, bucket_start=start, source_id=self.source().id, exporter_identity="198.51.100.1", direction=direction, address_family=4, bytes_total=size, last_observed_at=start + timedelta(minutes=5)))
        self.db.flush()

    def source(self):
        row = self.db.query(TrafficSource).first()
        if not row:
            row = TrafficSource(name="Synthetic edge", provider_key="netflow_v9", source_category="flow", is_enabled=True)
            self.db.add(row)
            self.db.flush()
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


def test_only_the_latest_row_of_an_asset_without_a_current_one_stays(lab):
    asset = HardwareAsset(name="Synthetic retired printer")
    lab.db.add(asset)
    lab.db.flush()
    first, last = lab.stale(20, 200, 190, asset=asset).id, lab.stale(21, 180, 170, asset=asset).id
    empty = lab.stale(22, 100, 100, asset=asset).id  # newer, but it says nothing about where the asset was
    assert lab.purge() == {"removed": 2, "kept": {"current": 2}, "days": 7}
    assert last in lab.ids() and not {first, empty} & lab.ids()


def test_the_last_row_of_an_address_is_no_reason_to_stay(lab):
    """Kaya needs the asset's latest address, not every address it ever had."""
    rows = {lab.stale(host).id for host in range(10, 20)}
    assert lab.purge() == {"removed": 10, "kept": {"current": 1}, "days": 7}
    assert not rows & lab.ids()


@pytest.mark.parametrize("field, value", [("mac", "02:00:00:00:00:0a"), ("client", "01:synthetic-client")])
def test_one_row_stays_for_an_identifier_without_confirmed_evidence(lab, field, value):
    """Reconciliation then finds the asset through its earlier lease, and needs just one."""
    older, newest = (lab.stale(host, start, start - 10, lease=lab.lease(host, start, start - 10, **{"mac": MAC, field: value})).id for host, start in ((10, 90), (11, 60)))
    assert lab.purge() == {"removed": 1, "kept": {"current": 1, "identity": 1}, "days": 7}
    assert newest in lab.ids() and older not in lab.ids()
    lab.db.add(AssetIdentityEvidence(asset_id=lab.asset.id, evidence_type="mac" if field == "mac" else "dhcp_client_id", normalised_value=value, source="synthetic", status="confirmed"))
    assert lab.purge()["removed"] == 1


@pytest.mark.parametrize("values", [
    {"provenance": "managed_static_adoption"}, {"provenance": "managed_static_repair"}, {"provenance": "network_traffic_adoption"},
    {"provenance": "administrator traffic context"}, {"provenance": "manual"}, {"status": "pending"},
])
def test_other_kinds_of_assignment_stay(lab, values):
    row = lab.stale(10, **values)
    assert lab.purge() == {"removed": 0, "kept": {"current": 1, "managed": 1}, "days": 7}
    assert row.id in lab.ids()


def test_discovery_adoptions_and_empty_rows_go(lab):
    lab.stale(10, provenance="discovered_device_adoption")
    lab.stale(11, 60, 60)  # a lease that ended when it was last seen
    assert lab.purge()["removed"] == 2


def test_a_device_without_a_mac_keeps_the_one_link_that_recognises_it(lab):
    lease = lab.lease(10, 90, 50, mac=None)
    old, link = (lab.stale(10, start, end, lease=lease, provenance="discovered_device_adoption").id for start, end in ((90, 80), (60, 60)))
    assert lab.purge() == {"removed": 1, "kept": {"current": 1, "identity": 1}, "days": 7}
    assert link in lab.ids() and old not in lab.ids()


def test_a_row_linked_to_a_managed_ip_stays(lab):
    record = IPAddress(address="192.0.2.10", name="synthetic-host")
    lab.db.add(record)
    lab.db.flush()
    row = lab.stale(10, ip_address_id=record.id)
    assert lab.purge()["kept"] == {"current": 1, "managed": 1}
    assert row.id in lab.ids()


def test_device_tracking_cannot_hold_these_rows_and_is_never_deleted_with_one(lab):
    """Tracking needs a source-scoped assignment. If a row were tracked, its foreign keys would delete usage."""
    from app.services.device_traffic import set_asset_monitoring

    with pytest.raises(ValueError, match="source-scoped"):
        set_asset_monitoring(lab.db, lab.admin, lab.asset, True, now=NOW)
    monitor = TrafficDeviceMonitoring(asset_id=lab.asset.id, assignment_id=lab.stale(10).id)
    lab.db.add(monitor)
    lab.db.flush()
    lab.db.add(TrafficDeviceMonitoringPeriod(monitoring_id=monitor.id, assignment_id=lab.stale(11).id, started_at=ago(55)))
    assert lab.purge() == {"removed": 0, "kept": {"current": 1, "tracked": 2}, "days": 7}
    assert lab.db.query(TrafficDeviceMonitoring).count() == 1 and lab.db.query(TrafficDeviceMonitoringPeriod).count() == 1


@pytest.mark.parametrize("seconds, start, credited", [
    (300, ago(55), True), (3600, ago(60) - timedelta(minutes=30), True), (86400, ago(60) - timedelta(hours=12), True),
    (86400, ago(61), False), (300, ago(50), False), (300, ago(49), False),
])
def test_stored_usage_never_keeps_a_row_but_keeps_its_owner(lab, seconds, start, credited):
    row = lab.stale(10).id
    lab.usage(10, start, seconds)
    assert lab.purge() == {"removed": 1, "kept": {"current": 1}, "days": 7}
    assert row not in lab.ids() and lab.db.query(TrafficEndpointAggregate).count() == 1
    owners = [(owner.asset_id, owner.address, owner.started_at, owner.ended_at) for owner in lab.db.query(TrafficAddressOwner)]
    assert owners == ([(lab.asset.id, "192.0.2.10", ago(60), ago(50))] if credited else [])


def reports(lab, monkeypatch):
    """What Network Traffic and the asset's own page say about the stored usage."""
    from app.services import asset_profile_reporting as profile, network_traffic_reporting as traffic

    for module in (profile, traffic):
        monkeypatch.setattr(module, "has_module_access", lambda *_: True)
    usage = {
        (days, asset.id): profile.asset_reporting_context(lab.db, lab.admin, asset.id, period="custom", start=(ago(days)).isoformat(), end=NOW.isoformat())["traffic"]
        for days in (6, 89) for asset in lab.db.query(HardwareAsset)
    }
    devices = [traffic.device_usage_report(lab.db, lab.admin, report_range=period, now=NOW) for period in ("7d", "30d", "90d")]
    return json.loads(json.dumps([list(usage.values()), devices], default=str))


def test_network_traffic_reports_the_same_before_and_after(lab, monkeypatch):
    """Usage keeps its asset, its VLAN and its doubts: contested and shared time isn't given to anyone."""
    vlan = VLAN(name="Synthetic LAN", subnet_cidr="192.0.2.0/24")
    other = HardwareAsset(name="Synthetic tablet")
    lab.db.add_all([vlan, other])
    lab.db.flush()
    scope = {"vlan_id": vlan.id, "network_cidr": "192.0.2.0/24"}
    lab.row(201, 400, None, mac="02:00:00:00:00:02", asset=other)
    lab.stale(10, 60, 50, **scope)
    lab.stale(11, 60, 40, **scope)
    lab.stale(11, 40, 20, asset=other, mac="02:00:00:00:00:02", **scope)  # handed over
    lab.stale(12, 60, 30)
    lab.stale(12, 45, 35, asset=other, mac="02:00:00:00:00:02")  # contested
    lab.stale(13, 60, 30, vlan_id=vlan.id, network_cidr="198.51.100.0/24")  # its VLAN has changed since
    for host, days in ((10, 55), (11, 50), (11, 30), (12, 55), (12, 40), (13, 45), (14, 45), (200, 3)):
        for direction in ("download", "upload"):
            lab.usage(host, ago(days), 86400, direction, 1000 + days)
            lab.usage(host, ago(days), 3600, direction, 1000 + days)
    lab.db.commit()
    before, rows = reports(lab, monkeypatch), lab.db.query(TrafficEndpointAggregate).count()
    named = {device["address"]: device.get("asset_name") for device in before[1][2]["devices"]}
    assert named["192.0.2.10"] == "Synthetic laptop" and named["192.0.2.11"] == "Synthetic tablet" and named["192.0.2.13"] is None
    assert before[0][2]["download_bytes"] > before[0][0]["download_bytes"]
    assert lab.purge()["removed"] == 6
    lab.db.expire_all()
    assert reports(lab, monkeypatch) == before
    assert lab.db.query(TrafficEndpointAggregate).count() == rows
    assert lab.purge()["removed"] == 0 and lab.db.query(TrafficAddressOwner).count() == 6


def test_owners_go_when_their_usage_has_expired(lab):
    from app.services.flow_reconciliation import cleanup_flow_accounting

    lab.stale(10, 400, 370)
    lab.stale(11, 400, 360)
    lab.usage(10, ago(380), 86400)
    lab.usage(11, ago(362), 86400)
    lab.purge()
    assert lab.db.query(TrafficAddressOwner).count() == 2
    assert cleanup_flow_accounting(lab.db, now=NOW, short_days=7, hourly_days=90, daily_days=365) == 2
    lab.db.commit()
    assert [(row.address, row.ended_at) for row in lab.db.query(TrafficAddressOwner)] == [("192.0.2.11", ago(360))]
    assert [row.endpoint_ip for row in lab.db.query(TrafficEndpointAggregate)] == ["192.0.2.11"]


def test_an_active_lease_keeps_only_its_latest_row(lab):
    """The same lease can close and open many assignments. Reconciliation reads the last one."""
    lease = lab.lease(10, 90, None)
    older, latest = (lab.stale(10, start, start - 10, lease=lease).id for start in (80, 60))
    assert lab.purge() == {"removed": 1, "kept": {"current": 1, "active_lease": 1}, "days": 7}
    assert latest in lab.ids() and older not in lab.ids()


def test_a_new_assignment_is_not_dated_back_over_a_purged_one(lab):
    lab.stale(10, 90, 80)
    ended = lab.stale(10, 70, 50)
    lab.db.delete(lab.current)
    lease = lab.lease(10, 95, None)
    lab.purge()
    assert ended.id in lab.ids()
    assert reconcile_dhcp_assignment(lab.db, lease, observed_at=NOW) == "reassigned"
    assert lab.db.query(AssetNetworkAssignment).filter_by(dhcp_lease_id=lease.id).one().started_at == ago(50)


def test_every_row_is_counted_once_with_its_reason(lab):
    record = IPAddress(address="192.0.2.30", name="synthetic-host")
    lab.db.add(record)
    lab.db.flush()
    for host in range(10, 15):
        lab.stale(host)
        lab.usage(host, ago(55))
    lab.stale(20, 20, 3)
    lab.stale(21, lease=lab.lease(21, 90, None))
    lab.stale(22, mac=None)
    lab.stale(30, ip_address_id=record.id)
    lab.stale(31, provenance="manual")
    lab.db.commit()
    before = len(lab.ids())
    done = lab.purge()
    assert done == {"removed": 5, "kept": {"current": 1, "active_lease": 1, "managed": 2, "identity": 1, "recent": 1}, "days": 7}
    assert done["removed"] + sum(done["kept"].values()) == before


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
    """Identity rests on past assignments alone: the kept rows must still lead to the asset."""
    lab.db.delete(lab.proof)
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
    assert lab.audits() == [("purge", lab.admin.id, {"trigger": "manual", "retention_days": 15, "removed": 2, "kept": {"current": 1}})]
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
    assert lab.audits() == [("purge", None, {"trigger": "scheduled", "retention_days": days, "removed": 1, "kept": kept}) for days, kept in ((30, {"current": 1, "recent": 1}), (15, {"current": 1}))]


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
        lab.usage(host, ago(55))
    lab.set(asset_assignment_purge_enabled="1")
    lab.db.close()
    barrier, results = threading.Barrier(4), []

    def run():
        barrier.wait()
        results.append(purge.run_scheduled_purge(lab.factory, now=NOW))

    threads = [threading.Thread(target=run) for _ in range(4)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert sorted(str(item) for item in results) == sorted(["None"] * 3 + [str({"removed": 30, "kept": {"current": 1}, "days": 7})])
    assert len(lab.audits()) == 1
    with lab.factory() as db:
        assert db.query(TrafficAddressOwner).count() == 30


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
        assert lab.purge() == {"removed": 0, "kept": {"current": 1, "busy": 1}, "days": 7}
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
    assert 'data-confirm-action="Remove network assignment history older than 7 days? Current assignments, managed IP records, assets, Network Traffic usage and audit logs will not be affected."' in page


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
    assert notice(page) == "2 stale network assignments removed. Last result shows why the others were kept."
    assert "<dd>2 removed</dd>" in card(page) and "Older than 15 days" in card(page)
    assert re.findall(r"<dt>Kept: ([^<]+)</dt><dd>(\d+)</dd>", card(page)) == [
        ("Current or latest assignment of an asset", "1"), ("Needed to recognise a device", "1"), ("Ended too recently to remove", "1")]
    assert web.setting(purge.DAYS_SETTING) is None  # a purge saves no setting
    (action, user_id, details), = web.audits()
    assert (action, user_id, details["removed"], details["retention_days"]) == ("purge", web.admin.id, 2, 15)


def test_purge_now_says_when_there_was_nothing(web):
    page = web.client.get(post(web, retention_days="7").headers["location"]).text
    assert notice(page) == "No stale network assignments were found. Last result shows why the others were kept."
    assert "<dt>Kept: Current or latest assignment of an asset</dt><dd>1</dd>" in card(page)


def test_a_result_from_before_the_reasons_is_still_shown(web):
    web.set(asset_assignment_purge_last_result=json.dumps({"at": NOW.isoformat(), "trigger": "manual", "days": 7, "removed": 0, "kept": 497, "ok": True}))
    shown = card(web.client.get(PAGE).text)
    assert "<dd>0 removed</dd>" in shown and "Kept:" not in shown and "497" not in shown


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
