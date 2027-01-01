"""Native Network Scan: scope, lifecycle, freshness, access, and never writing to managed records."""
import asyncio
from datetime import datetime, timedelta
from ipaddress import IPv4Network
import re
import shutil
import socket
import struct
import threading

import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.db.session import Base
from app.models.models import (
    AssetNetworkAssignment, AuditLog, DHCPLeaseHistory, DHCPRange, DNSProviderConfig, DNSRecognisedDevice, HardwareAsset, IPAddress,
    NetworkMonitor, NetworkScan, NetworkScanObservation, NetworkScanSchedule, RemoteAccess, RemoteManagerSetting, TrafficDeviceMonitoring, User,
    UserModulePermission, VLAN,
)
from app.services import network_scan, network_scan_probe
from app.services.network_scan import ScanRefused, ScanStopped, request_cancel, request_scan, run_network_scan_pass, scan_range, scan_session, vlan_network
from app.services.network_scan_probe import ScanResults
from app.services.security_centre import get_or_create_configuration
from tests.conftest import POSTGRES_URL

PAGE = "/networking/vlan-ip-manager/network-scan"
SETTINGS = "/system/site-administration/vlan-ip-manager"


@pytest.fixture(scope="module")
def empty_sqlite(tmp_path_factory):
    """One empty database file to copy, because creating every table for each test is slow."""
    path = tmp_path_factory.mktemp("scan") / "empty.db"
    engine = create_engine(f"sqlite:///{path}", poolclass=NullPool)
    Base.metadata.create_all(engine)
    engine.dispose()
    return path


@pytest.fixture(params=["sqlite", *(["postgres"] if POSTGRES_URL else [])])
def factory(request, tmp_path, monkeypatch):
    """An empty database where each session has its own connection, as in the real service."""
    monkeypatch.setattr(network_scan, "own_networks", lambda: [IPv4Network("172.30.0.0/24")])
    if request.param == "postgres":
        engine = request.getfixturevalue("security_centre_postgres_schema")
        names = list(Base.metadata.tables)
        with engine.begin() as connection:
            used = connection.execute(text(" UNION ALL ".join(f"(SELECT '{name}' FROM \"{name}\" LIMIT 1)" for name in names))).scalars().all()
            connection.execute(text("SET LOCAL session_replication_role = replica"))  # delete in any order
            for name in used:
                connection.execute(text(f'DELETE FROM "{name}"'))
            # These tests choose low ids themselves, so generated ids start higher.
            for name, start in (("network_scans", 1), ("vlans", 100), ("users", 100), ("ip_addresses", 100)):
                connection.execute(text(f"ALTER SEQUENCE {name}_id_seq RESTART WITH {start}"))
        yield sessionmaker(bind=engine, autoflush=False)
        return
    shutil.copy(request.getfixturevalue("empty_sqlite"), tmp_path / "scan.db")
    engine = create_engine(f"sqlite:///{tmp_path / 'scan.db'}", poolclass=NullPool, connect_args={"check_same_thread": False})
    event.listen(engine, "connect", lambda connection, _record: connection.execute("PRAGMA foreign_keys=ON"))
    yield sessionmaker(bind=engine, autoflush=False)
    engine.dispose()


@pytest.fixture
def lab(factory):
    with factory.begin() as db:
        db.add(User(id=1, email="admin@example.invalid", role="admin", is_active=True))
        db.add(VLAN(id=1, name="Lab", subnet_cidr="192.168.50.0/28", scan_enabled=True))
    return factory


def queue(factory, start="", end="", vlan_id=1):
    with factory() as db:
        scan = request_scan(db, db.get(VLAN, vlan_id), start, end, db.get(User, 1))
        db.commit()
        return scan.id


def finish_cooldown(factory):
    with factory.begin() as db:
        db.query(NetworkScan).update({NetworkScan.completed_at: datetime.utcnow() - timedelta(minutes=1)})


def answering(*last_octets, hostnames=None, before_end=None):
    """Fake probes: these addresses reply to a ping and every other address stays silent."""
    def probes(addresses, results, checkpoint, *, hostnames=False):
        checkpoint("ping", 0, len(addresses))
        for address in addresses:
            if int(address.rsplit(".", 1)[1]) in last_octets:
                results.replies[address] = ("icmp", 1.5)
            else:
                results.silent[address] = "no_reply"
        if hostnames:
            results.hostnames.update({address: f"host-{address.rsplit('.', 1)[1]}.lab.example" for address in results.replies})
        if before_end:
            before_end(checkpoint)
    return probes


def run(factory, monkeypatch, probes, **scope):
    finish_cooldown(factory)
    scan_id = queue(factory, **scope)
    original = network_scan.execute_scan
    with monkeypatch.context() as patch:
        patch.setattr(network_scan, "execute_scan", lambda scan, sessions: original(scan, sessions, probes=probes))
        run_network_scan_pass(factory)
    with factory() as db:
        return db.get(NetworkScan, scan_id)


def seen(factory):
    with factory() as db:
        return {row.address: row for row in db.query(NetworkScanObservation)}


# Scope

@pytest.mark.parametrize("subnet, text", [
    (None, "no subnet"), ("not-a-network", "valid subnet"), ("fd00::/64", "IPv4"), ("203.0.113.0/24", "private"),
    ("127.0.0.0/24", "private"), ("169.254.0.0/24", "private"), ("192.0.0.0/8", "private"), ("192.168.60.0/25", "overlaps Other"),
    ("172.30.0.0/16", "Kaya's own containers"),
])
def test_unsafe_subnets_are_refused(lab, subnet, text):
    with lab() as db:
        db.add(VLAN(name="Other", subnet_cidr="192.168.60.0/24"))
        db.flush()
        vlan = db.get(VLAN, 1)
        vlan.subnet_cidr = subnet
        with pytest.raises(ScanRefused, match=text):
            vlan_network(db, vlan)


@pytest.mark.parametrize("start, end, text", [
    ("192.168.0.1", "", "both"), ("x", "192.168.0.9", "valid"), ("192.168.0.9", "192.168.0.1", "before"),
    ("10.0.0.1", "10.0.0.9", "between"), ("192.168.0.0", "192.168.0.9", "between"), ("192.168.255.1", "192.168.255.255", "between"),
    ("fd00::1", "fd00::9", "between"), ("192.168.0.1", "192.168.4.1", "1,025 addresses"), ("", "", "65,534 addresses"),
])
def test_ranges_are_checked_and_never_shortened(start, end, text):
    with pytest.raises(ScanRefused, match=text):
        scan_range(IPv4Network("192.168.0.0/16"), start, end)


def test_the_limit_itself_and_small_subnets_are_allowed():
    first, last = scan_range(IPv4Network("192.168.0.0/16"), "192.168.0.1", "192.168.4.0")
    assert int(last) - int(first) + 1 == 1024
    assert [str(value) for value in scan_range(IPv4Network("10.1.1.0/24"))] == ["10.1.1.1", "10.1.1.254"]
    assert [str(value) for value in scan_range(IPv4Network("10.1.1.7/32"))] == ["10.1.1.7", "10.1.1.7"]


def test_own_networks_are_read_and_unreadable_ones_refuse(tmp_path, monkeypatch):
    table = tmp_path / "route"
    table.write_text(
        "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        "eth0 00000000 010011AC 0003 0 0 0 00000000 0 0 0\n"
        "eth0 000011AC 00000000 0001 0 0 0 0000FFFF 0 0 0\n", encoding="ascii")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda path, *args, **kwargs: real_open(table if path == "/proc/net/route" else path, *args, **kwargs))
    assert network_scan.own_networks() == [IPv4Network("172.17.0.0/16")]
    for content in ("header only\n", "header\nbroken line\n"):
        table.write_text(content, encoding="ascii")
        with pytest.raises(ScanRefused, match="own network"):
            network_scan.own_networks()
    table.unlink()
    with pytest.raises(ScanRefused, match="own network"):
        network_scan.own_networks()


def test_a_vlan_must_be_authorised(lab):
    with lab.begin() as db:
        db.get(VLAN, 1).scan_enabled = False
    with pytest.raises(ScanRefused, match="is off for Lab"):
        queue(lab)


# Lifecycle

def test_only_one_scan_runs_and_a_short_wait_follows(lab, monkeypatch):
    queue(lab)
    with pytest.raises(ScanRefused, match="Another scan"):
        queue(lab)
    with lab.begin() as db:
        assert request_cancel(db, 1).status == "cancelled"
    with pytest.raises(ScanRefused, match="just finished"):
        queue(lab)


def test_simultaneous_starts_create_one_scan(lab):
    barrier, outcomes = threading.Barrier(4), []

    def start():
        barrier.wait()
        try:
            outcomes.append(queue(lab))
        except Exception as exc:  # noqa: BLE001 - every other start must be refused
            outcomes.append(type(exc).__name__)

    threads = [threading.Thread(target=start) for _ in range(4)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    with lab() as db:
        assert db.query(NetworkScan).count() == 1
    assert sum(isinstance(item, int) for item in outcomes) == 1 and len(outcomes) == 4


def test_a_completed_scan_records_replies_only(lab, monkeypatch):
    scan = run(lab, monkeypatch, answering(1, 5))
    assert (scan.status, scan.checked, scan.responded, scan.active_slot, scan.message) == ("completed", 14, 2, None, None)
    rows = seen(lab)
    assert set(rows) == {"192.168.50.1", "192.168.50.5"}
    assert rows["192.168.50.5"].hostname is None and rows["192.168.50.5"].method == "icmp"


def test_freshness_changes_only_for_checked_addresses(lab, monkeypatch):
    run(lab, monkeypatch, answering(1, 5, 9))
    before = seen(lab)
    run(lab, monkeypatch, answering(), start="192.168.50.4", end="192.168.50.6")
    after = seen(lab)
    assert after["192.168.50.5"].last_result == "no_reply"
    assert after["192.168.50.5"].last_seen_at == before["192.168.50.5"].last_seen_at
    assert after["192.168.50.5"].last_checked_at > before["192.168.50.5"].last_checked_at
    for address in ("192.168.50.1", "192.168.50.9"):
        assert (after[address].last_result, after[address].last_checked_at) == ("responded", before[address].last_checked_at)


def test_cancelling_keeps_what_was_checked_and_nothing_else(lab, monkeypatch):
    run(lab, monkeypatch, answering(1, 9))
    before = seen(lab)

    def probes(addresses, results, checkpoint, *, hostnames):
        checkpoint("ping", 0, len(addresses))
        results.replies["192.168.50.3"] = ("tcp-refused-22", 2.0)
        with lab.begin() as db:
            request_cancel(db, db.query(NetworkScan.id).filter(NetworkScan.status == "running").scalar())
        checkpoint("ping", 3, len(addresses))
        raise AssertionError("the scan continued after it was cancelled")

    scan = run(lab, monkeypatch, probes)
    after = seen(lab)
    assert scan.status == "cancelled" and scan.active_slot is None and "192.168.50.3" in after
    assert all(after[key].last_checked_at == before[key].last_checked_at and after[key].last_result == "responded" for key in before)


@pytest.mark.parametrize("change", ["off", "subnet", "overlap", "deleted"])
def test_a_scope_change_during_a_scan_saves_nothing(lab, monkeypatch, change):
    def alter(_checkpoint):
        with lab.begin() as db:
            vlan = db.get(VLAN, 1)
            if change == "off":
                vlan.scan_enabled = False
            elif change == "subnet":
                vlan.subnet_cidr = "192.168.51.0/28"
            elif change == "overlap":
                db.add(VLAN(name="Second", subnet_cidr="192.168.50.0/24"))
            else:
                db.delete(vlan)

    scan = run(lab, monkeypatch, answering(1, 5, before_end=alter))
    assert seen(lab) == {}
    if change == "deleted":
        assert scan is None
    else:
        assert scan.status == "failed" and "Nothing from this scan was saved" in scan.message


def test_a_changed_scope_also_stops_the_probes(lab, monkeypatch):
    def alter(checkpoint):
        with lab.begin() as db:
            db.get(VLAN, 1).scan_enabled = False
        with pytest.raises(ScanStopped):
            checkpoint("tcp", 0, 1)
        raise ScanStopped("failed", "stopped", save=False)

    assert run(lab, monkeypatch, answering(1, before_end=alter)).status == "failed"


def test_partial_failed_and_crashed_scans_are_told_apart(lab, monkeypatch):
    def blocked(count):
        def probes(addresses, results, checkpoint, *, hostnames):
            for index, address in enumerate(addresses):
                if index < count:
                    results.errors[address] = "error"
                else:
                    results.silent[address] = "no_reply"
        return probes

    def crash(*_args, **_kwargs):
        raise RuntimeError("synthetic")

    partial = run(lab, monkeypatch, blocked(3))
    assert partial.status == "partial" and "3 of 14 addresses" in partial.message and partial.checked == 11
    failed = run(lab, monkeypatch, blocked(14))
    assert failed.status == "failed" and "no network route" in failed.message
    crashed = run(lab, monkeypatch, crash)
    assert crashed.status == "failed" and "synthetic" not in crashed.message and crashed.active_slot is None


def test_an_error_does_not_change_an_earlier_observation(lab, monkeypatch):
    run(lab, monkeypatch, answering(5))
    before = seen(lab)["192.168.50.5"]

    def probes(addresses, results, checkpoint, *, hostnames):
        results.errors.update(dict.fromkeys(addresses, "error"))

    run(lab, monkeypatch, probes)
    after = seen(lab)["192.168.50.5"]
    assert (after.last_result, after.last_checked_at) == ("responded", before.last_checked_at)


def test_a_scan_lost_in_a_restart_is_closed_and_frees_the_slot(lab):
    scan_id = queue(lab)
    with lab.begin() as db:
        db.query(NetworkScan).update({NetworkScan.status: "running", NetworkScan.heartbeat_at: datetime.utcnow() - timedelta(minutes=5)})
    assert run_network_scan_pass(lab) is None
    with lab() as db:
        scan = db.get(NetworkScan, scan_id)
        assert scan.status == "interrupted" and scan.active_slot is None
    finish_cooldown(lab)
    assert queue(lab) != scan_id


def test_shutdown_stops_a_running_scan_without_saving(lab, monkeypatch):
    def stop(checkpoint):
        network_scan.stop_worker()
        checkpoint("tcp", 0, 1)

    try:
        scan = run(lab, monkeypatch, answering(1, before_end=stop))
    finally:
        network_scan._stopping.clear()
    assert scan.status == "interrupted" and seen(lab) == {}


def test_no_database_connection_is_open_while_probing(lab, monkeypatch):
    engine, open_connections = lab.kw["bind"], []
    event.listen(engine, "checkout", lambda *_: open_connections.append(1))
    event.listen(engine, "checkin", lambda *_: open_connections.pop())
    held = []
    run(lab, monkeypatch, answering(1, before_end=lambda _checkpoint: held.append(len(open_connections))))
    assert held == [0]


def test_old_scans_are_removed(lab, monkeypatch):
    monkeypatch.setattr(network_scan, "SCANS_KEPT_PER_VLAN", 2)
    for _ in range(4):
        run(lab, monkeypatch, answering(1))
    with lab() as db:
        assert [row.id for row in db.query(NetworkScan).order_by(NetworkScan.id)] == [3, 4]


def test_scans_cancelled_before_they_start_count_towards_the_history_limit(lab, monkeypatch):
    monkeypatch.setattr(network_scan, "SCANS_KEPT_PER_VLAN", 2)
    for _ in range(4):
        finish_cooldown(lab)
        scan_id = queue(lab)
        with lab.begin() as db:
            request_cancel(db, scan_id)
    with lab() as db:
        assert db.query(NetworkScan).count() == 2


def test_saved_addresses_are_limited_without_removing_earlier_ones(lab, monkeypatch):
    monkeypatch.setattr(network_scan, "ADDRESSES_KEPT_PER_VLAN", 3)
    run(lab, monkeypatch, answering(1, 2))
    scan = run(lab, monkeypatch, answering(2, 3, 4, 5))
    assert set(seen(lab)) == {"192.168.50.1", "192.168.50.2", "192.168.50.3"}
    assert scan.status == "completed" and "2 new addresses weren't saved" in scan.message


def test_never_deleting_results_does_not_lift_the_limit(lab, monkeypatch):
    monkeypatch.setattr(network_scan, "ADDRESSES_KEPT_PER_VLAN", 2)
    with lab.begin() as db:
        db.add(RemoteManagerSetting(key=network_scan.KEEP_SETTING, value="0"))
    run(lab, monkeypatch, answering(1, 2))
    age(lab, 400, last_result="no_reply", dismissed_at=datetime.utcnow())
    assert network_scan.delete_old_observations(lab) == 0
    scan = run(lab, monkeypatch, answering(2, 3, 4))
    rows = seen(lab)
    assert set(rows) == {"192.168.50.1", "192.168.50.2"} and "2 new addresses weren't saved" in scan.message
    # A known address is refreshed even at the limit.
    recent = datetime.utcnow() - timedelta(minutes=5)
    assert rows["192.168.50.2"].last_result == "responded" and rows["192.168.50.2"].last_seen_at > recent
    assert rows["192.168.50.1"].last_seen_at < recent


def test_names_are_looked_up_only_when_the_setting_is_on(lab, monkeypatch):
    run(lab, monkeypatch, answering(5))
    assert seen(lab)["192.168.50.5"].hostname is None
    with lab.begin() as db:
        db.add(RemoteManagerSetting(key=network_scan.HOSTNAME_SETTING, value="1"))
    run(lab, monkeypatch, answering(5))
    assert seen(lab)["192.168.50.5"].hostname == "host-5.lab.example"


# Automatic scans

def schedule(factory, hours=24, start="", end="", vlan_id=1):
    with factory() as db:
        network_scan.save_schedule(db, db.get(VLAN, vlan_id), hours, start, end)
        db.commit()


def saved_schedule(factory, vlan_id=1):
    with factory() as db:
        return db.get(NetworkScanSchedule, vlan_id)


def automatic_pass(factory, monkeypatch, probes, **options):
    finish_cooldown(factory)
    original = network_scan.execute_scan
    with monkeypatch.context() as patch:
        patch.setattr(network_scan, "execute_scan", lambda scan, sessions: original(scan, sessions, probes=probes))
        return run_network_scan_pass(factory, **options)


def set_next_run(factory, when, vlan_id=1):
    with factory.begin() as db:
        db.query(NetworkScanSchedule).filter_by(vlan_id=vlan_id).update({NetworkScanSchedule.next_run_at: when})


def test_nothing_runs_automatically_until_it_is_turned_on(lab, monkeypatch):
    assert automatic_pass(lab, monkeypatch, answering(1)) is None
    with lab() as db:
        assert db.query(NetworkScan).count() == db.query(NetworkScanSchedule).count() == 0


def test_a_due_schedule_runs_once_and_keeps_its_time_of_day(lab, monkeypatch):
    schedule(lab, start="192.168.50.1", end="192.168.50.5")
    assert automatic_pass(lab, monkeypatch, answering(1), automatic=False) is None  # Kaya is still starting
    # Kaya was off for more than three days: one scan makes up for it.
    due = (datetime.utcnow() - timedelta(days=3, hours=5)).replace(microsecond=0)
    set_next_run(lab, due)
    assert automatic_pass(lab, monkeypatch, answering(1)) == "completed"
    assert automatic_pass(lab, monkeypatch, answering(1)) is None
    assert saved_schedule(lab).next_run_at == due + timedelta(days=4)
    with lab() as db:
        scan = db.query(NetworkScan).one()
        assert (scan.trigger, scan.requested_by, scan.total) == ("automatic", None, 5)


def test_a_larger_subnet_needs_a_range_and_is_never_shortened(lab, monkeypatch):
    with lab.begin() as db:
        db.get(VLAN, 1).subnet_cidr = "10.20.0.0/16"
    with pytest.raises(ScanRefused, match="65,534 addresses"):
        schedule(lab)
    schedule(lab, start="10.20.3.1", end="10.20.3.9")
    # Widening it behind the schedule's back also runs nothing, and says why.
    with lab.begin() as db:
        db.query(NetworkScanSchedule).update({"start_address": "", "end_address": ""})
    assert automatic_pass(lab, monkeypatch, answering(1)) is None
    row = saved_schedule(lab)
    assert "65,534 addresses" in row.skip_reason and row.next_run_at > datetime.utcnow()
    with lab() as db:
        assert db.query(NetworkScan).count() == 0


@pytest.mark.parametrize("hours, match", [(1, "how often"), (-1, "how often"), (24, "is off for Lab")])
def test_invalid_schedules_are_refused(lab, hours, match):
    if hours == 24:
        with lab.begin() as db:
            db.get(VLAN, 1).scan_enabled = False
    with pytest.raises(ScanRefused, match=match):
        schedule(lab, hours)


def test_a_schedule_waits_for_another_scan_and_recovers_from_a_refusal(lab, monkeypatch):
    schedule(lab)
    due = saved_schedule(lab).next_run_at
    with lab.begin() as db:
        db.add(VLAN(id=2, name="Second", subnet_cidr="192.168.60.0/28", scan_enabled=True))
        db.add(NetworkScan(vlan_id=1, subnet_cidr="192.168.50.0/28", start_address="192.168.50.1", end_address="192.168.50.14", status="running", active_slot="scan", total=14, heartbeat_at=datetime.utcnow()))
    assert automatic_pass(lab, monkeypatch, answering(1)) is None
    assert saved_schedule(lab).next_run_at == due and saved_schedule(lab).skip_reason is None
    with lab.begin() as db:
        db.query(NetworkScan).delete()
        db.get(VLAN, 2).subnet_cidr = "192.168.50.0/24"
    assert automatic_pass(lab, monkeypatch, answering(1)) is None
    assert "overlaps Second" in saved_schedule(lab).skip_reason
    with lab.begin() as db:
        db.get(VLAN, 2).subnet_cidr = "192.168.60.0/28"
    set_next_run(lab, due)
    assert automatic_pass(lab, monkeypatch, answering(1)) == "completed"
    assert saved_schedule(lab).skip_reason is None


def test_schedules_take_turns(lab, monkeypatch):
    with lab.begin() as db:
        db.add(VLAN(id=2, name="Second", subnet_cidr="192.168.60.0/28", scan_enabled=True))
    schedule(lab, vlan_id=2)
    schedule(lab, vlan_id=1)
    assert [automatic_pass(lab, monkeypatch, answering(1)) for _ in range(3)] == ["completed", "completed", None]
    with lab() as db:
        assert [row.vlan_id for row in db.query(NetworkScan).order_by(NetworkScan.id)] == [2, 1]


def test_diagnostics_say_what_needs_attention(lab, monkeypatch):
    schedule(lab)
    now = datetime.utcnow()

    def problem(at=now):
        with lab() as db:
            return network_scan.schedule_rows(db, at)[0]["problem"]

    assert problem() is None
    assert "late" in problem(now + timedelta(hours=2))
    def fail(addresses, results, checkpoint, *, hostnames):
        results.errors.update(dict.fromkeys(addresses, "error"))
    automatic_pass(lab, monkeypatch, fail)
    assert "Last automatic scan: failed" in problem() and "no network route" in problem()
    with lab() as db:
        assert network_scan.worker_problem(db, datetime.utcnow()) is None
        assert "isn't responding" in network_scan.worker_problem(db, datetime.utcnow() + timedelta(minutes=6))


def test_scans_use_their_own_thread_and_wait_after_a_start(monkeypatch):
    calls = []

    def fake_pass(*, automatic):
        calls.append((threading.current_thread().name, automatic))

    monkeypatch.setattr(network_scan, "run_network_scan_pass", fake_pass)

    async def main():
        task = asyncio.create_task(network_scan.network_scan_loop())
        while not calls:
            await asyncio.sleep(0.01)
        task.cancel()

    asyncio.run(main())
    assert calls[0][0].startswith("network-scan") and calls[0][1] is False


# Old, dismissed and deleted observations

def age(factory, days, **values):
    """Move what is known about every address into the past."""
    with factory.begin() as db:
        then = datetime.utcnow() - timedelta(days=days)
        db.query(NetworkScanObservation).update({"first_seen_at": then, "last_seen_at": then, "last_checked_at": then, **values})


def test_retention_deletes_only_what_was_checked_again_without_a_reply(lab, monkeypatch):
    run(lab, monkeypatch, answering(1, 5, 9))
    age(lab, 100)
    assert network_scan.delete_old_observations(lab) == 0  # old, but never checked again
    run(lab, monkeypatch, answering(), start="192.168.50.5", end="192.168.50.5")
    before = contents(lab)
    assert network_scan.delete_old_observations(lab) == 1
    assert set(seen(lab)) == {"192.168.50.1", "192.168.50.9"} and contents(lab) == before


@pytest.mark.parametrize("value, left", [("0", 1), ("365", 1), ("90", 0), ("30", 0), ("-5", 0), ("junk", 0)])
def test_the_retention_setting_is_followed(lab, monkeypatch, value, left):
    run(lab, monkeypatch, answering(5))
    age(lab, 100, last_result="no_reply")
    with lab.begin() as db:
        db.add(RemoteManagerSetting(key=network_scan.KEEP_SETTING, value=value))
    network_scan.delete_old_observations(lab)
    assert len(seen(lab)) == left


@pytest.mark.parametrize("ending", ["cancelled", "interrupted", "failed"])
def test_unfinished_scans_make_nothing_stale(lab, monkeypatch, ending):
    run(lab, monkeypatch, answering(1, 5))
    age(lab, 100)
    before = {key: (row.last_result, row.last_checked_at, row.last_seen_at) for key, row in seen(lab).items()}

    def probes(addresses, results, checkpoint, *, hostnames):
        if ending == "cancelled":
            raise ScanStopped("cancelled", "stopped", save=True)
        if ending == "interrupted":
            results.silent.update(dict.fromkeys(addresses, "no_reply"))
            raise ScanStopped("interrupted", "stopped", save=False)
        raise RuntimeError("synthetic")

    assert run(lab, monkeypatch, probes).status == ending
    network_scan.delete_old_observations(lab)
    assert {key: (row.last_result, row.last_checked_at, row.last_seen_at) for key, row in seen(lab).items()} == before


def test_a_dismissed_address_keeps_its_history_and_a_deleted_one_starts_again(lab, monkeypatch):
    run(lab, monkeypatch, answering(5, 6))
    age(lab, 10)
    first = seen(lab)["192.168.50.5"].first_seen_at
    with lab() as db:
        ids = {row.address: row.id for row in db.query(NetworkScanObservation)}
        network_scan.change_observations(db, db.get(VLAN, 1), [ids["192.168.50.5"]], "dismiss")
        network_scan.change_observations(db, db.get(VLAN, 1), [ids["192.168.50.6"]], "delete")
        db.commit()
    run(lab, monkeypatch, answering(5, 6))
    after = seen(lab)
    assert after["192.168.50.5"].dismissed_at and after["192.168.50.5"].first_seen_at == first
    assert after["192.168.50.6"].dismissed_at is None and after["192.168.50.6"].first_seen_at > first


def test_deleting_while_a_scan_saves_waits_and_both_succeed(lab, monkeypatch):
    run(lab, monkeypatch, answering(5))
    row_id, original, threads = seen(lab)["192.168.50.5"].id, network_scan._save_observations, []

    def delete():
        with lab() as db:
            network_scan.change_observations(db, db.get(VLAN, 1), [row_id], "delete")
            db.commit()

    def save(*args):
        threads.append(threading.Thread(target=delete))
        threads[0].start()
        threads[0].join(0.5)
        assert threads[0].is_alive()  # it waits for the scan to finish saving
        return original(*args)

    monkeypatch.setattr(network_scan, "_save_observations", save)
    assert run(lab, monkeypatch, answering(5)).status == "completed"
    threads[0].join(10)
    assert seen(lab) == {}


# Managed records

def seed_managed(factory):
    now = datetime(2026, 1, 1)
    with factory.begin() as db:
        db.add_all([
            IPAddress(id=1, address="192.168.50.5", vlan_id=1, name="Printer", mac_address="02:00:5e:00:00:05"),
            IPAddress(id=2, address="192.168.50.6", name="No VLAN"),
            HardwareAsset(id=1, name="Synthetic printer", status="In use"),
            DHCPRange(id=1, name="Lab pool", vlan_id=1, start_address="192.168.50.8", end_address="192.168.50.12"),
            DNSProviderConfig(id=1, name="Synthetic DNS", base_url="http://198.51.100.20"),
        ])
        db.flush()
        db.add(DNSRecognisedDevice(
            id=1, provider_id=1, logical_provider_key="synthetic", identity_type="mac", identity_value="02:00:5e:00:00:05", hostname="printer",
            current_ip="192.168.50.5", mac_address="02:00:5e:00:00:05", normalised_mac="02:00:5e:00:00:05", first_seen_at=now, last_seen_at=now,
            linked_ip_record_id=1,
        ))
        db.flush()
        db.add_all([
            AssetNetworkAssignment(asset_id=1, ip_address_id=1, vlan_id=1, address="192.168.50.5", address_family=4, started_at=now, provenance="synthetic", status="confirmed"),
            DHCPLeaseHistory(provider_id=1, dhcp_range_id=1, ip_address="192.168.50.9", mac_address="02:00:5e:00:00:09", first_seen_at=now, last_seen_at=now, is_active=True),
            NetworkMonitor(ip_address_id=1, is_enabled=True),
            RemoteAccess(ip_address_id=1, protocol="ssh", port=22, is_enabled=True),
            TrafficDeviceMonitoring(ip_address_id=1, is_enabled=True),
        ])


def contents(factory):
    """Every row of every table that a scan must not touch."""
    with factory() as db:
        return {
            name: sorted(repr(tuple(row)) for row in db.execute(select(table)))
            for name, table in Base.metadata.tables.items() if not name.startswith("network_scan")
        }


def test_repeated_scans_change_no_other_table(lab, monkeypatch):
    seed_managed(lab)
    before = contents(lab)
    assert sum(map(bool, before.values())) >= 12
    everything = tuple(range(1, 15))
    for replies in (everything, (), (5, 6), everything):
        assert run(lab, monkeypatch, answering(*replies)).status == "completed"
    run(lab, monkeypatch, answering(5), start="192.168.50.5", end="192.168.50.5")
    assert contents(lab) == before


@pytest.mark.parametrize("statement", [
    "UPDATE ip_addresses SET name = 'x'", "INSERT INTO vlans (name) VALUES ('x')", "DELETE FROM hardware_assets",
    "WITH gone AS (DELETE FROM vlans RETURNING id) SELECT * FROM gone", "UPDATE network_scans_copy SET id = 1", "TRUNCATE ip_addresses",
    "/* note */ DELETE FROM ip_addresses", "DROP TABLE ip_addresses", "UPDATE vlans SET scan_enabled = true",
])
def test_the_scan_connection_refuses_other_writes(lab, statement):
    with pytest.raises(PermissionError, match="only to its own tables"), scan_session(lab) as db:
        db.execute(text(statement))
    with pytest.raises(PermissionError), scan_session(lab) as db:
        db.add(IPAddress(address="192.168.50.7", vlan_id=1))
        db.commit()
    with lab() as db:
        db.add(IPAddress(address="192.168.50.7", vlan_id=1))  # ordinary sessions are not affected
        db.commit()


# Pages

@pytest.fixture
def web(lab, monkeypatch):
    from fastapi import FastAPI
    from fastapi.responses import PlainTextResponse
    from fastapi.testclient import TestClient
    from starlette.middleware.sessions import SessionMiddleware

    import app.main  # noqa: F401 - registers the template globals
    from app.db.session import get_db
    from app.routers import admin, auth, ip_addresses
    from app.routers import network_scan as router

    with lab.begin() as db:
        db.add_all([User(id=2, email="editor@example.invalid", role="editor", is_active=True), User(id=3, email="viewer@example.invalid", role="viewer", is_active=True), User(id=4, email="none@example.invalid", role="admin", is_active=True)])
        db.flush()
        db.add_all(UserModulePermission(user_id=number, module_key="vlan_ip_manager", allowed=True) for number in (1, 2, 3))
    seed_managed(lab)
    application = FastAPI()
    application.add_middleware(SessionMiddleware, secret_key="synthetic-session-key-for-tests-only")
    for item in (router.router, ip_addresses.router, admin.router):
        application.include_router(item)

    def sessions():
        with lab() as db:
            yield db

    application.dependency_overrides[get_db] = sessions
    application.add_api_route("/static/{path:path}", lambda: {}, name="static")
    application.add_api_route("/manifest", lambda: {}, name="manifest")
    application.add_exception_handler(PermissionError, lambda request, exc: PlainTextResponse("Forbidden", status_code=403))
    client = TestClient(application, follow_redirects=False)
    client.user_id = 1
    monkeypatch.setattr(auth, "current_user", lambda _connection, db: db.get(User, client.user_id))
    client.factory = lab

    def post(path, page=PAGE, **data):
        token = re.search(r'name="csrf_token" value="([^"]+)"', client.get(page).text).group(1)
        return client.post(path, data={"csrf_token": token, **data})

    client.submit = post
    return client


def test_an_administrator_starts_and_cancels_a_scan_with_audit_records(web):
    assert web.submit(f"{PAGE}/start", vlan_id=1).status_code == 303
    status = web.get(f"{PAGE}/status")
    assert status.headers["cache-control"] == "no-store"
    assert status.json()["active"]["title"] == "Waiting to start"
    page = web.get(f"{PAGE}?vlan_id=1").text
    assert "Cancel scan" in page and 'data-active="1"' in page
    assert web.submit(f"{PAGE}/1/cancel").status_code == 303
    assert web.submit(f"{PAGE}/1/cancel").status_code == 303  # a second click changes nothing
    assert web.get(f"{PAGE}/status").json() == {"active": None}
    with web.factory() as db:
        rows = db.query(AuditLog).filter_by(entity="network_scan").order_by(AuditLog.id).all()
        assert [row.action for row in rows] == ["start", "cancel"]
        assert '"from":"192.168.50.1"' in rows[0].metadata_json and rows[0].user_id == 1


@pytest.mark.parametrize("user_id, sees", [(2, True), (3, True), (4, False)])
def test_only_administrators_with_module_access_control_scans(web, user_id, sees):
    token = re.search(r'name="csrf_token" value="([^"]+)"', web.get(PAGE).text).group(1)
    web.submit(f"{PAGE}/start", vlan_id=1)
    web.user_id = user_id
    page = web.get(PAGE)
    assert page.status_code == web.get(f"{PAGE}/status").status_code == (200 if sees else 403)
    assert "Start scan" not in page.text and "Cancel scan" not in page.text
    assert web.post(f"{PAGE}/start", data={"csrf_token": token, "vlan_id": 1}).status_code == 403
    assert web.post(f"{PAGE}/1/cancel", data={"csrf_token": token}).status_code == 403
    with web.factory() as db:
        assert db.query(NetworkScan).one().status == "queued"


def test_forged_and_invalid_requests_are_refused(web):
    for token in ("", "wrong"):
        assert web.post(f"{PAGE}/start", data={"csrf_token": token, "vlan_id": 1}).status_code in {400, 403, 422}
    assert web.submit(f"{PAGE}/start", vlan_id=99).status_code == 404
    assert web.submit(f"{PAGE}/start", vlan_id="1 OR 1=1").status_code == 422
    assert web.submit(f"{PAGE}/start", vlan_id=1, start_address="1" * 46, end_address="x").status_code == 422
    refused = web.submit(f"{PAGE}/start", vlan_id=1, start_address="8.8.8.8", end_address="<script>x</script>")
    assert refused.status_code == 409 and "<script>x" not in refused.text and "data-scan-error" in refused.text
    assert web.submit(f"{PAGE}/99/cancel").status_code == 404
    assert web.get(f"{PAGE}?vlan_id=99").status_code == 404
    with web.factory() as db:
        assert db.query(NetworkScan).count() == 0


REDIRECTS = {
    "start": ({}, "vlan_id=1"),
    "schedule": ({"interval_hours": 24}, "vlan_id=1&notice=schedule-on"),
    "observations": ({"action": "dismiss", "view": "stale"}, "vlan_id=1&view=stale&notice=nothing"),
}


@pytest.mark.parametrize("route", REDIRECTS)
def test_changes_return_to_the_stored_vlan(web, monkeypatch, route):
    from app.routers import network_scan as router
    data, query = REDIRECTS[route]
    monkeypatch.setattr(router, "_vlan", lambda db, _requested: db.get(VLAN, 1))
    answer = web.submit(f"{PAGE}/{route}", vlan_id=7, **data)
    assert (answer.status_code, answer.headers["location"]) == (303, f"{PAGE}?{query}")


@pytest.mark.parametrize("value", ["//evil.example", "https://evil.example", "1//evil.example", "1&next=//evil.example", "1\r\nLocation: https://evil.example", "-1", "1.5", "99"])
@pytest.mark.parametrize("route, field", [("start", "vlan_id"), ("schedule", "vlan_id"), ("observations", "vlan_id"), ("observations", "view"), ("observations", "action")])
def test_a_request_cannot_choose_where_it_returns_to(web, route, field, value):
    before = contents(web.factory)
    answer = web.submit(f"{PAGE}/{route}", **{"vlan_id": 1, **REDIRECTS[route][0], field: value})
    assert answer.status_code == (404 if (field, value) == ("vlan_id", "99") else 422)
    assert "location" not in answer.headers and contents(web.factory) == before
    with web.factory() as db:
        assert db.query(NetworkScan).count() == db.query(NetworkScanSchedule).count() == 0


@pytest.mark.parametrize("view", ["", "no-reply", "stale", "dismissed"])
@pytest.mark.parametrize("action", ["dismiss", "restore", "delete"])
def test_result_changes_keep_the_filter_and_say_what_was_done(web, monkeypatch, view, action):
    run(web.factory, monkeypatch, answering(9))
    if action == "restore":
        with web.factory.begin() as db:
            db.query(NetworkScanObservation).update({"dismissed_at": datetime.utcnow()})
    answer = web.submit(f"{PAGE}/observations", vlan_id=1, action=action, view=view, selected_ids=seen(web.factory)["192.168.50.9"].id)
    assert answer.headers["location"] == f"{PAGE}?vlan_id=1&view={view}&notice={action}"
    assert web.get(answer.headers["location"]).status_code == 200


def test_an_unaudited_start_is_not_saved(web, monkeypatch):
    from app.routers import network_scan as router
    monkeypatch.setattr(router, "write_audit", lambda *args, **kwargs: None)
    assert web.submit(f"{PAGE}/start", vlan_id=1).status_code == 503
    with web.factory() as db:
        assert db.query(NetworkScan).count() == 0


def test_results_are_compared_with_records_without_changing_them(web, monkeypatch):
    run(web.factory, monkeypatch, answering(3, 5, 6, 9))
    with web.factory.begin() as db:
        db.add(RemoteManagerSetting(key=network_scan.HOSTNAME_SETTING, value="1"))
        db.query(NetworkScanObservation).filter_by(address="192.168.50.5").update({"hostname": "<img src=x>.example"})
    before = contents(web.factory)
    page = web.get(f"{PAGE}?vlan_id=1").text
    rows = {re.search(r"192\.168\.50\.\d+", row).group(): row for row in re.findall(r"<tr data-scan-state.*?</tr>", page, re.S)}
    assert "Managed" in rows["192.168.50.5"] and "The record is named Printer" in rows["192.168.50.5"]
    assert "<img src=x>" not in page
    assert "Needs review" in rows["192.168.50.6"] and "has no VLAN" in rows["192.168.50.6"]
    assert "Not managed" in rows["192.168.50.9"] and "In DHCP range Lab pool" in rows["192.168.50.9"]
    assert "Create record" in rows["192.168.50.3"] and "DHCP" not in rows["192.168.50.3"]
    assert contents(web.factory) == before


def test_create_record_only_fills_in_the_ordinary_form(web, monkeypatch):
    run(web.factory, monkeypatch, answering(3, 5, 9))
    before = contents(web.factory)
    ids = {address: row.id for address, row in seen(web.factory).items()}
    form = web.get(f"/networking/vlan-ip-manager/new?scan_observation_id={ids['192.168.50.3']}").text
    assert 'value="192.168.50.3"' in form and re.search(r'<option value="1" selected>Lab', form) and re.search(r'<option value="Static" selected', form)
    assert re.search(r'name="mac_address"[^>]*value=""', form) and "can&#39;t show which device" in form or "can't show which device" in form
    dynamic = web.get(f"/networking/vlan-ip-manager/new?scan_observation_id={ids['192.168.50.9']}").text
    assert re.search(r'<option value="Dynamic" selected', dynamic) and "inside Lab pool" in dynamic
    managed = web.get(f"/networking/vlan-ip-manager/new?scan_observation_id={ids['192.168.50.5']}")
    assert managed.headers["location"].endswith("/vlan-ip-manager/1")
    assert contents(web.factory) == before
    web.user_id = 3
    assert web.get(f"/networking/vlan-ip-manager/new?scan_observation_id={ids['192.168.50.3']}").status_code == 403


def test_many_results_are_paged(web):
    now = datetime(2026, 1, 1)
    with web.factory.begin() as db:
        db.add_all(NetworkScanObservation(vlan_id=1, address=f"10.9.{number // 256}.{number % 256}", address_number=number, method="icmp", first_seen_at=now, last_seen_at=now, last_checked_at=now) for number in range(450))
    last = web.get(f"{PAGE}?vlan_id=1&page=99").text
    assert "401–450 of 450" in last and last.count("data-scan-state") == 50


def save_schedule_form(web, **fields):
    return web.submit(f"{PAGE}/schedule", **{"vlan_id": 1, "interval_hours": 24, **fields})


def test_an_administrator_sets_up_automatic_scans(web):
    assert "Automatic scans are off for Lab" in web.get(PAGE).text
    response = save_schedule_form(web, schedule_start="192.168.50.2", schedule_end="192.168.50.9")
    assert response.status_code == 303 and "Automatic scans are on" in web.get(response.headers["location"]).text
    due = saved_schedule(web.factory).next_run_at
    save_schedule_form(web, schedule_start="192.168.50.2", schedule_end="192.168.50.9")
    assert saved_schedule(web.factory).next_run_at == due  # saving the same again doesn't start another scan
    refused = save_schedule_form(web, schedule_start="10.0.0.1", schedule_end="<b>x</b>")
    assert refused.status_code == 409 and "<b>x" not in refused.text and 'value="10.0.0.1"' in refused.text
    save_schedule_form(web, interval_hours=0)
    assert saved_schedule(web.factory) is None
    with web.factory() as db:
        rows = db.query(AuditLog).filter_by(entity="network_scan_schedule").order_by(AuditLog.id).all()
        assert len(rows) == 2 and '"after":{"every_hours":24,"from":"192.168.50.2","to":"192.168.50.9"}' in rows[0].metadata_json


@pytest.mark.parametrize("user_id, can_change", [(2, True), (3, False), (4, False)])
def test_roles_for_schedules_and_results(web, monkeypatch, user_id, can_change):
    run(web.factory, monkeypatch, answering(5))
    row_id = seen(web.factory)["192.168.50.5"].id
    token = re.search(r'name="csrf_token" value="([^"]+)"', web.get(PAGE).text).group(1)
    web.user_id = user_id
    page = web.get(PAGE).text
    assert "data-schedule-form" not in page and "data-scan-delete" not in page and ('value="dismiss"' in page) is can_change
    assert web.post(f"{PAGE}/schedule", data={"csrf_token": token, "vlan_id": 1, "interval_hours": 24}).status_code == 403
    assert web.post(SETTINGS, data={"csrf_token": token, "admin_action": "update_network_scan", "network_scan_keep_days": "0"}).status_code == 403

    def act(action):
        status = web.post(f"{PAGE}/observations", data={"csrf_token": token, "vlan_id": 1, "action": action, "selected_ids": [row_id]}).status_code
        return status, bool(seen(web.factory)["192.168.50.5"].dismissed_at)

    allowed = 303 if can_change else 403
    assert act("dismiss") == (allowed, can_change)
    assert act("delete") == (403, can_change)  # only an administrator can delete
    assert act("restore") == (allowed, False)
    assert web.get(f"/networking/vlan-ip-manager/new?scan_observation_id={row_id}").status_code in ((303,) if can_change else (403,))
    assert saved_schedule(web.factory) is None
    with web.factory() as db:
        assert not db.query(RemoteManagerSetting).filter_by(key=network_scan.KEEP_SETTING).count()
        assert db.query(AuditLog).filter_by(entity="network_scan_observation").count() == (2 if can_change else 0)


def test_dismissing_restoring_and_deleting_change_only_scan_results(web, monkeypatch):
    with web.factory.begin() as db:
        db.add(VLAN(id=2, name="Second", subnet_cidr="192.168.60.0/28", scan_enabled=True))
        db.flush()
        now = datetime.utcnow()
        db.add(NetworkScanObservation(vlan_id=2, address="192.168.60.5", address_number=1, method="icmp", first_seen_at=now, last_seen_at=now, last_checked_at=now))
    run(web.factory, monkeypatch, answering(3, 5, 9))
    ids = {address: row.id for address, row in seen(web.factory).items()}
    with web.factory.begin() as db:
        get_or_create_configuration(db)  # Kaya's pages create this default row on first use
    before = {name: rows for name, rows in contents(web.factory).items() if name != "audit_logs"}

    def act(action, *addresses, **extra):
        return web.submit(f"{PAGE}/observations", vlan_id=1, action=action, selected_ids=[ids[item] for item in addresses], **extra)

    def listed(view=""):
        return set(re.findall(r'<td class="mono">(192\.168\.\d+\.\d+)<', web.get(f"{PAGE}?vlan_id=1&view={view}").text))

    act("dismiss", "192.168.50.5", "192.168.60.5")
    assert listed() == {"192.168.50.3", "192.168.50.9"} and listed("dismissed") == {"192.168.50.5"}
    act("restore", "192.168.50.5")
    assert len(listed()) == 3
    act("delete", "192.168.50.5", "192.168.60.5")  # the second belongs to another VLAN, so it stays
    assert set(seen(web.factory)) == {"192.168.50.3", "192.168.50.9", "192.168.60.5"} and seen(web.factory)["192.168.60.5"].dismissed_at is None
    assert "Nothing was changed" in web.get(act("delete").headers["location"]).text
    assert {name: rows for name, rows in contents(web.factory).items() if name != "audit_logs"} == before
    with web.factory() as db:
        rows = db.query(AuditLog).filter_by(entity="network_scan_observation").order_by(AuditLog.id).all()
        assert [row.action for row in rows] == ["dismiss", "restore", "delete"] and '"addresses":["192.168.50.5"]' in rows[2].metadata_json
    assert act("adopt", "192.168.50.3").status_code == 422
    assert web.submit(f"{PAGE}/observations", vlan_id=1, action="delete", selected_ids=["1 OR 1=1"]).status_code == 422
    assert web.submit(f"{PAGE}/observations", vlan_id=1, action="delete", selected_ids=list(range(1, 202))).status_code == 422
    assert web.post(f"{PAGE}/observations", data={"csrf_token": "wrong", "vlan_id": 1, "action": "delete", "selected_ids": [ids["192.168.50.3"]]}).status_code in {400, 403}
    assert web.post(f"{PAGE}/schedule", data={"csrf_token": "wrong", "vlan_id": 1, "interval_hours": 24}).status_code in {400, 403}


@pytest.mark.parametrize("path, data", [("schedule", {"interval_hours": 24}), ("observations", {"action": "delete"})])
def test_an_unaudited_change_is_not_saved(web, monkeypatch, path, data):
    from app.routers import network_scan as router
    run(web.factory, monkeypatch, answering(5))
    monkeypatch.setattr(router, "write_audit", lambda *args, **kwargs: None)
    assert web.submit(f"{PAGE}/{path}", vlan_id=1, selected_ids=[seen(web.factory)["192.168.50.5"].id], **data).status_code == 503
    assert len(seen(web.factory)) == 1 and saved_schedule(web.factory) is None


def test_stale_addresses_and_history_are_shown(web, monkeypatch):
    run(web.factory, monkeypatch, answering(3, 5, 9))
    age(web.factory, 8)
    run(web.factory, monkeypatch, answering(3), start="192.168.50.3", end="192.168.50.5")
    stale = web.get(f"{PAGE}?vlan_id=1&view=stale").text
    assert re.findall(r'<td class="mono">(192[\d.]+)<', stale) == ["192.168.50.5"] and "Stale</span>" in stale
    page = web.get(f"{PAGE}?vlan_id=1").text
    assert "Scan history (2)" in page and "3 of 3" in page and "By an administrator" in page
    assert web.get(f"{PAGE}?vlan_id=1&view=x").status_code == 422


# Settings

def save_vlan(web, **fields):
    response = web.submit(SETTINGS, admin_action="update_vlan:1", **{"vlan_name_1": "Lab", "vlan_subnet_1": "192.168.50.0/28", **fields})
    assert response.status_code == 303
    notice = re.search(r"data-vlan-notice>([^<]+)<", web.get(response.headers["location"]).text)
    return notice.group(1) if notice else ""


def test_permission_to_scan_is_off_by_default_and_audited(web):
    web.submit(SETTINGS, admin_action="create_vlan", vlan_name="New", vlan_subnet="192.168.70.0/24", vlan_scan="1")
    assert save_vlan(web) == ""
    with web.factory() as db:
        assert db.query(VLAN).filter_by(name="New").one().scan_enabled is False
        assert db.get(VLAN, 1).scan_enabled is False
    save_vlan(web, vlan_scan_1="1")
    with web.factory() as db:
        assert db.get(VLAN, 1).scan_enabled is True
        row = db.query(AuditLog).filter_by(entity="vlan", action="update").order_by(AuditLog.id.desc()).first()
        assert '"changed":["scan_enabled"]' in row.metadata_json


def test_an_unsafe_vlan_cannot_be_turned_on(web):
    save_vlan(web)
    save_vlan(web, vlan_subnet_1="203.0.113.0/24")
    assert "private subnets only" in save_vlan(web, vlan_subnet_1="203.0.113.0/24", vlan_scan_1="1")
    with web.factory() as db:
        assert db.get(VLAN, 1).scan_enabled is False


def test_a_new_subnet_turns_scanning_off_and_removes_old_results(web, monkeypatch):
    run(web.factory, monkeypatch, answering(5))
    notice = save_vlan(web, vlan_subnet_1="192.168.80.0/28", vlan_scan_1="1")
    assert "Network Scan is now off" in notice and "managed records didn" in notice
    assert seen(web.factory) == {}
    with web.factory() as db:
        assert db.get(VLAN, 1).scan_enabled is False and db.query(IPAddress).count() == 2


def test_turning_scanning_off_removes_the_schedule_and_keeps_results(web, monkeypatch):
    run(web.factory, monkeypatch, answering(5))
    save_schedule_form(web)
    assert save_vlan(web, vlan_name_1="Renamed", vlan_scan_1="1") == "" and saved_schedule(web.factory)
    assert "automatic scans were removed" in save_vlan(web)
    save_vlan(web, vlan_scan_1="1")
    assert saved_schedule(web.factory) is None and len(seen(web.factory)) == 1
    with web.factory() as db:
        assert db.query(AuditLog).filter(AuditLog.entity == "vlan", AuditLog.metadata_json.contains('"scan_every_hours":24')).count() == 1


def test_a_new_subnet_removes_the_schedule(web):
    save_schedule_form(web)
    assert "Network Scan is now off" in save_vlan(web, vlan_subnet_1="192.168.80.0/28", vlan_scan_1="1")
    assert saved_schedule(web.factory) is None


def test_retention_is_validated(web):
    assert web.submit(SETTINGS, admin_action="update_network_scan", network_scan_keep_days="7").status_code == 400
    assert web.submit(SETTINGS, admin_action="update_network_scan", network_scan_keep_days="365").status_code == 303
    assert re.search(r'<option value="365" selected', web.get("/system/site-administration?tab=module-vlan-ip-manager").text)


def test_renaming_a_vlan_keeps_results(web, monkeypatch):
    run(web.factory, monkeypatch, answering(5))
    assert save_vlan(web, vlan_name_1="Renamed", vlan_scan_1="1") == ""
    assert len(seen(web.factory)) == 1


def test_host_name_lookup_is_off_until_turned_on_and_is_audited(web):
    page = web.get("/system/site-administration?tab=module-vlan-ip-manager").text
    assert not re.search(r'name="network_scan_hostname_lookup"[^>]*checked', page) and "tell your DNS provider" in page
    assert web.submit(SETTINGS, admin_action="update_network_scan", network_scan_hostname_lookup="1").status_code == 303
    with web.factory() as db:
        assert db.query(RemoteManagerSetting).filter_by(key=network_scan.HOSTNAME_SETTING).one().value == "1"
        assert '"after":{"hostname_lookup":true,"keep_days":"90"}' in db.query(AuditLog).filter_by(entity="network_scan_settings").one().metadata_json


def test_a_new_installation_is_told_how_to_start_scanning(web):
    with web.factory() as db:  # a new Kaya has one VLAN, without a subnet
        vlan = db.get(VLAN, 1)
        vlan.name, vlan.subnet_cidr, vlan.scan_enabled = "VLAN 1", None, False
        db.commit()
    page = web.get(PAGE).text
    assert "Tell Kaya which network to scan" in page and "Open VLAN settings" in page and "has no subnet" not in page
    save_vlan(web, vlan_subnet_1="192.168.50.0/28")
    assert "data-scan-off" in web.get(PAGE).text
    save_vlan(web, vlan_scan_1="1")
    assert "data-scan-form" in web.get(PAGE).text


def test_the_page_opens_on_a_vlan_that_can_be_scanned(web):
    with web.factory() as db:
        db.get(VLAN, 1).scan_enabled = False
        db.add(VLAN(id=2, name="A first VLAN without a subnet"))
        db.commit()
    assert 'data-scan-off' in web.get(PAGE).text
    refused = web.get(f"{PAGE}?vlan_id=2").text
    assert "has no subnet" in refused and "Open VLAN settings" in refused


@pytest.mark.parametrize("has, offered", [(None, True), ("records", False), ("pihole", False), ("scan", False)])
def test_only_a_new_installation_is_offered_the_three_approaches(web, has, offered):
    """Someone who connected Pi-hole but has no managed records yet must not be asked to choose again."""
    with web.factory.begin() as db:
        unused = [TrafficDeviceMonitoring, RemoteAccess, NetworkMonitor, AssetNetworkAssignment, DNSRecognisedDevice, IPAddress, DHCPLeaseHistory, DNSProviderConfig]
        for model in unused if has != "records" else []:
            db.query(model).delete()
        if has == "pihole":
            db.add(DNSProviderConfig(name="Synthetic DNS", base_url="http://198.51.100.20", is_enabled=False))
        elif has == "scan":
            request_scan(db, db.get(VLAN, 1), "", "", db.get(User, 1))
    page = web.get("/networking/vlan-ip-manager?q=nothing-matches-this").text
    titles = re.findall(r"<li class=\"guided-empty-section\"><h3>([^<]+)", page)
    assert titles == (["Network Scan", "Pi-hole integration", "Manual management"] if offered else [])
    assert ("Choose how to add your network" in page) is offered and ("Create your first managed IP record" in page) is not offered


# Probes: loopback only

def quiet(*_args):
    """A checkpoint that never stops the scan."""


def test_tcp_open_and_refused_ports_both_show_a_reply(monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as server, socket.create_server(("127.0.0.1", 0)) as closed:
        open_port, refused_port = server.getsockname()[1], closed.getsockname()[1]
        closed.close()
        for ports, method in (((refused_port, open_port), f"tcp-open-{open_port}"), ((refused_port,), f"tcp-refused-{refused_port}")):
            monkeypatch.setattr(network_scan_probe, "TCP_PORTS", ports)
            results = ScanResults()
            network_scan_probe.tcp_sweep(["127.0.0.1"], results, quiet)
            assert results.replies["127.0.0.1"][0] == method
        server.settimeout(2)
        connection, _address = server.accept()
        connection.settimeout(2)
        assert connection.recv(10) == b""  # closed at once, and no data was sent


@pytest.mark.parametrize("failures, expected", [
    ([OSError(101, "x")] * 4, ("errors", "error")), ([TimeoutError()] * 4, ("silent", "no_reply")),
    ([OSError(113, "x"), TimeoutError(), TimeoutError(), TimeoutError()], ("silent", "unreachable")),
    ([OSError(13, "x"), TimeoutError(), TimeoutError(), TimeoutError()], ("silent", "no_reply")),
])
def test_timeouts_unreachable_and_errors_are_told_apart(monkeypatch, failures, expected):
    waiting = list(failures)

    async def connect(*_args):
        raise waiting.pop()

    monkeypatch.setattr(network_scan_probe.asyncio, "open_connection", connect)
    monkeypatch.setattr(network_scan_probe.errno, "EHOSTUNREACH", 113)
    results = ScanResults()
    network_scan_probe.tcp_sweep(["192.0.2.1"], results, quiet)
    assert getattr(results, expected[0]) == {"192.0.2.1": expected[1]}


def test_a_reply_counts_only_from_the_address_that_was_asked(monkeypatch):
    replies = []

    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def setblocking(self, _): pass
        def sendto(self, packet, target):
            sequence = struct.unpack("!H", packet[6:8])[0]
            assert packet[:2] == b"\x08\x00" and network_scan_probe._checksum(packet) == 0
            source = target[0] if target[0] == "192.0.2.1" else "192.0.2.99"
            replies.append((struct.pack("!BBHHH", 0, 0, 0, 0, sequence), (source, 0)))
        def recvfrom(self, _): return replies.pop(0)

    monkeypatch.setattr(network_scan_probe.socket, "socket", lambda *_: FakeSocket())
    monkeypatch.setattr(network_scan_probe.select, "select", lambda *_: ([1] if replies else [], [], []))
    monkeypatch.setattr(network_scan_probe, "PING_WAIT_SECONDS", 0.05)
    results = ScanResults()
    network_scan_probe.ping_sweep(["192.0.2.1", "192.0.2.2"], results, quiet)
    assert set(results.replies) == {"192.0.2.1"}


def test_missing_ping_permission_is_reported_not_raised(monkeypatch):
    def refuse(*_args):
        raise PermissionError

    monkeypatch.setattr(network_scan_probe.socket, "socket", refuse)
    results = ScanResults()
    network_scan_probe.ping_sweep(["192.0.2.1"], results, quiet)
    assert results.ping_available is False and results.replies == {}


@pytest.mark.parametrize("value, expected", [
    ("Printer.Lab.Example.", "printer.lab.example"), ("_svc.host", "_svc.host"), ("<script>alert(1)</script>", None), ("a b", None),
    ("x" * 64, None), (".".join(["abcdefgh"] * 40), None), ("", None), ("host\n", "host"), ("ho\nst", None), ("a..b", None),
])
def test_host_names_from_the_network_are_cleaned(value, expected):
    assert network_scan_probe.clean_hostname(value) == expected


def test_lookup_gives_up_when_no_dns_server_answers(monkeypatch):
    asked = []
    monkeypatch.setattr(network_scan_probe, "_reverse_name", lambda address: (asked.append(address), (None, False))[1])
    results = ScanResults(replies={f"192.0.2.{number}": ("icmp", 1.0) for number in range(1, 60)})
    network_scan_probe.lookup_hostnames(results, quiet)
    assert results.lookup_stopped and len(asked) == network_scan_probe.LOOKUPS_AT_ONCE
