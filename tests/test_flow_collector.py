import struct
import threading
import time
from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.models import TrafficFlowAggregate, TrafficFlowCollectorGlobalState, TrafficFlowCollectorState, TrafficMonitoringConfiguration, TrafficSource
from app.services.flow_collector import FlowCollector, _allowlisted_sources, _update_template_lifecycle_summary, process_records
import app.services.flow_collector as flow_collector_module
from app.services.flow_protocol import FlowDecodeError, NetFlowV9Decoder


FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4), (148, 4), (233, 1), (323, 8)]


def packet(exporter_sequence=1, source_id=7, event=1, byte_count=1000, connection_id=42, event_time=1767225600000):
    template = struct.pack("!HH", 300, len(FIELDS)) + b"".join(struct.pack("!HH", field, length) for field, length in FIELDS)
    source = bytes([192, 0, 2, 10])
    destination = bytes([198, 51, 100, 20])
    record = b"".join([
        source, destination, struct.pack("!H", 443), struct.pack("!H", 51515), bytes([6]),
        struct.pack("!I", byte_count), struct.pack("!I", 10), struct.pack("!I", connection_id), bytes([event]), struct.pack("!Q", event_time),
    ])
    template_set = struct.pack("!HH", 0, 4 + len(template)) + template
    data_set = struct.pack("!HH", 300, 4 + len(record)) + record
    header = struct.pack("!HHIIII", 9, 1, 1000, 1767225600, exporter_sequence, source_id)
    return header + template_set + data_set


def test_netflow_v9_template_and_nsel_fields_are_decoded():
    result = NetFlowV9Decoder().decode(packet(), "192.0.2.1")
    assert result.template_count == 1
    assert result.unknown_templates == 0
    assert result.records[0].source_ip == "192.0.2.10"
    assert result.records[0].destination_ip == "198.51.100.20"
    assert result.records[0].connection_id == "42"
    assert result.records[0].event_type == "create"
    assert result.records[0].vendor == "cisco_nsel"
    assert result.template_events[0] == {
        "template_id": 300,
        "exporter_identity": "192.0.2.1",
        "source_id": 7,
        "status": "accepted",
        "reason": "received",
        "cache_present": True,
    }


def test_template_ids_are_scoped_to_exporter_and_source():
    decoder = NetFlowV9Decoder()
    first = decoder.decode(packet(event=1), "192.0.2.1")
    second = decoder.decode(packet(event=5, byte_count=2000), "192.0.2.2")
    assert first.records[0].event_type == "create"
    assert second.records[0].event_type == "update"
    assert len(decoder.templates) == 2


def test_nsel_directional_delta_fields_are_not_treated_as_cumulative():
    fields = [(8, 4), (12, 4), (152, 8), (231, 4), (232, 4), (298, 4), (299, 4), (148, 4), (233, 1)]
    template = struct.pack("!HH", 301, len(fields)) + b"".join(struct.pack("!HH", field, length) for field, length in fields)
    record = b"".join([
        bytes([192, 0, 2, 20]), bytes([198, 51, 100, 30]), struct.pack("!Q", 1767225599000),
        struct.pack("!I", 700), struct.pack("!I", 300), struct.pack("!I", 7), struct.pack("!I", 3),
        struct.pack("!I", 99), bytes([5]),
    ])
    datagram = struct.pack("!HHIIII", 9, 1, 1000, 1767225600, 1, 7)
    datagram += struct.pack("!HH", 0, 4 + len(template)) + template
    datagram += struct.pack("!HH", 301, 4 + len(record)) + record
    decoded = NetFlowV9Decoder().decode(datagram, "192.0.2.1").records[0]
    assert (decoded.forward_bytes, decoded.reverse_bytes) == (700, 300)
    assert (decoded.forward_packets, decoded.reverse_packets) == (7, 3)
    assert decoded.bytes_total == 1000
    assert decoded.packets_total == 10
    assert decoded.cumulative_counters is False
    assert decoded.flow_start is not None


def test_cisco_nsel_template_ids_256_and_263_accept_full_16_bit_field_ids():
    # This is a deterministic protocol fixture using Cisco's documented
    # extended IPv4 teardown field IDs and widths. In particular, 33002 must
    # remain a NetFlow v9 field type; it is not an IPFIX enterprise marker.
    fields = [(148, 4), (8, 4), (7, 2), (10, 4), (12, 4), (11, 2), (14, 4), (4, 1), (225, 4), (226, 4), (227, 2), (228, 2), (233, 1), (33002, 2), (323, 8), (231, 4), (232, 4), (152, 8)]
    template_body = b"".join(
        struct.pack("!HH", template_id, len(fields))
        + b"".join(struct.pack("!HH", field_id, length) for field_id, length in fields)
        for template_id in (256, 256, 256, 263, 263, 263)
    )
    values = {
        148: (99).to_bytes(4, "big"), 8: bytes([192, 0, 2, 20]), 7: (51515).to_bytes(2, "big"),
        10: (2).to_bytes(4, "big"), 12: bytes([198, 51, 100, 30]), 11: (443).to_bytes(2, "big"),
        14: (10).to_bytes(4, "big"), 4: b"\x06", 225: bytes([203, 0, 113, 20]), 226: bytes([198, 51, 100, 30]),
        227: (51515).to_bytes(2, "big"), 228: (443).to_bytes(2, "big"), 233: b"\x02", 33002: (2001).to_bytes(2, "big"),
        323: (1767225600000).to_bytes(8, "big"), 231: (700).to_bytes(4, "big"), 232: (300).to_bytes(4, "big"),
        152: (1767225599000).to_bytes(8, "big"),
    }
    record = b"".join(values[field_id] for field_id, _ in fields)
    datagram = struct.pack("!HHIIII", 9, 8, 1000, 1767225600, 1, 7)
    datagram += struct.pack("!HH", 0, 4 + len(template_body)) + template_body
    datagram += struct.pack("!HH", 256, 4 + len(record)) + record
    datagram += struct.pack("!HH", 263, 4 + len(record)) + record
    decoder = NetFlowV9Decoder()
    result = decoder.decode(datagram, "192.0.2.1")
    assert result.template_count == 6
    assert result.unknown_templates == 0
    assert set(decoder_key[2] for decoder_key in decoder.templates) == {256, 263}
    assert len(decoder.templates) == 2
    assert result.records[0].extended_event == 2001
    assert result.records[0].forward_bytes == 700
    assert result.records[0].reverse_bytes == 300


def test_options_templates_are_cached_but_options_data_is_not_usage():
    options = struct.pack("!HHHHHHH", 400, 4, 4, 1, 4, 2, 4)  # scope: system/4 bytes; one option/4 bytes
    template_set = struct.pack("!HH", 1, 4 + len(options)) + options
    data_set = struct.pack("!HHI", 400, 8, 123)
    datagram = struct.pack("!HHIIII", 9, 1, 1000, 1767225600, 1, 7) + template_set + data_set
    result = NetFlowV9Decoder().decode(datagram, "192.0.2.1")
    assert result.template_count == 1
    assert result.unknown_templates == 0
    assert result.records == []
    assert result.template_events[0]["template_id"] == 400


def test_rejected_template_flowset_does_not_partially_mutate_cache():
    valid = struct.pack("!HHHH", 302, 1, 8, 4)
    invalid = struct.pack("!HHH", 303, 1, 8)
    body = valid + invalid
    datagram = struct.pack("!HHIIII", 9, 2, 1000, 1767225600, 1, 7) + struct.pack("!HH", 0, 4 + len(body)) + body
    decoder = NetFlowV9Decoder()
    with pytest.raises(FlowDecodeError):
        decoder.decode(datagram, "192.0.2.1")
    assert decoder.templates == {}


@pytest.mark.parametrize("value", [b"", b"\x00" * 19], ids=["empty", "truncated"])
def test_malformed_and_oversized_datagrams_are_rejected(value):
    with pytest.raises(FlowDecodeError):
        NetFlowV9Decoder().decode(value, "192.0.2.1")


def test_oversized_datagram_is_rejected():
    with pytest.raises(FlowDecodeError, match="Malformed flow datagram"):
        NetFlowV9Decoder().decode(b"\x00" * 8193, "192.0.2.1")


def test_unknown_template_is_counted_without_persisting_packet_bytes():
    header = struct.pack("!HHIIII", 9, 1, 1000, 1767225600, 1, 7)
    unknown_set = struct.pack("!HHI", 300, 8, 123)
    result = NetFlowV9Decoder().decode(header + unknown_set, "192.0.2.1")
    assert result.unknown_templates == 1
    assert result.records == []
    assert result.unknown_template_details == [{
        "template_id": 300,
        "exporter_identity": "192.0.2.1",
        "source_id": 7,
        "category": "unknown_template",
    }]
    assert result.template_events == [{
        "template_id": 300,
        "exporter_identity": "192.0.2.1",
        "source_id": 7,
        "status": "lookup_failed",
        "reason": "missing",
        "cache_present": False,
    }]


def test_template_refresh_and_expiry_are_distinguished():
    decoder = NetFlowV9Decoder()
    first = decoder.decode(packet(exporter_sequence=1), "192.0.2.1")
    assert first.template_events[0]["reason"] == "received"
    second = decoder.decode(packet(exporter_sequence=2), "192.0.2.1")
    assert second.template_events[0]["reason"] == "refresh"
    decoder.templates[("192.0.2.1", 7, 300)].refreshed_at = time.monotonic() - decoder.template_ttl_seconds - 1
    third = decoder.decode(struct.pack("!HHIIII", 9, 1, 1000, 1767225600, 3, 7) + struct.pack("!HHI", 300, 8, 123), "192.0.2.1")
    assert third.unknown_template_details[0]["category"] == "expired_template"
    assert third.template_events[0]["reason"] == "expired"
    assert third.template_events[-1]["status"] == "evicted"


def test_rejected_template_identifies_bounded_template_context():
    header = struct.pack("!HHIIII", 9, 1, 1000, 1767225600, 1, 0)
    # Template 263 declares one field but does not contain its field descriptor.
    template_set = struct.pack("!HHHH", 0, 10, 263, 1) + b"\x00\x01"
    with pytest.raises(FlowDecodeError) as caught:
        NetFlowV9Decoder().decode(header + template_set, "192.0.2.1")
    assert caught.value.category == "truncated_template"
    assert caught.value.details == {"exporter_identity": "192.0.2.1", "source_id": 0, "template_id": 263}


def test_template_summary_preserves_accepted_evidence_when_missing_lookups_repeat():
    import json

    state = TrafficFlowCollectorState(source_id=1)
    missing = {"exporter_identity": "192.0.2.1", "source_id": 0, "template_id": 263, "status": "lookup_failed", "reason": "missing", "cache_present": False}
    accepted = {"exporter_identity": "192.0.2.1", "source_id": 0, "template_id": 263, "status": "accepted", "reason": "received", "cache_present": True}
    _update_template_lifecycle_summary(state, [missing] * 40 + [accepted], datetime(2026, 10, 12, 21, 0, 0))
    summary = json.loads(state.template_lifecycle_summary_json)
    assert len(summary) == 2
    assert summary["192.0.2.1|0|263|lookup_failed|missing"]["event_count"] == 40
    assert summary["192.0.2.1|0|263|accepted|received"]["last_accepted_at"] == "2026-10-12T21:00:00Z"


def test_cumulative_nsel_updates_are_delta_accounted_and_idempotent():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        source = TrafficSource(id=1, name="Synthetic NSEL", provider_key="cisco_nsel", source_category="flow_export", is_enabled=True, exporter_allowlist_json='["192.0.2.1"]', collector_port=2055)
        db.add(source)
        db.flush()
        decoder = NetFlowV9Decoder()
        first = decoder.decode(packet(exporter_sequence=1, event=1, byte_count=1000), "192.0.2.1").records
        second = decoder.decode(packet(exporter_sequence=2, event=5, byte_count=1600), "192.0.2.1").records
        process_records(db, first, source_id=source.id)
        process_records(db, second, source_id=source.id)
        process_records(db, second, source_id=source.id)
        db.commit()
        aggregate = db.query(TrafficFlowAggregate).one()
        assert aggregate.bytes_total == 1600
        assert aggregate.sample_count == 2


def test_global_network_traffic_disable_prevents_flow_source_resolution():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        db.add_all([
            TrafficMonitoringConfiguration(id=1, is_enabled=False),
            TrafficSource(id=1, name="Disabled flow", provider_key="cisco_nsel", source_category="flow_export", is_enabled=True, exporter_allowlist_json='["192.0.2.1"]', collector_port=2055),
        ])
        db.commit()
        assert _allowlisted_sources(db, 2055) == {}
        db.get(TrafficMonitoringConfiguration, 1).is_enabled = True
        db.commit()
        assert list(_allowlisted_sources(db, 2055)) == ["192.0.2.1"]


def test_collector_metrics_are_batched_and_durable(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(flow_collector_module, "SessionLocal", factory)
    with factory() as db:
        db.add(TrafficSource(id=1, name="Synthetic NSEL metrics", provider_key="cisco_nsel", source_category="flow_export", is_enabled=True, exporter_allowlist_json='["192.0.2.1"]', collector_port=2055))
        db.commit()
    collector = FlowCollector({"queue_size": 2, "workers": 1, "max_packets_per_second": 1000, "port": 2055, "bind_address": "127.0.0.1", "enabled": False})
    collector._queue_global_metrics(increments={"packets_received": 7}, last_datagram_at=datetime(2026, 11, 7, 20, 19))
    collector._queue_source_metrics(1, increments={"queue_drops": 3}, last_error_category="queue_full")
    collector._flush_metrics()
    with factory() as db:
        assert db.get(TrafficFlowCollectorGlobalState, 1).packets_received == 7
        state = db.query(TrafficFlowCollectorState).filter_by(source_id=1).one()
        assert state.queue_drops == 3
        assert state.last_error_category == "queue_full"


def test_disabled_collector_stays_alive_without_socket_or_workers():
    collector = FlowCollector({"queue_size": 2, "workers": 1, "max_packets_per_second": 1000, "port": 2055, "bind_address": "127.0.0.1", "enabled": False})
    thread = threading.Thread(target=collector.run)
    thread.start()
    time.sleep(0.05)
    assert thread.is_alive()
    assert collector.socket is None
    assert collector.workers == []
    collector.stop_event.set()
    thread.join(timeout=1)
    assert not thread.is_alive()


def test_disabled_collector_health_is_healthy_idle(monkeypatch):
    from scripts import flow_collector_health

    monkeypatch.setenv("KAYA_FLOW_COLLECTOR_ENABLED", "false")
    assert flow_collector_health.main() == 0
