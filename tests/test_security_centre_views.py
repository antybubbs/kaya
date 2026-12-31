from datetime import datetime, timedelta
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.icons import icon
from app.db.session import Base
from app.models.models import HardwareAsset, SecurityCentrePatchMonHost, SecurityCentreSource, SecurityCentreSyncState, User
from app.services.security_centre import get_or_create_configuration
from app.services.security_centre_views import (
    COVERAGE_LABELS,
    FRESHNESS_DISPLAY,
    PATCH_STATUS_DISPLAY,
    SOURCE_DISPLAY,
    attention_list,
    coverage_summary,
    freshness_distribution,
    host_view,
    os_distribution,
    relative_time,
    reported_patch_status,
    status_distribution,
)

NOW = datetime(2026, 1, 10, 12, 0)


def _view(host_id=1, freshness="current", *, total=0, security=0, name=None, os_type="Exampix", **extra):
    stats = {"updates_count": total, "security_updates_count": security, **extra}
    host = SimpleNamespace(
        id=host_id, friendly_name=name or f"fixture-{host_id}", hostname=None, provider_host_id=str(host_id),
        ip_address="192.0.2.1", os_type=os_type, os_version="1.0" if os_type else None, agent_version=None,
        host_groups_json="[]", stats_json=json.dumps(stats), last_update_at=NOW - timedelta(minutes=5),
        last_synced_at=NOW, asset_id=None, retired_at=None, reported_again_at=None,
    )
    return host_view(host, freshness, NOW)


@pytest.mark.parametrize(("stats", "expected"), [
    ({"updates_count": 5, "security_updates_count": 2, "update_state": "security_required"}, "security"),
    ({"update_state": "security_required"}, "security"),
    ({"updates_count": 5, "security_updates_count": 0, "update_state": "updates_pending"}, "other"),
    ({"updates_count": 5, "update_state": "updates_pending"}, "other"),
    ({"updates_count": 5, "security_updates_count": 0}, "other"),
    ({"updates_count": 0, "security_updates_count": 0, "update_state": "up_to_date"}, "ok"),
    ({"updates_count": 0}, "ok"),
    # Security content can't be ruled out, or the evidence is absent or contradictory.
    ({"updates_count": 5}, "unknown"),
    ({"security_updates_count": 0}, "unknown"),
    ({}, "unknown"),
    ({"updates_count": 0, "update_state": "updates_pending"}, "unknown"),
    ({"updates_count": 3, "update_state": "up_to_date"}, "unknown"),
    ({"updates_count": True, "security_updates_count": -1}, "unknown"),
    ({"updates_count": 0, "update_state": "unexpected"}, "unknown"),
])
def test_patch_status_fails_closed(stats, expected):
    assert reported_patch_status(stats) == expected


@pytest.mark.parametrize("freshness", ["overdue", "stale", "unavailable", "unknown"])
def test_non_current_evidence_is_never_clean(freshness):
    clean = _view(freshness=freshness, needs_reboot=False)
    assert clean["status"] == "unknown" and clean["known_status"] == "ok"
    assert clean["counts_last_known"] and clean["reboot_label"] == "Unknown"
    assert _view(freshness=freshness, needs_reboot=True)["reboot_label"] == "Required when last reported"
    assert attention_list([clean]) == [clean]
    summary = coverage_summary([clean], integrations_healthy=True)
    assert summary["coverage"] != "complete" and summary["is_last_known"]


def test_malformed_stored_json_becomes_unknown():
    host = SimpleNamespace(
        id=1, friendly_name=None, hostname=None, provider_host_id="fixture-id", ip_address=None, os_type=None,
        os_version=None, agent_version=None, host_groups_json='{"name": "not a list"}', stats_json="not json",
        last_update_at=None, last_synced_at=None, asset_id=7, retired_at=None, reported_again_at=None,
    )
    view = host_view(host, "current", NOW)
    assert (view["name"], view["status"], view["groups"]) == ("fixture-id", "unknown", [])
    assert view["total_updates"] is None and view["last_check_in"] is None
    assert view["reboot_label"] == "Unknown" and view["is_mapped"]


def test_coverage_states():
    def coverage(views, healthy=True):
        return coverage_summary(views, integrations_healthy=healthy)

    current = _view(1, total=6, security=5)
    stale = _view(2, "stale", total=3)
    assert coverage([])["coverage"] == "empty"
    full = coverage([current, _view(3)])
    assert full["coverage"] == "complete"
    assert (full["outstanding_updates"], full["security_updates"], full["security_share_percent"]) == (6, 5, 83)
    assert (full["up_to_date_hosts"], full["security_hosts"]) == (1, 1)
    assert coverage([current], healthy=False)["coverage"] == "incomplete"

    partial = coverage([current, stale])
    assert partial["coverage"] == "incomplete" and not partial["is_last_known"]
    assert (partial["outstanding_updates"], partial["not_current_hosts"]) == (6, 1)

    assert coverage([stale])["coverage"] == "stale"
    assert coverage([stale, _view(4, "unavailable")])["coverage"] == "unavailable"
    assert coverage([_view(4, "unavailable", total=2)])["outstanding_updates"] == 2


def test_missing_counts_stay_visible_as_incomplete():
    summary = coverage_summary([_view(1, total=4, security=None), _view(2, total=2, security=1)], integrations_healthy=True)
    assert summary["coverage"] == "incomplete" and summary["hosts_missing_counts"] == 1
    assert summary["security_share_percent"] is None
    none_known = coverage_summary([_view(1, total=None, security=None)], integrations_healthy=True)
    assert none_known["outstanding_updates"] is None and none_known["security_updates"] is None


def test_groupings_count_every_host_once():
    views = [_view(1, total=2, security=1), _view(2), _view(3, "stale"), _view(4, total=1, os_type=None)]
    assert {row["key"]: row["count"] for row in status_distribution(views)} == {
        "security": 1, "other": 1, "ok": 1, "unknown": 1}
    assert sum(row["count"] for row in freshness_distribution(views)) == 4
    by_os = os_distribution(views)
    assert [(row["label"], row["hosts"]) for row in by_os] == [("Exampix 1.0", 3), ("Unknown operating system", 1)]
    assert by_os[0]["outstanding_updates"] == 2 and not by_os[0]["is_last_known"]
    assert status_distribution([])[0]["percent"] == 0


def test_attention_order():
    views = [
        _view(1, name="ok"),
        _view(2, name="other", total=9),
        _view(3, "stale", name="unknown"),
        _view(4, name="b-security", total=5, security=5),
        _view(5, name="a-security", total=5, security=5),
        _view(6, name="z-reboot", total=5, security=5, needs_reboot=True),
        _view(7, name="most-security", total=7, security=7),
    ]
    assert [view["name"] for view in attention_list(views)] == [
        "most-security", "z-reboot", "a-security", "b-security", "unknown", "other"]


@pytest.mark.parametrize(("age", "expected"), [
    (timedelta(seconds=20), "just now"),
    (timedelta(minutes=-2), "just now"),
    (timedelta(hours=-2), None),
    (timedelta(minutes=59), "59 min ago"),
    (timedelta(hours=2), "2 h ago"),
    (timedelta(hours=2, minutes=11), "2 h 11 min ago"),
    (timedelta(days=1), "1 day ago"),
    (timedelta(days=3), "3 days ago"),
])
def test_relative_time(age, expected):
    assert relative_time(NOW - age, NOW) == expected
    assert relative_time(None, NOW) is None


def test_blank_provider_fields_are_not_given_defaults():
    note = "Reported by the PatchMon agent"
    blank = _view()
    assert (blank["reboot_label"], blank["reboot_note"]) == ("Unknown", None)
    assert blank["groups"] == [] and blank["agent_version"] is None
    assert [(_view(needs_reboot=value)["reboot_label"], _view(needs_reboot=value)["reboot_note"]) for value in (True, False)] == [
        ("Required", note), ("Not required", note)]


def test_state_vocabulary():
    def shown(display):
        return {key: (value["label"], value["chip"], value["icon"]) for key, value in display.items()}

    assert shown(FRESHNESS_DISPLAY) == {
        "current": ("Current", "chip-good", "activity"),
        "overdue": ("Check-in overdue", "chip-warn", "clock"),
        "stale": ("Stale", "chip-muted", "clock"),
        "unavailable": ("Unavailable", "chip-muted", "cloud-off"),
        "unknown": ("Unknown", "chip-muted", "circle-help"),
        "retired": ("Retired", "chip-muted", "archive"),
    }
    assert shown(PATCH_STATUS_DISPLAY) == {
        "security": ("Security updates", "chip-bad", "shield-alert"),
        "other": ("Updates pending", "chip-warn", "package"),
        "ok": ("Up to date", "chip-good", "circle-check"),
        "unknown": ("Unknown", "chip-muted", "circle-help"),
    }
    sources = shown(SOURCE_DISPLAY)
    assert [sources[key][:2] for key in ("healthy", "stale", "degraded", "disabled")] == [
        ("Healthy", "chip-good"), ("Stale", "chip-muted"), ("Failing", "chip-bad"), ("Polling paused", "chip-muted")]


def test_every_state_has_text_and_a_registered_icon():
    for display in [*PATCH_STATUS_DISPLAY.values(), *FRESHNESS_DISPLAY.values(), *SOURCE_DISPLAY.values()]:
        assert display["label"] and "<svg" in str(icon(display["icon"]))
    assert all(COVERAGE_LABELS.values())


def test_routes_supply_view_models_without_asset_details(monkeypatch):
    from app.routers import security_centre as routes

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    monkeypatch.setattr(routes, "csrf_context", lambda _: {})
    monkeypatch.setattr(routes.templates, "TemplateResponse", lambda req, name, context: context)
    with Session(engine) as db:
        get_or_create_configuration(db).lifecycle_state = "active"
        now = datetime.utcnow()
        source = SecurityCentreSource(source_key="fixture", provider_key="patchmon", display_name="Fixture source",
                                      is_enabled=True, validation_state="validated", last_success_at=now)
        asset = HardwareAsset(name="fixture-private-asset")
        db.add_all([source, asset])
        db.flush()
        for name, security in (("fixture-a", 0), ("fixture-b", 2)):
            db.add(SecurityCentrePatchMonHost(
                source_id=source.id, provider_host_id=name, friendly_name=name, asset_id=asset.id,
                effective_status="active", reporting_state="reporting", last_synced_at=now, last_update_at=now,
                stats_json=json.dumps({"updates_count": security, "security_updates_count": security}),
            ))
        db.flush()
        viewer = User(email="viewer@example.invalid", role="user", is_active=True)
        overview = routes.overview(None, db=db, user=viewer)
        assert overview["summary"]["coverage"] == "complete"
        assert [row["name"] for row in overview["attention"]] == ["fixture-b"]
        rows = routes.patch_compliance(None, page="", rows="", done="", query=dict.fromkeys(("view", "q", "group", "os", "patch", "freshness", "reboot", "sort"), ""), db=db, user=viewer)["hosts"]
        assert [row["name"] for row in rows] == ["fixture-b", "fixture-a"]
        assert "fixture-private-asset" not in repr(rows)

        db.add(SecurityCentreSyncState(source_id=source.id, last_error_code="provider_failure"))
        db.flush()
        failed = routes.overview(None, db=db, user=viewer)["summary"]
        assert failed["coverage"] == "unavailable" and failed["is_last_known"]
