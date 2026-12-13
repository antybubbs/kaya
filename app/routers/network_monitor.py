import json
import math
import os
import ipaddress
from datetime import datetime, timedelta
from urllib.parse import quote

from fastapi import APIRouter, Body, Depends, Form, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import case, func
from sqlalchemy.orm import Session, selectinload
from starlette import status

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.performance import performance_phase
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import (
    NetworkMonitor,
    NetworkMonitorCheck,
    NetworkMonitorEvent,
    NetworkMonitorOutage,
    NetworkMonitorStatistic,
    NetworkMonitorTransition,
    NetworkMonitorWallboardSession,
    TrafficAggregate,
    TrafficInterface,
    TrafficLocalNetwork,
    TrafficMonitoringConfiguration,
    TrafficCounterObservation,
    TrafficSource,
    TrafficFlowCollectorGlobalState,
    TrafficFlowCollectorState,
    TrafficFlowAggregate,
    TrafficDeviceAggregate,
    TrafficFlowAccountingAggregate,
    TrafficDeviceMonitoring,
    NotificationDeliveryAttempt,
    NotificationEvent,
    NotificationOutbox,
    RemoteAccess,
    UserNotification,
)
from app.routers.auth import has_module_access, require_admin, require_editor, require_module_access, require_user
from app.services.audit import write_audit
from app.services.client_ip import client_ip as trusted_client_ip
from app.services.network_monitor import (
    DASHBOARD_INTERVALS,
    active_dashboard_interval,
    effective_monitor_thresholds,
    latency_label,
    live_latency_label,
    monitor_label,
    monitor_scheduler_diagnostics,
    run_monitor_check_by_id,
    set_dashboard_interval_override,
    validate_monitor_timing,
    validate_threshold_values,
)
from app.services.network_monitor_history import performance_history
from app.services.table_export import (
    csv_safe as csv_safe,
    export_row_matches,
    table_export_response,
    validate_export_columns,
    validate_export_filters,
    validate_export_format,
)
from app.services.network_monitor_wallboard import (
    GENERIC_CREDENTIAL_ERROR,
    VALID_COLUMNS,
    VALID_DENSITIES,
    WALLBOARD_COOKIE,
    active_session,
    allowed_monitor_ids,
    get_wallboard,
    is_locked,
    normalise_display_options,
    reset_user_preferences,
    save_user_preferences,
    start_session,
    user_preferences,
    verify_challenge,
    verify_session_csrf,
    wallboard_display,
    wallboard_for_token,
    wallboard_permissions,
)
from app.services.network_traffic import (
    apply_source_secrets,
    source_public_dict,
    local_network_policy,
    validate_local_network,
    validate_source_input,
)
from app.services.network_traffic_reporting import custom_report_window, device_history, device_report, device_usage_report, report_window, wan_report
from app.services.network_traffic_poller import (
    discover_source_interfaces,
    polling_diagnostics,
)
from app.services.flow_collector import collector_settings
from app.services.flow_reconciliation import reconcile_window
from app.services.network_traffic_snmp import SNMPProviderError, SNMPv3Provider

router = APIRouter(prefix="/networking/ip-wan-monitor", dependencies=[Depends(require_module_access("network_monitor"))])
wallboard_router = APIRouter(prefix="/monitoring/ip-wan-monitor/wallboard")


class TrafficSourcePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    provider_key: str = Field(..., max_length=60)
    source_category: str | None = Field(None, max_length=30)
    is_enabled: bool = False
    destination_ip: str | None = Field(None, max_length=45)
    destination_port: int = Field(161, ge=1, le=65535)
    security_name: str | None = Field(None, max_length=128)
    snmp_auth_protocol: str | None = Field(None, max_length=20)
    snmp_privacy_protocol: str | None = Field(None, max_length=20)
    snmp_authentication: str | None = Field(None, max_length=512)
    snmp_privacy: str | None = Field(None, max_length=512)
    exporter_allowlist: list[str] = Field(default_factory=list, max_length=128)
    collector_port: int | None = Field(None, ge=1024, le=65535)
    polling_interval_seconds: int = Field(60, ge=5, le=86400)


class TrafficInterfacePayload(BaseModel):
    interface_key: str = Field(..., min_length=1, max_length=120)
    interface_index: int | None = Field(None, ge=0, le=2147483647)
    display_name: str = Field(..., min_length=1, max_length=255)
    is_enabled: bool = True
    is_wan: bool = False
    inbound_direction: str = Field("download", pattern=r"^(download|upload|unknown)$")
    outbound_direction: str = Field("upload", pattern=r"^(download|upload|unknown)$")
    speed_bps: int | None = Field(None, ge=0, le=9223372036854775807)


class TrafficLocalNetworkPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    network_cidr: str = Field(..., min_length=3, max_length=80)
    is_enabled: bool = True
    # Required for broad but permitted ranges; never bypasses the breadth limit.
    confirm_broad: bool = False


class TrafficLocalNetworkUpdatePayload(BaseModel):
    """Name and enablement only; a CIDR is changed by removing and re-adding it."""
    name: str | None = Field(None, min_length=1, max_length=120)
    is_enabled: bool | None = None


class TrafficConfigurationPayload(BaseModel):
    is_enabled: bool
    high_resolution_retention_hours: int = Field(24, ge=1, le=168)
    five_minute_retention_days: int = Field(7, ge=1, le=3650)
    hourly_retention_days: int = Field(90, ge=1, le=3650)
    daily_retention_days: int = Field(365, ge=1, le=3650)

RANGES = {
    "1h": timedelta(hours=1), "6h": timedelta(hours=6), "24h": timedelta(hours=24),
    "7d": timedelta(days=7), "30d": timedelta(days=30), "90d": timedelta(days=90),
    "1y": timedelta(days=365),
}

FLOW_HEALTH_ERROR_WINDOW = timedelta(minutes=15)


def _recent_flow_error(state: TrafficFlowCollectorState, now: datetime) -> bool:
    """Use the bounded recent lifecycle buffer, not lifetime error counters."""
    try:
        lifecycle = json.loads(state.template_lifecycle_json or "[]")
    except (TypeError, ValueError):
        lifecycle = []
    if not isinstance(lifecycle, list):
        return False
    cutoff = now - FLOW_HEALTH_ERROR_WINDOW
    for event in lifecycle:
        if not isinstance(event, dict) or event.get("status") not in {"lookup_failed", "rejected", "error"}:
            continue
        observed = event.get("at")
        if not observed:
            continue
        try:
            observed_at = datetime.fromisoformat(str(observed).replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            continue
        if observed_at >= cutoff:
            return True
    return False


def _flow_health(source: TrafficSource, state: TrafficFlowCollectorState | None, global_state: TrafficFlowCollectorGlobalState | None, now: datetime) -> tuple[str, str]:
    if not source.is_enabled or source.configuration_state == "disabled":
        return "disabled", "Flow collection is disabled for this source."
    if not global_state:
        return "configured_awaiting_collector", "Source is configured; awaiting the collector."
    if global_state.listener_state != "running":
        return "collector_offline", "The flow collector is not running."
    if not state:
        return "collector_healthy_awaiting_traffic", "Collector is listening; awaiting exporter traffic."
    if not state.last_datagram_at:
        return "collector_healthy_awaiting_traffic", "Collector is listening; awaiting exporter traffic."
    if _recent_flow_error(state, now):
        return "degraded", "Collector has recent parsing or processing errors."
    if not state.last_valid_flow_at:
        if state.unknown_templates or state.template_cache_size == 0:
            return "receiving_awaiting_template", "Packets are arriving; awaiting a usable template."
        return "receiving_awaiting_record", "Templates are cached; awaiting a decoded flow record."
    if now - state.last_valid_flow_at > timedelta(minutes=15):
        return "stale", "No decoded flow record has arrived recently."
    return "receiving_decoding", "Receiving and decoding flow records."


def _traffic_source_public(source: TrafficSource, *, flow_states: dict[int, TrafficFlowCollectorState] | None = None, global_state: TrafficFlowCollectorGlobalState | None = None, now: datetime | None = None) -> dict:
    public = source_public_dict(source)
    if source.provider_key in {"netflow_v9", "cisco_nsel"}:
        flow_state = (flow_states or {}).get(source.id)
        state, health_reason = _flow_health(source, flow_state, global_state, now or datetime.utcnow())
        public["health_state"] = state
        public["health_reason"] = health_reason
        public["last_received_at"] = flow_state.last_datagram_at.isoformat() + "Z" if flow_state and flow_state.last_datagram_at else None
        public["last_decoded_at"] = flow_state.last_valid_flow_at.isoformat() + "Z" if flow_state and flow_state.last_valid_flow_at else None
        public["collector_status"] = state
    return public


def monitor_state(monitor: NetworkMonitor) -> str:
    if not monitor.is_enabled:
        return "paused"
    return {"up": "healthy", "down": "offline", "pending": "unknown"}.get(
        monitor.last_status, monitor.last_status or "unknown"
    )


def monitor_rows(
    db: Session,
    allowed_ids: list[int] | None = None,
    *,
    include_history: bool = True,
) -> tuple[list[dict], dict[str, int]]:
    query = db.query(NetworkMonitor).options(selectinload(NetworkMonitor.ip_address))
    if allowed_ids is not None:
        if not allowed_ids:
            monitors = []
        else:
            found = {item.id: item for item in query.filter(NetworkMonitor.id.in_(allowed_ids)).all()}
            monitors = [found[item] for item in allowed_ids if item in found]
    else:
        monitors = query.order_by(NetworkMonitor.display_name.asc(), NetworkMonitor.id.asc()).all()
    since = datetime.utcnow() - timedelta(hours=24)
    monitor_ids = [monitor.id for monitor in monitors]
    stats = {}
    recent_by_monitor = {monitor_id: [] for monitor_id in monitor_ids}
    if monitor_ids:
        stats = {
            monitor_id: (total or 0, up or 0, average_latency)
            for monitor_id, total, up, average_latency in db.query(
                NetworkMonitorCheck.monitor_id,
                func.count(NetworkMonitorCheck.id),
                func.sum(case((NetworkMonitorCheck.status == "up", 1), else_=0)),
                func.avg(NetworkMonitorCheck.latency_ms),
            ).filter(
                NetworkMonitorCheck.monitor_id.in_(monitor_ids),
                NetworkMonitorCheck.checked_at >= since,
            ).group_by(NetworkMonitorCheck.monitor_id).all()
        }
        if include_history:
            recent_rank = func.row_number().over(
                partition_by=NetworkMonitorCheck.monitor_id,
                order_by=NetworkMonitorCheck.checked_at.desc(),
            ).label("recent_rank")
            recent_subquery = db.query(NetworkMonitorCheck.id.label("check_id"), recent_rank).filter(
                NetworkMonitorCheck.monitor_id.in_(monitor_ids),
                NetworkMonitorCheck.checked_at >= datetime.utcnow() - timedelta(minutes=5),
            ).subquery()
            recent_checks = db.query(NetworkMonitorCheck).join(
                recent_subquery,
                NetworkMonitorCheck.id == recent_subquery.c.check_id,
            ).filter(
                recent_subquery.c.recent_rank <= 400,
            ).order_by(NetworkMonitorCheck.monitor_id.asc(), NetworkMonitorCheck.checked_at.asc()).all()
            for check in recent_checks:
                recent_by_monitor.setdefault(check.monitor_id, []).append(check)
    rows = []
    state_counts = {state: 0 for state in ("healthy", "warning", "critical", "recovering", "offline", "paused", "maintenance", "unknown")}
    for monitor in monitors:
        thresholds = effective_monitor_thresholds(db, monitor)
        state = monitor_state(monitor)
        total_checks, total_up, average_latency = stats.get(monitor.id, (0, 0, None))
        state_counts[state if state in state_counts else "unknown"] += 1
        history = recent_by_monitor.get(monitor.id, [])
        chart_points = [{
            "id": check.id, "at": check.checked_at.isoformat() + "Z",
            "latency": check.latency_ms, "loss": check.packet_loss_percent,
            "status": check.health_state or point_health(
                thresholds, check.latency_ms, check.packet_loss_percent,
                check.status == "up",
            ),
        } for check in history]
        if not chart_points and monitor.last_checked_at:
            chart_points.append({
                "id": 0, "at": monitor.last_checked_at.isoformat() + "Z",
                "latency": monitor.last_latency_ms,
                "loss": monitor.last_packet_loss_percent,
                "status": state,
            })
        rows.append({
            "monitor": monitor,
            "state": state,
            "label": monitor_label(monitor),
            "history": history,
            "thresholds": thresholds,
            "chart_points": chart_points,
            "uptime": round((total_up / total_checks) * 100, 1) if total_checks else None,
            "average_latency": round(float(average_latency), 1) if average_latency is not None else None,
        })
    return rows, state_counts


def dashboard_context(
    db: Session,
    allowed_ids: list[int] | None = None,
    *,
    include_history: bool = True,
) -> dict:
    rows, state_counts = monitor_rows(db, allowed_ids, include_history=include_history)
    dashboard_interval = active_dashboard_interval()
    for row in rows:
        row["effective_interval"] = dashboard_interval or row["monitor"].interval_seconds
    since = datetime.utcnow() - timedelta(hours=24)
    aggregate = db.query(
        func.count(NetworkMonitorCheck.id),
        func.sum(case((NetworkMonitorCheck.status == "up", 1), else_=0)),
        func.avg(NetworkMonitorCheck.latency_ms),
    ).filter(NetworkMonitorCheck.checked_at >= since)
    if allowed_ids is not None:
        aggregate = aggregate.filter(NetworkMonitorCheck.monitor_id.in_(allowed_ids or [-1]))
    total_checks, up_checks, avg_latency = aggregate.one()
    checks_per_minute = round(sum(
        60 / max(row["effective_interval"], 5)
        for row in rows if row["monitor"].is_enabled
    ), 1)
    return {
        "rows": rows, "total": len(rows), "up_count": state_counts["healthy"],
        "warning_count": state_counts["warning"], "critical_count": state_counts["critical"],
        "recovering_count": state_counts["recovering"], "down_count": state_counts["offline"],
        "paused_count": state_counts["paused"], "maintenance_count": state_counts["maintenance"],
        "unknown_count": state_counts["unknown"],
        "active_incidents": db.query(func.count(NetworkMonitorOutage.id)).filter(
            NetworkMonitorOutage.ended_at.is_(None),
            *([NetworkMonitorOutage.monitor_id.in_(allowed_ids or [-1])] if allowed_ids is not None else []),
        ).scalar() or 0,
        "average_latency": round(float(avg_latency), 1) if avg_latency is not None else None,
        "availability_24h": round((up_checks / total_checks) * 100, 2) if total_checks else None,
        "checks_per_minute": int(checks_per_minute) if checks_per_minute.is_integer() else checks_per_minute,
        "dashboard_interval": dashboard_interval,
        "latest_observation_id": db.query(func.max(NetworkMonitorCheck.id)).filter(
            *([NetworkMonitorCheck.monitor_id.in_(allowed_ids or [-1])] if allowed_ids is not None else []),
        ).scalar() or 0,
        "latency_label": latency_label,
        "live_latency_label": live_latency_label,
    }


def range_start(value: str) -> datetime:
    duration = RANGES.get(value)
    if duration is None:
        raise HTTPException(status_code=400, detail="Unsupported monitoring range")
    return datetime.utcnow() - duration


def percentile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = (len(ordered) - 1) * quantile
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return ordered[lower]
    return round(ordered[lower] + (ordered[upper] - ordered[lower]) * (index - lower), 2)


def point_health(thresholds: dict, latency: float | None, loss: int | None, is_up: bool) -> str:
    if not is_up:
        return "offline"
    if (loss is not None and loss >= thresholds["packet_loss_critical_percent"]) or (latency is not None and latency >= thresholds["latency_critical_ms"]):
        return "critical"
    if (loss is not None and loss >= thresholds["packet_loss_warning_percent"]) or (latency is not None and latency >= thresholds["latency_warning_ms"]):
        return "warning"
    return "healthy"


def display_points(points: list[dict], selected_range: str) -> list[dict]:
    bucket_seconds = {"7d": 300, "30d": 3600, "90d": 86400, "1y": 86400}.get(selected_range)
    if not bucket_seconds:
        return points
    buckets: dict[datetime, list[dict]] = {}
    for point in points:
        epoch = int(point["at"].timestamp())
        bucket = datetime.utcfromtimestamp(epoch - (epoch % bucket_seconds))
        buckets.setdefault(bucket, []).append(point)
    result = []
    state_priority = {"unknown": 0, "healthy": 1, "maintenance": 2, "paused": 2, "recovering": 3, "warning": 4, "critical": 5, "offline": 6}
    for bucket, rows in sorted(buckets.items()):
        sample_count = sum(row["samples"] for row in rows)
        latency_rows = [row for row in rows if row["latency"] is not None]
        loss_rows = [row for row in rows if row["loss"] is not None]
        result.append({
            "at": bucket,
            "latency": round(sum(row["latency"] * row["samples"] for row in latency_rows) / sum(row["samples"] for row in latency_rows), 3) if latency_rows else None,
            "loss": round(sum(row["loss"] * row["samples"] for row in loss_rows) / sum(row["samples"] for row in loss_rows)) if loss_rows else None,
            "samples": sample_count,
            "up_count": sum(row["up_count"] for row in rows),
            "state": max((row.get("state") for row in rows if row.get("state")), key=lambda state: state_priority.get(state, 0), default=None),
        })
    return result


def monitor_detail_context(
    db: Session,
    monitor: NetworkMonitor,
    selected_range: str = "24h",
    check_page: int = 1,
    check_status: str = "all",
    check_q: str = "",
) -> dict:
    thresholds = effective_monitor_thresholds(db, monitor)
    start = range_start(selected_range)
    checks = db.query(NetworkMonitorCheck).filter(NetworkMonitorCheck.monitor_id == monitor.id, NetworkMonitorCheck.checked_at >= start).order_by(NetworkMonitorCheck.checked_at.asc()).all()
    statistics = db.query(NetworkMonitorStatistic).filter(NetworkMonitorStatistic.monitor_id == monitor.id, NetworkMonitorStatistic.bucket_start >= start).order_by(NetworkMonitorStatistic.bucket_start.asc()).all()
    events = db.query(NetworkMonitorEvent).filter(NetworkMonitorEvent.monitor_id == monitor.id, NetworkMonitorEvent.occurred_at >= start).order_by(NetworkMonitorEvent.occurred_at.desc()).limit(100).all()
    outages = db.query(NetworkMonitorOutage).filter(
        NetworkMonitorOutage.monitor_id == monitor.id,
        (NetworkMonitorOutage.ended_at.is_(None)) | (NetworkMonitorOutage.ended_at >= start),
    ).order_by(NetworkMonitorOutage.started_at.desc()).all()
    latest_incident = db.query(NetworkMonitorOutage).filter(NetworkMonitorOutage.monitor_id == monitor.id).order_by(NetworkMonitorOutage.started_at.desc()).first()
    latest_offline_transition = (
        db.query(NetworkMonitorTransition)
        .filter_by(monitor_id=monitor.id, new_state="offline")
        .order_by(NetworkMonitorTransition.transitioned_at.desc())
        .first()
    )
    notification_timing = {
        "probe_interval_seconds": monitor.interval_seconds,
        "failure_threshold": thresholds["failure_threshold"],
        "expected_alert_delay_seconds": monitor.interval_seconds
        * thresholds["failure_threshold"],
        "last_successful_check": None,
        "first_failed_check": None,
        "marked_offline": latest_offline_transition.transitioned_at
        if latest_offline_transition
        else None,
        "outbox_created": None,
        "event_created": None,
        "user_notification_created": None,
        "push_queued": None,
        "push_accepted": None,
    }
    if latest_offline_transition:
        trigger = db.get(
            NetworkMonitorCheck, latest_offline_transition.triggering_observation_id
        )
        first_failed = (
            db.query(NetworkMonitorCheck)
            .filter(
                NetworkMonitorCheck.monitor_id == monitor.id,
                NetworkMonitorCheck.status == "down",
                NetworkMonitorCheck.checked_at <= latest_offline_transition.transitioned_at,
            )
            .order_by(NetworkMonitorCheck.checked_at.desc())
            .limit(max(1, latest_offline_transition.consecutive_failures))
            .all()
        )
        last_success = (
            db.query(NetworkMonitorCheck)
            .filter(
                NetworkMonitorCheck.monitor_id == monitor.id,
                NetworkMonitorCheck.status == "up",
                NetworkMonitorCheck.checked_at
                < (trigger.checked_at if trigger else latest_offline_transition.transitioned_at),
            )
            .order_by(NetworkMonitorCheck.checked_at.desc())
            .first()
        )
        notification_timing["last_successful_check"] = (
            last_success.checked_at if last_success else None
        )
        notification_timing["first_failed_check"] = min(
            (item.checked_at for item in first_failed), default=None
        )
        outbox = (
            db.query(NotificationOutbox)
            .filter_by(correlation_id=latest_offline_transition.correlation_id)
            .order_by(NotificationOutbox.created_at.asc())
            .first()
        )
        if outbox:
            notification_timing["outbox_created"] = outbox.created_at
            event = (
                db.get(NotificationEvent, outbox.notification_event_id)
                if outbox.notification_event_id
                else None
            )
            if event:
                notification_timing["event_created"] = event.created_at
                notification_timing["user_notification_created"] = (
                    db.query(func.min(UserNotification.created_at))
                    .filter_by(notification_event_id=event.id)
                    .scalar()
                )
                notification_ids = db.query(UserNotification.id).filter_by(
                    notification_event_id=event.id
                )
                notification_timing["push_queued"] = (
                    db.query(func.min(NotificationDeliveryAttempt.created_at))
                    .filter(
                        NotificationDeliveryAttempt.channel == "push",
                        NotificationDeliveryAttempt.user_notification_id.in_(
                            notification_ids
                        ),
                    )
                    .scalar()
                )
                notification_timing["push_accepted"] = (
                    db.query(func.min(NotificationDeliveryAttempt.accepted_at))
                    .filter(
                        NotificationDeliveryAttempt.channel == "push",
                        NotificationDeliveryAttempt.status.in_(
                            ["accepted", "accepted_by_push_service"]
                        ),
                        NotificationDeliveryAttempt.user_notification_id.in_(
                            notification_ids
                        ),
                    )
                    .scalar()
                )
    sample_count = len(checks) + sum(row.sample_count for row in statistics)
    up_count = sum(1 for row in checks if row.status == "up") + sum(row.up_count for row in statistics)
    latencies = [row.latency_ms for row in checks if row.latency_ms is not None]
    statistic_latency_samples = [row for row in statistics if row.avg_latency_ms is not None and row.sample_count]
    latency_total = sum(latencies) + sum(row.avg_latency_ms * row.sample_count for row in statistic_latency_samples)
    latency_count = len(latencies) + sum(row.sample_count for row in statistic_latency_samples)
    graph_points = [{"at": row.checked_at, "latency": row.latency_ms, "loss": row.packet_loss_percent, "samples": 1, "up_count": 1 if row.status == "up" else 0, "state": row.health_state} for row in checks]
    graph_points += [{"at": row.bucket_start, "latency": row.avg_latency_ms, "loss": row.avg_packet_loss_percent, "samples": row.sample_count, "up_count": row.up_count, "state": row.health_state} for row in statistics]
    graph_points.sort(key=lambda row: row["at"])
    graph_points = display_points(graph_points, selected_range)
    for point in graph_points:
        point["status"] = point.get("state") or point_health(thresholds, point["latency"], point["loss"], point["up_count"] == point["samples"])
        point["at"] = point["at"].isoformat() + "Z"
    chart_latencies = [row["latency"] for row in graph_points if row["latency"] is not None]
    jitter_values = [abs(current - previous) for previous, current in zip(chart_latencies, chart_latencies[1:])]
    weighted_loss_count = sum(row.sample_count for row in statistics if row.avg_packet_loss_percent is not None) + sum(1 for row in checks if row.packet_loss_percent is not None)
    weighted_loss_total = sum((row.avg_packet_loss_percent or 0) * row.sample_count for row in statistics if row.avg_packet_loss_percent is not None) + sum(row.packet_loss_percent or 0 for row in checks if row.packet_loss_percent is not None)
    failed_checks = sample_count - up_count
    downtime_seconds = sum((row.sample_count - row.up_count) * row.bucket_seconds for row in statistics) + sum(monitor.interval_seconds for row in checks if row.status != "up")
    incident_durations = [((row.ended_at or datetime.utcnow()) - row.started_at).total_seconds() for row in outages]
    incident_rows = [{
        "incident": row,
        "duration_seconds": round(((row.ended_at or datetime.utcnow()) - row.started_at).total_seconds()),
        "failed_checks": sum(1 for check in checks if check.status != "up" and check.checked_at >= row.started_at and (row.ended_at is None or check.checked_at <= row.ended_at)),
        "peak_latency": max((check.latency_ms for check in checks if check.latency_ms is not None and check.checked_at >= row.started_at and (row.ended_at is None or check.checked_at <= row.ended_at)), default=None),
    } for row in outages]
    chart_payload = {
        "points": graph_points,
        "incidents": [{"id": row.id, "start": row.started_at.isoformat() + "Z", "end": row.ended_at.isoformat() + "Z" if row.ended_at else None} for row in outages],
        "thresholds": {"warning": thresholds["latency_warning_ms"], "critical": thresholds["latency_critical_ms"]},
    }
    filtered_checks = []
    clean_check_q = check_q.strip().lower()
    for check in reversed(checks):
        health = check.health_state or point_health(
            thresholds, check.latency_ms, check.packet_loss_percent, check.status == "up"
        )
        if check_status != "all" and health != check_status:
            continue
        searchable = " ".join(str(value or "") for value in (
            check.checked_at, health, check.status, check.latency_ms,
            check.packet_loss_percent, check.error,
        )).lower()
        if clean_check_q and clean_check_q not in searchable:
            continue
        filtered_checks.append(check)
    check_page_size = 50
    check_pages = max(1, math.ceil(len(filtered_checks) / check_page_size))
    check_page = min(check_page, check_pages)
    check_offset = (check_page - 1) * check_page_size
    history = filtered_checks[check_offset:check_offset + check_page_size]
    return {
        "monitor": monitor, "selected_range": selected_range, "checks": history, "events": events,
        "current_state": monitor_state(monitor),
        "outages": outages, "incident_rows": incident_rows, "graph_points": graph_points, "chart_payload": chart_payload,
        "sample_count": sample_count, "availability": round((up_count / sample_count) * 100, 2) if sample_count else None,
        "average_latency": round(latency_total / latency_count, 2) if latency_count else None,
        "median_latency": percentile(chart_latencies, .5), "minimum_latency": min(chart_latencies, default=None),
        "maximum_latency": max(chart_latencies, default=None), "p95_latency": percentile(chart_latencies, .95),
        "p99_latency": percentile(chart_latencies, .99), "average_jitter": round(sum(jitter_values) / len(jitter_values)) if jitter_values else None,
        "average_packet_loss": round(weighted_loss_total / weighted_loss_count, 1) if weighted_loss_count else None,
        "successful_checks": up_count, "failed_checks": failed_checks, "downtime_seconds": round(downtime_seconds),
        "average_recovery_seconds": round(sum(incident_durations) / len(incident_durations)) if incident_durations else None,
        "last_incident": latest_incident,
        "notification_timing": notification_timing,
        "thresholds": thresholds,
        "outage_count": len(outages),
        "latency_label": latency_label,
        "check_count": len(filtered_checks), "check_page": check_page,
        "check_pages": check_pages, "check_status": check_status,
        "check_q": check_q.strip(),
    }


@router.get("")
def network_monitor(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    context = dashboard_context(db)
    monitor_ids = [row["monitor"].id for row in context["rows"]]
    preferences = user_preferences(db, user, monitor_ids, wallboard_display(get_wallboard(db)))
    row_map = {row["monitor"].id: row for row in context["rows"]}
    context["rows"] = [row_map[item] for item in preferences["monitor_order"] if item in row_map]
    return templates.TemplateResponse(request, "network_monitor.html", {
        "user": user, "title": "Uptime",
        "wallboard_preferences": preferences,
        **context,
        **csrf_context(request),
    })


@router.get("/cards")
def network_monitor_cards(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    context = dashboard_context(db)
    monitor_ids = [row["monitor"].id for row in context["rows"]]
    preferences = user_preferences(db, user, monitor_ids, wallboard_display(get_wallboard(db)))
    row_map = {row["monitor"].id: row for row in context["rows"]}
    context["rows"] = [row_map[item] for item in preferences["monitor_order"] if item in row_map]
    return templates.TemplateResponse(request, "_network_monitor_cards.html", {
        "user": user,
        **context,
        **csrf_context(request),
    })


def _traffic_page(request: Request, page: str, user, db: Session):
    context = {
        "user": user, "title": "Network Traffic",
        "traffic_page": page,
        "can_manage_traffic": user.role == "admin",
        **csrf_context(request),
    }
    if page == "overview":
        # Establish onboarding state in the authenticated server-rendered context.
        # The client must not guess that an empty API response means unconfigured.
        traffic_sources = db.query(TrafficSource.provider_key).filter(TrafficSource.is_deleted.is_(False)).all()
        configured_providers = {provider_key for (provider_key,) in traffic_sources}
        context["traffic_onboarding"] = {
            "wan": "configured" if "snmpv3" in configured_providers else "unconfigured",
            "flow": "configured" if configured_providers.intersection({"netflow_v9", "cisco_nsel"}) else "unconfigured",
        }
    return templates.TemplateResponse(request, "network_traffic.html", context)


@router.get("/traffic", name="network_traffic_overview")
def network_traffic_overview_page(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    return _traffic_page(request, "overview", user, db)


@router.get("/traffic/sources/manage", name="network_traffic_sources")
def network_traffic_sources_page(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    return _traffic_page(request, "sources", user, db)


@router.get("/traffic/settings", name="network_traffic_settings")
def network_traffic_settings_page(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    return _traffic_page(request, "settings", user, db)


@router.get("/traffic/discovery", name="network_traffic_discovery")
def network_traffic_discovery_page(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    return _traffic_page(request, "discovery", user, db)


@router.get("/traffic/devices", name="network_traffic_devices")
def network_traffic_devices_page(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    return _traffic_page(request, "devices", user, db)


@router.get("/traffic/diagnostics/view", name="network_traffic_diagnostics")
def network_traffic_diagnostics_page(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    return _traffic_page(request, "diagnostics", user, db)


@router.get("/live")
def live_dashboard_observations(after: int = Query(0, ge=0), db: Session = Depends(get_db), user=Depends(require_user)):
    return JSONResponse(live_dashboard_payload(db, after))


def live_dashboard_payload(db: Session, after: int, allowed_ids: list[int] | None = None) -> dict:
    checks_query = db.query(NetworkMonitorCheck).filter(
        NetworkMonitorCheck.id > after,
        NetworkMonitorCheck.checked_at >= datetime.utcnow() - timedelta(minutes=5),
    )
    if allowed_ids is not None:
        checks_query = checks_query.filter(NetworkMonitorCheck.monitor_id.in_(allowed_ids or [-1]))
    checks = checks_query.order_by(NetworkMonitorCheck.id.asc()).limit(1000).all()
    monitor_ids = {check.monitor_id for check in checks}
    monitors = {row.id: row for row in db.query(NetworkMonitor).filter(NetworkMonitor.id.in_(monitor_ids)).all()} if monitor_ids else {}
    with performance_phase("uptime.live.dashboard_context"):
        context = dashboard_context(db, allowed_ids, include_history=False)
    open_incidents = {
        row.monitor_id: row for row in db.query(NetworkMonitorOutage).filter(NetworkMonitorOutage.ended_at.is_(None)).all()
    }
    observations = []
    previous_latency: dict[int, float | None] = {}
    thresholds_by_monitor = {}
    with performance_phase("uptime.live.observation_payload"):
        for check in checks:
            monitor = monitors.get(check.monitor_id)
            if not monitor:
                continue
            thresholds = thresholds_by_monitor.get(check.monitor_id)
            if thresholds is None:
                thresholds = effective_monitor_thresholds(db, monitor)
                thresholds_by_monitor[check.monitor_id] = thresholds
            prior = previous_latency.get(check.monitor_id)
            jitter = abs(check.latency_ms - prior) if check.latency_ms is not None and prior is not None else None
            observations.append({
                "id": check.id, "monitor_id": check.monitor_id,
                "checked_at": check.checked_at.isoformat() + "Z",
                "status": check.health_state or point_health(thresholds, check.latency_ms, check.packet_loss_percent, check.status == "up"),
                "latency_ms": check.latency_ms, "packet_loss_percent": check.packet_loss_percent,
                "jitter_ms": jitter,
            })
            previous_latency[check.monitor_id] = check.latency_ms
    return {
        "observations": observations,
        "monitors": [{
            "id": row["monitor"].id, "enabled": row["monitor"].is_enabled,
            "status": row["state"], "latency_ms": row["monitor"].last_latency_ms,
            "state_reason": row["monitor"].state_reason,
            "consecutive_successes": row["monitor"].consecutive_successes,
            "recovery_threshold": row["thresholds"]["recovery_threshold"],
            "average_latency_ms": row["average_latency"], "availability": row["uptime"],
            "last_checked_at": row["monitor"].last_checked_at.isoformat() + "Z" if row["monitor"].last_checked_at else None,
            "interval_seconds": row["effective_interval"],
            "incident_started_at": open_incidents[row["monitor"].id].started_at.isoformat() + "Z" if row["monitor"].id in open_incidents else None,
        } for row in context["rows"]],
        "summary": {key: context[key] for key in (
            "total", "up_count", "warning_count", "critical_count", "recovering_count",
            "down_count", "paused_count", "maintenance_count", "unknown_count",
            "active_incidents", "average_latency", "availability_24h", "checks_per_minute",
        )},
        "has_more": len(checks) == 1000,
    }


def _ordered_wallboard_context(db: Session, monitor_ids: list[int], preferences: dict) -> dict:
    order = [item for item in preferences.get("monitor_order", []) if item in set(monitor_ids)]
    order.extend(item for item in monitor_ids if item not in order)
    context = dashboard_context(db, order)
    return {**context, "wallboard_preferences": preferences}


@wallboard_router.get("")
def authenticated_wallboard(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_module_access("network_monitor")),
):
    config = get_wallboard(db)
    monitor_ids = [row.id for row in db.query(NetworkMonitor).order_by(NetworkMonitor.display_name.asc(), NetworkMonitor.id.asc()).all()]
    site_defaults = wallboard_display(config)
    preferences = user_preferences(db, user, monitor_ids, site_defaults)
    return templates.TemplateResponse(request, "network_monitor_wallboard.html", {
        "user": user, "shared": False, "wallboard_name": config.name if config else "Uptime Wallboard",
        "permissions": {"allow_detail_links": True, "allow_check_now": user.role in {"admin", "editor"}, "allow_pause": user.role in {"admin", "editor"}, "allow_reorder": True, "allow_display_changes": True},
        "live_endpoint": "/networking/ip-wan-monitor/live", "preferences_endpoint": "/monitoring/ip-wan-monitor/wallboard/preferences",
        "reset_endpoint": "/monitoring/ip-wan-monitor/wallboard/preferences/reset", "lock_endpoint": None,
        **_ordered_wallboard_context(db, monitor_ids, preferences), **csrf_context(request),
    })


@wallboard_router.put("/preferences")
def save_authenticated_wallboard_preferences(
    request: Request,
    payload: dict = Body(...),
    db: Session = Depends(get_db),
    user=Depends(require_module_access("network_monitor")),
):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    monitor_ids = [row.id for row in db.query(NetworkMonitor.id).order_by(NetworkMonitor.display_name.asc(), NetworkMonitor.id.asc()).all()]
    try:
        preferences = save_user_preferences(
            db, user, payload, monitor_ids, wallboard_display(get_wallboard(db))
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"preferences": preferences}


@wallboard_router.post("/preferences/reset")
def reset_authenticated_wallboard_preferences(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_module_access("network_monitor")),
):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    monitor_ids = [row.id for row in db.query(NetworkMonitor.id).order_by(NetworkMonitor.display_name.asc(), NetworkMonitor.id.asc()).all()]
    return {"preferences": reset_user_preferences(db, user, monitor_ids, wallboard_display(get_wallboard(db)))}


def _shared_access(request: Request, db: Session, token: str):
    row = wallboard_for_token(db, token)
    session = active_session(db, row, request.cookies.get(WALLBOARD_COOKIE)) if row else None
    return row, session


def _shared_error(request: Request, message: str, status_code: int = 404):
    return templates.TemplateResponse(request, "network_monitor_wallboard_challenge.html", {
        "wallboard": None, "error": message, "locked": False, **csrf_context(request),
    }, status_code=status_code)


@wallboard_router.get("/shared/{token}")
def shared_wallboard(token: str, request: Request, db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    if not row or not row.enabled or not row.public_token_hash:
        return _shared_error(request, "This Wallboard link is no longer active.")
    if not session:
        return templates.TemplateResponse(request, "network_monitor_wallboard_challenge.html", {
            "wallboard": row, "error": None, "locked": is_locked(db, row, trusted_client_ip(request)),
            "remember_enabled": row.remember_display_enabled, **csrf_context(request),
        })
    monitor_ids = allowed_monitor_ids(db, row)
    display = wallboard_display(row)
    permissions = wallboard_permissions(row)
    if permissions["allow_display_changes"]:
        try:
            session_display = json.loads(session.display_options_json or "{}")
        except json.JSONDecodeError:
            session_display = {}
        display = {**display, **normalise_display_options(session_display, display)}
        if isinstance(session_display, dict) and session_display.get("columns") in VALID_COLUMNS:
            display["columns"] = session_display["columns"]
        if isinstance(session_display, dict) and session_display.get("density") in VALID_DENSITIES:
            display["density"] = session_display["density"]
        try:
            temporary = json.loads(session.monitor_order_json or "[]")
        except json.JSONDecodeError:
            temporary = []
        if permissions["allow_reorder"] and isinstance(temporary, list):
            order = [item for item in temporary if isinstance(item, int) and item in monitor_ids]
            order.extend(item for item in monitor_ids if item not in order)
            monitor_ids = order
    preferences = {"monitor_order": monitor_ids, **display}
    return templates.TemplateResponse(request, "network_monitor_wallboard.html", {
        "user": None, "shared": True, "wallboard_name": row.name, "permissions": permissions,
        "shared_csrf": _shared_csrf_value(session), "live_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/data",
        "preferences_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/preferences",
        "reset_endpoint": None, "lock_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/lock",
        "forget_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/forget", "remembered": session.remembered,
        "wallboard_token": token, **_ordered_wallboard_context(db, monitor_ids, preferences), **csrf_context(request),
    })


@wallboard_router.get("/shared/{token}/monitors/{monitor_id}/data")
def shared_wallboard_monitor_data(token: str, monitor_id: int, request: Request, after: int = Query(0, ge=0), db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    if not row or not session or not wallboard_permissions(row).get("allow_detail_links") or monitor_id not in allowed_monitor_ids(db, row):
        raise HTTPException(status_code=404, detail="Monitor not found")
    return JSONResponse(live_dashboard_payload(db, after, [monitor_id]))


@wallboard_router.post("/shared/{token}/authenticate")
def authenticate_shared_wallboard(
    token: str,
    request: Request,
    passcode: str = Form(..., max_length=128),
    remember_display: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    validate_csrf_token(request, csrf_token)
    row = wallboard_for_token(db, token)
    if not row or not row.enabled:
        return _shared_error(request, GENERIC_CREDENTIAL_ERROR, 400)
    valid, locked = verify_challenge(db, row, passcode, trusted_client_ip(request))
    write_audit(db, None, "wallboard_challenge_succeeded" if valid else "wallboard_challenge_failed", "network_monitor_wallboard", str(row.id), trusted_client_ip(request), category="security", severity="info" if valid else "warning")
    if not valid:
        return templates.TemplateResponse(request, "network_monitor_wallboard_challenge.html", {
            "wallboard": row, "error": "Too many attempts. Please try again later." if locked else GENERIC_CREDENTIAL_ERROR,
            "locked": locked, "remember_enabled": row.remember_display_enabled, **csrf_context(request),
        }, status_code=429 if locked else 400)
    raw_token, csrf, session = start_session(db, row, remembered=remember_display == "1")
    session.display_options_json = json.dumps({"csrf": csrf}, separators=(",", ":"))
    db.commit()
    safe_token = quote(token, safe="")
    response = RedirectResponse(f"/monitoring/ip-wan-monitor/wallboard/shared/{safe_token}", status_code=303)
    max_age = 315360000 if session.expires_at is None else max(1, int((session.expires_at - datetime.utcnow()).total_seconds()))
    response.set_cookie(WALLBOARD_COOKIE, raw_token, max_age=max_age, httponly=True, secure=request.url.scheme == "https", samesite="lax", path=f"/monitoring/ip-wan-monitor/wallboard/shared/{safe_token}")
    return response


def _shared_csrf_value(session: NetworkMonitorWallboardSession) -> str:
    try:
        value = json.loads(session.display_options_json or "{}").get("csrf", "")
    except (json.JSONDecodeError, AttributeError):
        value = ""
    return str(value)


@wallboard_router.get("/shared/{token}/data")
def shared_wallboard_data(token: str, request: Request, after: int = Query(0, ge=0), db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    if not row or not session:
        raise HTTPException(status_code=401, detail="Wallboard session expired")
    return JSONResponse(live_dashboard_payload(db, after, allowed_monitor_ids(db, row)))


@wallboard_router.post("/shared/{token}/collection-rate")
def set_shared_wallboard_collection_rate(
    token: str,
    request: Request,
    mode: str = Form(..., max_length=20),
    client_id: str = Form(..., min_length=1, max_length=80, pattern=r"^[A-Za-z0-9-]+$"),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    row, session = _shared_access(request, db, token)
    if not row or not session or not verify_session_csrf(session, csrf_token) or not wallboard_permissions(row).get("allow_display_changes"):
        raise HTTPException(status_code=403, detail="Forbidden")
    if mode not in {*DASHBOARD_INTERVALS, "paused"}:
        raise HTTPException(status_code=400, detail="Unsupported collection rate")
    lease_id = f"wallboard-{row.id}-{session.id}-{client_id}"
    changed = set_dashboard_interval_override(lease_id, mode)
    if changed:
        interval = DASHBOARD_INTERVALS.get(mode)
        detail = f"Shared Wallboard backend interval set to {interval} seconds" if interval else "Shared Wallboard backend interval override released"
        write_audit(db, None, "update", "network_monitor_wallboard", str(row.id), trusted_client_ip(request), detail=detail, metadata={"mode": mode})
    return JSONResponse({"ok": True, "mode": mode, "effective_interval_seconds": active_dashboard_interval()})


@wallboard_router.get("/shared/{token}/monitors/{monitor_id}")
def shared_wallboard_monitor(token: str, monitor_id: int, request: Request, db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    permissions = wallboard_permissions(row) if row else {}
    if not row or not session or not permissions.get("allow_detail_links") or monitor_id not in allowed_monitor_ids(db, row):
        raise HTTPException(status_code=404, detail="Monitor not found")
    display = {**wallboard_display(row), "show_summary": False, "show_actions": permissions.get("allow_check_now") or permissions.get("allow_pause")}
    return templates.TemplateResponse(request, "network_monitor_wallboard.html", {
        "user": None, "shared": True, "wallboard_name": f"{row.name} - Monitor detail", "permissions": {**permissions, "allow_detail_links": False, "allow_reorder": False, "allow_display_changes": False},
        "shared_csrf": _shared_csrf_value(session), "live_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/monitors/{monitor_id}/data",
        "preferences_endpoint": "", "reset_endpoint": None, "lock_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/lock",
        "forget_endpoint": f"/monitoring/ip-wan-monitor/wallboard/shared/{token}/forget", "remembered": session.remembered,
        "wallboard_token": token, **_ordered_wallboard_context(db, [monitor_id], {"monitor_order": [monitor_id], **display}), **csrf_context(request),
    })


@wallboard_router.put("/shared/{token}/preferences")
def save_shared_wallboard_preferences(token: str, request: Request, payload: dict = Body(...), db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    if not row or not session or not verify_session_csrf(session, request.headers.get("x-wallboard-csrf")):
        raise HTTPException(status_code=403, detail="Forbidden")
    permissions = wallboard_permissions(row)
    monitor_ids = allowed_monitor_ids(db, row)
    if not permissions["allow_display_changes"] and not permissions["allow_reorder"]:
        raise HTTPException(status_code=403, detail="Display changes are disabled")
    if permissions["allow_display_changes"]:
        columns = payload.get("columns") if payload.get("columns") in VALID_COLUMNS else row.default_columns
        density = payload.get("density") if payload.get("density") in VALID_DENSITIES else row.default_density
        session.display_options_json = json.dumps({"csrf": _shared_csrf_value(session), "columns": columns, "density": density, **normalise_display_options(payload, wallboard_display(row))}, separators=(",", ":"))
    if permissions["allow_reorder"] and isinstance(payload.get("monitor_order"), list):
        order = [item for item in payload["monitor_order"] if isinstance(item, int) and item in monitor_ids]
        order.extend(item for item in monitor_ids if item not in order)
        session.monitor_order_json = json.dumps(order, separators=(",", ":"))
    db.commit()
    return {"ok": True}


@wallboard_router.post("/shared/{token}/lock")
def lock_shared_wallboard(token: str, request: Request, csrf_token: str = Form(...), db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    if not row or not session or not verify_session_csrf(session, csrf_token):
        raise HTTPException(status_code=403, detail="Forbidden")
    safe_token = quote(token, safe="")
    response = RedirectResponse(f"/monitoring/ip-wan-monitor/wallboard/shared/{safe_token}", status_code=303)
    response.delete_cookie(WALLBOARD_COOKIE, path=f"/monitoring/ip-wan-monitor/wallboard/shared/{safe_token}")
    return response


@wallboard_router.post("/shared/{token}/forget")
def forget_shared_wallboard(token: str, request: Request, csrf_token: str = Form(...), db: Session = Depends(get_db)):
    row, session = _shared_access(request, db, token)
    if not row or not session or not verify_session_csrf(session, csrf_token):
        raise HTTPException(status_code=403, detail="Forbidden")
    session.revoked_at = datetime.utcnow()
    db.commit()
    safe_token = quote(token, safe="")
    response = RedirectResponse(f"/monitoring/ip-wan-monitor/wallboard/shared/{safe_token}", status_code=303)
    response.delete_cookie(WALLBOARD_COOKIE, path=f"/monitoring/ip-wan-monitor/wallboard/shared/{safe_token}")
    return response


def _shared_action_access(request: Request, db: Session, token: str, monitor_id: int, permission: str, csrf_token: str):
    row, session = _shared_access(request, db, token)
    if not row or not session or not verify_session_csrf(session, csrf_token) or not wallboard_permissions(row).get(permission):
        raise HTTPException(status_code=403, detail="Forbidden")
    if monitor_id not in allowed_monitor_ids(db, row):
        raise HTTPException(status_code=404, detail="Monitor not found")
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    return row, monitor


@wallboard_router.post("/shared/{token}/monitors/{monitor_id}/refresh")
def shared_check_now(token: str, monitor_id: int, request: Request, csrf_token: str = Form(...), db: Session = Depends(get_db)):
    row, monitor = _shared_action_access(request, db, token, monitor_id, "allow_check_now", csrf_token)
    if not monitor.is_enabled:
        raise HTTPException(status_code=409, detail="Monitor is paused")
    run_monitor_check_by_id(monitor.id)
    write_audit(db, None, "check_now", "network_monitor_wallboard", str(row.id), trusted_client_ip(request), detail="Shared Wallboard monitor check requested", metadata={"monitor_id": monitor.id})
    return {"ok": True}


@wallboard_router.post("/shared/{token}/monitors/{monitor_id}/toggle")
def shared_toggle_monitor(token: str, monitor_id: int, request: Request, csrf_token: str = Form(...), db: Session = Depends(get_db)):
    row, monitor = _shared_action_access(request, db, token, monitor_id, "allow_pause", csrf_token)
    monitor.is_enabled = not monitor.is_enabled
    db.commit()
    write_audit(db, None, "resume" if monitor.is_enabled else "pause", "network_monitor_wallboard", str(row.id), trusted_client_ip(request), detail="Shared Wallboard monitor collection state changed", metadata={"monitor_id": monitor.id})
    return {"ok": True}


@router.post("/collection-rate")
def set_collection_rate(
    request: Request,
    mode: str = Form(..., max_length=20),
    client_id: str = Form(..., min_length=1, max_length=80, pattern=r"^[A-Za-z0-9-]+$"),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_editor),
):
    validate_csrf_token(request, csrf_token)
    if mode not in {*DASHBOARD_INTERVALS, "paused"}:
        raise HTTPException(status_code=400, detail="Unsupported collection rate")
    changed = set_dashboard_interval_override(client_id, mode)
    if changed:
        interval = DASHBOARD_INTERVALS.get(mode)
        detail = f"Dashboard backend interval set to {interval} seconds" if interval else "Dashboard backend interval override released"
        write_audit(db, user, "update", "network_monitor_collection_rate", None, trusted_client_ip(request), detail=detail)
    return JSONResponse({"ok": True, "mode": mode, "effective_interval_seconds": active_dashboard_interval()})


@router.get("/diagnostics")
def scheduler_diagnostics(user=Depends(require_admin)):
    """Expose non-secret scheduler liveness data to site administrators."""
    return JSONResponse(
        monitor_scheduler_diagnostics(),
        headers={"Cache-Control": "no-store"},
    )


def _traffic_config(db: Session) -> TrafficMonitoringConfiguration:
    row = db.get(TrafficMonitoringConfiguration, 1)
    if row is None:
        row = TrafficMonitoringConfiguration(id=1, is_enabled=False)
        db.add(row)
        db.flush()
    return row


@router.get("/traffic/config")
def traffic_configuration(db: Session = Depends(get_db), user=Depends(require_user)):
    row = _traffic_config(db)
    return {
        "is_enabled": row.is_enabled,
        "high_resolution_retention_hours": row.high_resolution_retention_hours,
        "five_minute_retention_days": row.five_minute_retention_days,
        "hourly_retention_days": row.hourly_retention_days,
        "daily_retention_days": row.daily_retention_days,
    }


@router.put("/traffic/config")
def update_traffic_configuration(
    request: Request,
    payload: TrafficConfigurationPayload,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    if payload.five_minute_retention_days > payload.hourly_retention_days or payload.hourly_retention_days > payload.daily_retention_days:
        raise HTTPException(status_code=400, detail="Retention tiers must increase from five-minute to hourly to daily history.")
    row = _traffic_config(db)
    before = {key: getattr(row, key) for key in payload.model_fields}
    for key, value in payload.model_dump().items():
        setattr(row, key, value)
    db.commit()
    write_audit(
        db, user, "update", "traffic_monitoring_configuration", "1",
        trusted_client_ip(request), detail="Updated Network Traffic feature and retention configuration",
        metadata={"before": before, "after": payload.model_dump()},
    )
    return traffic_configuration(db, user)


@router.get("/traffic/sources")
def traffic_sources(db: Session = Depends(get_db), user=Depends(require_user)):
    rows = db.query(TrafficSource).filter(TrafficSource.is_deleted.is_(False)).order_by(TrafficSource.name.asc()).all()
    flow_states = {state.source_id: state for state in db.query(TrafficFlowCollectorState).all()}
    global_state = db.get(TrafficFlowCollectorGlobalState, 1)
    return {"sources": [_traffic_source_public(row, flow_states=flow_states, global_state=global_state) for row in rows]}


@router.get("/traffic/overview")
def traffic_overview(db: Session = Depends(get_db), user=Depends(require_user)):
    """Return bounded, aggregate-only dashboard data; never returns counters or credentials."""
    config = _traffic_config(db)
    sources = db.query(TrafficSource).filter(TrafficSource.is_deleted.is_(False)).order_by(TrafficSource.name.asc()).all()
    flow_states = {state.source_id: state for state in db.query(TrafficFlowCollectorState).all()}
    global_state = db.get(TrafficFlowCollectorGlobalState, 1)
    now = datetime.utcnow()
    today = datetime(now.year, now.month, now.day)
    interfaces = [item for source in sources for item in source.interfaces if item.is_enabled and item.is_wan]
    aggregate_rows = db.query(TrafficAggregate).filter(
        TrafficAggregate.bucket_seconds == 300,
        TrafficAggregate.bucket_start >= today,
    ).order_by(TrafficAggregate.bucket_start.asc()).limit(10000).all()
    totals = {"download": 0, "upload": 0}
    estimated = False
    history: dict[datetime, dict[str, int | bool]] = {}
    allowed_interfaces = {item.id for item in interfaces}
    for row in aggregate_rows:
        if row.interface_id not in allowed_interfaces or row.direction not in totals:
            continue
        totals[row.direction] += row.bytes_total or 0
        estimated = estimated or bool(row.is_approximate)
        point = history.setdefault(row.bucket_start, {"download": 0, "upload": 0, "estimated": False})
        point[row.direction] += row.bytes_total or 0
        point["estimated"] = bool(point["estimated"]) or bool(row.is_approximate)
    flow_rows = db.query(TrafficFlowAggregate).filter(
        TrafficFlowAggregate.bucket_seconds == 300,
        TrafficFlowAggregate.bucket_start >= today,
    ).order_by(TrafficFlowAggregate.bucket_start.asc()).limit(10000).all()
    flow_totals = {"bytes": 0, "packets": 0}
    flow_history: dict[datetime, dict[str, int | str]] = {}
    for row in flow_rows:
        flow_totals["bytes"] += row.bytes_total or 0
        flow_totals["packets"] += row.packets_total or 0
        point = flow_history.setdefault(row.bucket_start, {"bytes": 0, "packets": 0, "data_quality": "complete"})
        point["bytes"] += row.bytes_total or 0
        point["packets"] += row.packets_total or 0
        if row.data_quality == "partial":
            point["data_quality"] = "partial"
    last_observation = max((source.last_counter_observation_at for source in sources if source.last_counter_observation_at), default=None)
    return {
        "module_enabled": bool(config.is_enabled),
        "sources": [_traffic_source_public(source, flow_states=flow_states, global_state=global_state, now=now) for source in sources],
        "summary": {
            "download_bps": sum((source.last_rate_in_bps or 0) for source in sources if source.is_enabled),
            "upload_bps": sum((source.last_rate_out_bps or 0) for source in sources if source.is_enabled),
            "download_bytes_today": totals["download"],
            "upload_bytes_today": totals["upload"],
            "estimated": estimated,
            "wan_interfaces": len(interfaces),
            "last_observation_at": last_observation.isoformat() + "Z" if last_observation else None,
        },
        "flow_summary": {"bytes_today": flow_totals["bytes"], "packets_today": flow_totals["packets"], "last_observation_at": max((row.last_observed_at for row in flow_rows if row.last_observed_at), default=None).isoformat() + "Z" if any(row.last_observed_at for row in flow_rows) else None},
        "device_summary": {
            "opted_in_count": db.query(func.count(TrafficDeviceMonitoring.ip_address_id)).filter(TrafficDeviceMonitoring.is_enabled.is_(True)).scalar() or 0,
            "attributable_bytes_today": sum(max(0, int(row.bytes_total or 0)) for row in db.query(TrafficDeviceAggregate).filter(TrafficDeviceAggregate.bucket_seconds == 300, TrafficDeviceAggregate.bucket_start >= today).all()),
        },
        "flow_history": [{"at": at.isoformat() + "Z", **value} for at, value in flow_history.items()],
        "history": [
            {"at": at.isoformat() + "Z", "download_bytes": value["download"], "upload_bytes": value["upload"], "estimated": value["estimated"]}
            for at, value in history.items()
        ],
    }


@router.get("/traffic/report")
def traffic_reporting_report(
    report_range: str = Query("24h", alias="range", max_length=6),
    start: str | None = Query(None, max_length=40),
    end: str | None = Query(None, max_length=40),
    source_id: int | None = Query(None, ge=1),
    device_id: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    """Return the bounded reporting payload used by the central dashboard."""
    window = None
    try:
        if report_range == "custom":
            # One validated window (site timezone) for the graph, totals and devices.
            window = custom_report_window(db, start, end)
        else:
            report_window(report_range)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if source_id is not None and not db.query(TrafficSource.id).filter(
        TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)
    ).first():
        raise HTTPException(status_code=404, detail="Traffic source not found")
    device_reporting_available = has_module_access(db, user, "vlan_ip_manager")
    if device_id is not None and not device_reporting_available:
        raise HTTPException(status_code=403, detail="VLAN/IP Manager access required for device reporting")
    if device_id is not None and not db.query(TrafficDeviceMonitoring.ip_address_id).filter(
        TrafficDeviceMonitoring.ip_address_id == device_id,
        TrafficDeviceMonitoring.is_enabled.is_(True),
    ).first():
        raise HTTPException(status_code=404, detail="Opted-in device not found")
    payload = {"wan": wan_report(db, report_range=report_range, source_id=source_id, window=window), "devices": {"available": False, "range": report_range, "bucket_seconds": None, "devices": []}}
    if device_reporting_available:
        payload["devices"] = {"available": True, **device_report(db, report_range=report_range, now=None, window=window)}
    if device_id is not None:
        payload["device"] = device_history(db, device_id, report_range=report_range, window=window)
    return payload


@router.get("/traffic/device-usage")
def traffic_device_usage_report(
    report_range: str = Query("24h", alias="range", max_length=6),
    q: str = Query("", max_length=120),
    start: str | None = Query(None, max_length=40),
    end: str | None = Query(None, max_length=40),
    page: int = Query(1, ge=1, le=100000),
    sort: str = Query("total", max_length=20),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    try:
        if report_range != "custom":
            report_window(report_range)
        return device_usage_report(db, user, report_range=report_range, start_text=start, end_text=end, query=q, page=page, sort=sort)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _reset_non_snmp_polling_state(source: TrafficSource) -> None:
    """Remove stale SNMP scheduler state when a source is flow-only."""
    source.health_state = "unconfigured"
    source.health_reason = None
    source.last_success_at = None
    source.last_received_at = None
    source.last_failed_at = None
    source.last_error_category = None
    source.last_poll_duration_ms = None
    source.consecutive_failures = 0
    source.backoff_until = None


@router.post("/traffic/sources", status_code=201)
def create_traffic_source(
    request: Request,
    payload: TrafficSourcePayload,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    try:
        values = validate_source_input(payload.model_dump())
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if db.query(TrafficSource).filter(TrafficSource.name == values["name"], TrafficSource.is_deleted.is_(False)).first():
        raise HTTPException(status_code=409, detail="A traffic source with this name already exists.")
    row = TrafficSource(**values, health_state="unconfigured")
    apply_source_secrets(row, payload.model_dump(), creating=True)
    if row.provider_key != "snmpv3":
        _reset_non_snmp_polling_state(row)
    if row.is_enabled and row.provider_key == "snmpv3" and (not row.encrypted_snmp_authentication or not row.encrypted_snmp_privacy or not row.snmp_auth_protocol or not row.snmp_privacy_protocol):
        raise HTTPException(status_code=400, detail="Enabled SNMPv3 sources require authentication, privacy and protocol configuration.")
    db.add(row)
    db.commit()
    write_audit(db, user, "create", "traffic_source", str(row.id), trusted_client_ip(request), detail="Created traffic source", metadata={"provider_key": row.provider_key, "source_category": row.source_category})
    return source_public_dict(row)


@router.put("/traffic/sources/{source_id}")
def update_traffic_source(
    source_id: int,
    request: Request,
    payload: TrafficSourcePayload,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    row = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not row:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    try:
        values = validate_source_input(payload.model_dump(), existing=row)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    duplicate = db.query(TrafficSource).filter(TrafficSource.name == values["name"], TrafficSource.id != row.id, TrafficSource.is_deleted.is_(False)).first()
    if duplicate:
        raise HTTPException(status_code=409, detail="A traffic source with this name already exists.")
    before = source_public_dict(row)
    for key, value in values.items():
        setattr(row, key, value)
    apply_source_secrets(row, payload.model_dump())
    if row.provider_key != "snmpv3":
        _reset_non_snmp_polling_state(row)
    if row.is_enabled and row.provider_key == "snmpv3" and (not row.encrypted_snmp_authentication or not row.encrypted_snmp_privacy or not row.snmp_auth_protocol or not row.snmp_privacy_protocol):
        raise HTTPException(status_code=400, detail="Enabled SNMPv3 sources require authentication, privacy and protocol configuration.")
    db.commit()
    write_audit(db, user, "update", "traffic_source", str(row.id), trusted_client_ip(request), detail="Updated traffic source", metadata={"before": {"name": before["name"], "provider_key": before["provider_key"], "is_enabled": before["is_enabled"]}, "after": {"name": row.name, "provider_key": row.provider_key, "is_enabled": row.is_enabled}})
    return source_public_dict(row)


@router.delete("/traffic/sources/{source_id}")
def delete_traffic_source(source_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    row = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not row:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    row.is_deleted = True
    row.is_enabled = False
    row.configuration_state = "disabled"
    row.deleted_at = datetime.utcnow()
    db.commit()
    write_audit(db, user, "delete", "traffic_source", str(row.id), trusted_client_ip(request), detail="Retired traffic source configuration; historical data remains retained")
    return {"ok": True}


@router.get("/traffic/sources/{source_id}/interfaces")
def traffic_interfaces(source_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    source = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not source:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    return {"interfaces": [{"id": row.id, "interface_key": row.interface_key, "interface_index": row.interface_index, "display_name": row.display_name, "description": row.description, "admin_status": row.admin_status, "oper_status": row.oper_status, "is_enabled": row.is_enabled, "is_wan": row.is_wan, "inbound_direction": row.inbound_direction, "outbound_direction": row.outbound_direction, "speed_bps": row.speed_bps, "last_discovered_at": row.last_discovered_at.isoformat() + "Z" if row.last_discovered_at else None} for row in db.query(TrafficInterface).filter(TrafficInterface.source_id == source.id).order_by(TrafficInterface.display_name.asc()).all()]}


@router.post("/traffic/sources/{source_id}/interfaces/discover")
async def discover_traffic_interfaces(source_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    source = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not source:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    try:
        snapshots = await discover_source_interfaces(db, source)
    except SNMPProviderError as exc:
        source.health_state = "error" if exc.category in {"authentication_failure", "configuration_error"} else "degraded"
        source.last_error_category = exc.category
        source.last_failed_at = datetime.utcnow()
        db.commit()
        write_audit(db, user, "discover_failed", "traffic_source", str(source.id), trusted_client_ip(request), detail="SNMP interface discovery failed", metadata={"error_category": exc.category})
        raise HTTPException(status_code=502, detail=f"SNMP interface discovery failed: {exc}") from None
    db.commit()
    write_audit(db, user, "discover", "traffic_source", str(source.id), trusted_client_ip(request), detail="Discovered SNMP interfaces", metadata={"interface_count": len(snapshots)})
    return {"interfaces": [{"interface_index": row.interface_index, "interface_key": row.interface_key, "display_name": row.display_name, "oper_status": row.oper_status, "admin_status": row.admin_status, "speed_bps": row.speed_bps, "counter_bits": row.counter_bits} for row in snapshots]}


@router.post("/traffic/sources/{source_id}/test")
async def test_traffic_source(source_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    source = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not source:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    try:
        polling_interval = int(source.polling_interval_seconds or 60)
        await SNMPv3Provider(timeout_seconds=min(10, max(1, polling_interval // 2)), retries=0).test_connection(source)
    except SNMPProviderError as exc:
        write_audit(db, user, "connection_test_failed", "traffic_source", str(source.id), trusted_client_ip(request), detail="SNMP connection test failed", metadata={"error_category": exc.category})
        raise HTTPException(status_code=502, detail=f"SNMP connection test failed: {exc}") from None
    write_audit(db, user, "connection_test", "traffic_source", str(source.id), trusted_client_ip(request), detail="SNMP connection test succeeded", metadata={"probe": "sysUpTime.0"})
    return {"ok": True, "probe": "sysUpTime.0"}


def _traffic_source_or_404(db: Session, source_id: int) -> TrafficSource:
    source = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not source:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    return source


@router.get("/traffic/sources/{source_id}/bandwidth")
def traffic_bandwidth(source_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    source = _traffic_source_or_404(db, source_id)
    interfaces = []
    for interface in source.interfaces:
        if not interface.is_enabled:
            continue
        observation = db.query(TrafficCounterObservation).filter_by(interface_id=interface.id).order_by(TrafficCounterObservation.observed_at.desc()).first()
        inbound = observation.inbound_bps if observation else None
        outbound = observation.outbound_bps if observation else None
        interfaces.append({"id": interface.id, "name": interface.display_name, "is_wan": interface.is_wan, "speed_bps": interface.speed_bps, "inbound_bps": inbound, "outbound_bps": outbound, "download_bps": inbound if interface.inbound_direction == "download" else outbound if interface.outbound_direction == "download" else None, "upload_bps": inbound if interface.inbound_direction == "upload" else outbound if interface.outbound_direction == "upload" else None, "inbound_direction": interface.inbound_direction, "outbound_direction": interface.outbound_direction, "observed_at": observation.observed_at.isoformat() + "Z" if observation else None})
    return {"source_id": source.id, "health_state": source.health_state, "last_observation_at": source.last_counter_observation_at.isoformat() + "Z" if source.last_counter_observation_at else None, "interfaces": interfaces}


@router.get("/traffic/sources/{source_id}/interfaces/{interface_id}/history")
def traffic_interface_history(source_id: int, interface_id: int, hours: int = Query(24, ge=1, le=24 * 30), db: Session = Depends(get_db), user=Depends(require_user)):
    source = _traffic_source_or_404(db, source_id)
    interface = db.query(TrafficInterface).filter_by(id=interface_id, source_id=source.id).first()
    if not interface:
        raise HTTPException(status_code=404, detail="Traffic interface not found")
    start = datetime.utcnow() - timedelta(hours=hours)
    rows = db.query(TrafficAggregate).filter(TrafficAggregate.source_id == source.id, TrafficAggregate.interface_id == interface.id, TrafficAggregate.bucket_seconds == 300, TrafficAggregate.bucket_start >= start).order_by(TrafficAggregate.bucket_start.asc()).limit(2000).all()
    return {"source_id": source.id, "interface_id": interface.id, "hours": hours, "rows": [{"at": row.bucket_start.isoformat() + "Z", "bucket_seconds": row.bucket_seconds, "direction": row.direction, "traffic_class": row.traffic_class, "bytes_total": row.bytes_total, "sample_count": row.sample_count, "is_approximate": bool(row.is_approximate)} for row in rows]}


@router.get("/traffic/diagnostics")
def traffic_diagnostics_endpoint(db: Session = Depends(get_db), user=Depends(require_admin)):
    rows = db.query(TrafficSource).filter(TrafficSource.is_deleted.is_(False)).order_by(TrafficSource.name.asc()).all()
    now = datetime.utcnow()
    scheduler = polling_diagnostics()
    global_state = db.get(TrafficFlowCollectorGlobalState, 1)
    flow_states = {state.source_id: state for state in db.query(TrafficFlowCollectorState).all()}
    flow_sources = [row for row in rows if row.provider_key in {"netflow_v9", "cisco_nsel"}]
    flow_config = collector_settings()
    if "KAYA_FLOW_COLLECTOR_BIND_ADDRESS" not in os.environ:
        # The application process cannot prove the bind address of a separate
        # collector container when deployment configuration is not shared.
        flow_config = {**flow_config, "bind_address": None}
    flow_source_details = []
    for source in flow_sources:
        try:
            exporter_count = len(json.loads(source.exporter_allowlist_json or "[]"))
        except (TypeError, ValueError):
            exporter_count = 0
        detail = {"id": source.id, "name": source.name, "provider_key": source.provider_key, "collector_port": source.collector_port, "exporter_count": exporter_count}
        if source.id in flow_states:
            for key in ("listener_state", "last_datagram_at", "last_valid_flow_at", "packets_accepted", "packets_rejected", "unknown_exporter_packets", "malformed_packets", "decode_failures", "sequence_gaps", "exporter_restarts", "unknown_templates", "last_unknown_template_id", "last_unknown_template_exporter", "last_unknown_template_source_id", "last_template_error_category", "last_unknown_template_at", "template_cache_size", "queue_depth", "queue_drops", "duplicate_events", "out_of_order_events", "persistence_failures", "last_aggregate_write_at", "last_error_category"):
                value = getattr(flow_states[source.id], key)
                detail[key] = value.isoformat() + "Z" if isinstance(value, datetime) else value
            try:
                lifecycle = json.loads(flow_states[source.id].template_lifecycle_json or "[]")
            except (TypeError, ValueError):
                lifecycle = []
            detail["template_lifecycle"] = lifecycle[-32:] if isinstance(lifecycle, list) else []
            try:
                summary = json.loads(flow_states[source.id].template_lifecycle_summary_json or "{}")
            except (TypeError, ValueError):
                summary = {}
            detail["template_lifecycle_summary"] = list(summary.values())[:64] if isinstance(summary, dict) else []
        flow_source_details.append(detail)
    accounting = db.query(TrafficFlowAccountingAggregate).filter(TrafficFlowAccountingAggregate.bucket_start >= now - timedelta(days=1)).all()
    snmp_rows = [row for row in rows if row.provider_key == "snmpv3"]
    return {"scheduler": scheduler, "sources": [{"id": row.id, "name": row.name, "is_enabled": row.is_enabled, "configuration_state": row.configuration_state, "health_state": row.health_state, "health_reason": row.health_reason, "last_success_at": row.last_success_at.isoformat() + "Z" if row.last_success_at else None, "last_failed_at": row.last_failed_at.isoformat() + "Z" if row.last_failed_at else None, "last_error_category": row.last_error_category, "last_poll_duration_ms": row.last_poll_duration_ms, "consecutive_failures": row.consecutive_failures, "backoff_until": row.backoff_until.isoformat() + "Z" if row.backoff_until else None, "last_counter_observation_at": row.last_counter_observation_at.isoformat() + "Z" if row.last_counter_observation_at else None, "data_fresh": bool(row.last_success_at and now - row.last_success_at <= timedelta(seconds=row.polling_interval_seconds * 3)), "collection_state": "poller_stopped" if scheduler.get("state") == "stopped" and row.is_enabled else "not_scheduled" if scheduler.get("state") in {"disabled", "standby"} and row.is_enabled else row.health_state} for row in snmp_rows], "flow_collector": {"configured": bool(flow_sources), "enabled": bool(flow_config["enabled"]), "bind_address": flow_config["bind_address"], "internal_bind_address": flow_config["bind_address"], "published_host_address": None, "binding_guidance": "The collector bind is process-local telemetry. Verify Docker's published host binding with `docker port <collector-container>`." , "port": flow_config["port"], "listener_state": global_state.listener_state if global_state else "never_started", "last_datagram_at": global_state.last_datagram_at.isoformat() + "Z" if global_state and global_state.last_datagram_at else None, "packets_received": global_state.packets_received if global_state else 0, "unknown_exporter_packets": global_state.unknown_exporter_packets if global_state else 0, "rate_limited_packets": global_state.rate_limited_packets if global_state else 0, "oversized_packets": global_state.oversized_packets if global_state else 0, "sources": flow_source_details}, "accounting": {"rows_24h": len(accounting), "unresolved_rows": sum(1 for row in accounting if row.attribution_state != "resolved"), "unclassified_bytes": sum(row.bytes_total or 0 for row in accounting if row.traffic_class == "unknown"), "incomplete_rows": sum(1 for row in accounting if row.data_quality != "complete")}}


@router.get("/traffic/accounting")
def traffic_accounting(hours: int = Query(24, ge=1, le=24 * 30), db: Session = Depends(get_db), user=Depends(require_user)):
    start = datetime.utcnow() - timedelta(hours=hours)
    rows = db.query(TrafficFlowAccountingAggregate).filter(TrafficFlowAccountingAggregate.bucket_seconds == 300, TrafficFlowAccountingAggregate.bucket_start >= start).order_by(TrafficFlowAccountingAggregate.bucket_start.asc()).limit(10000).all()
    return {"hours": hours, "rows": [{"source_id": row.source_id, "at": row.bucket_start.isoformat() + "Z", "bucket_seconds": row.bucket_seconds, "traffic_class": row.traffic_class, "bytes_total": row.bytes_total, "packets_total": row.packets_total, "data_quality": row.data_quality, "classification_confidence": row.classification_confidence, "attribution_state": row.attribution_state, "unresolved_reason": row.unresolved_reason} for row in rows]}


@router.get("/traffic/reconciliation")
def traffic_reconciliation(source_id: int, hours: int = Query(24, ge=1, le=24 * 30), interface_id: int | None = Query(None, ge=1), db: Session = Depends(get_db), user=Depends(require_user)):
    source = _traffic_source_or_404(db, source_id)
    if interface_id is not None and not db.query(TrafficInterface).filter_by(id=interface_id, source_id=source.id).first():
        raise HTTPException(status_code=404, detail="Traffic interface not found")
    start = datetime.utcnow() - timedelta(hours=hours)
    row = reconcile_window(db, source_id=source.id, window_start=start, window_end=datetime.utcnow(), interface_id=interface_id, persist=False)
    return {"source_id": row.source_id, "interface_id": row.interface_id, "window_start": row.window_start.isoformat() + "Z", "window_end": row.window_end.isoformat() + "Z", "snmp_bytes": row.snmp_bytes, "flow_bytes": row.flow_bytes, "unattributed_bytes": row.unattributed_bytes, "unclassified_bytes": row.unclassified_bytes, "comparable": row.comparable, "coverage_percent": row.coverage_percent, "status": row.status, "reason": row.reason}


@router.post("/traffic/sources/{source_id}/interfaces", status_code=201)
def create_traffic_interface(source_id: int, request: Request, payload: TrafficInterfacePayload, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    source = db.query(TrafficSource).filter(TrafficSource.id == source_id, TrafficSource.is_deleted.is_(False)).first()
    if not source:
        raise HTTPException(status_code=404, detail="Traffic source not found")
    if db.query(TrafficInterface).filter_by(source_id=source.id, interface_key=payload.interface_key).first():
        raise HTTPException(status_code=409, detail="Interface key already exists for this source.")
    if not payload.interface_key.strip() or not payload.display_name.strip():
        raise HTTPException(status_code=400, detail="Interface key and display name must not be blank.")
    if payload.inbound_direction == payload.outbound_direction and payload.inbound_direction != "unknown":
        raise HTTPException(status_code=400, detail="Inbound and outbound direction mappings must be distinct or unknown.")
    row = TrafficInterface(source_id=source.id, **payload.model_dump())
    db.add(row)
    db.commit()
    write_audit(db, user, "create", "traffic_interface", str(row.id), trusted_client_ip(request), detail="Created traffic interface", metadata={"source_id": source.id, "is_wan": row.is_wan})
    return {"id": row.id, **payload.model_dump()}


@router.put("/traffic/sources/{source_id}/interfaces/{interface_id}")
def update_traffic_interface(source_id: int, interface_id: int, request: Request, payload: TrafficInterfacePayload, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    source = _traffic_source_or_404(db, source_id)
    row = db.query(TrafficInterface).filter_by(id=interface_id, source_id=source.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Traffic interface not found")
    if not payload.interface_key.strip() or not payload.display_name.strip():
        raise HTTPException(status_code=400, detail="Interface key and display name must not be blank.")
    if payload.inbound_direction == payload.outbound_direction and payload.inbound_direction != "unknown":
        raise HTTPException(status_code=400, detail="Inbound and outbound direction mappings must be distinct or unknown.")
    duplicate = db.query(TrafficInterface).filter(TrafficInterface.source_id == source.id, TrafficInterface.interface_key == payload.interface_key, TrafficInterface.id != row.id).first()
    if duplicate:
        raise HTTPException(status_code=409, detail="Interface key already exists for this source.")
    for key, value in payload.model_dump().items():
        setattr(row, key, value)
    db.commit()
    write_audit(db, user, "update", "traffic_interface", str(row.id), trusted_client_ip(request), detail="Updated traffic interface selection and direction mapping", metadata={"source_id": source.id, "is_wan": row.is_wan, "inbound_direction": row.inbound_direction, "outbound_direction": row.outbound_direction})
    return {"id": row.id, **payload.model_dump()}


def _local_network_view(row: TrafficLocalNetwork, rows: list[TrafficLocalNetwork]) -> dict:
    try:
        network = ipaddress.ip_network(row.network_cidr, strict=False)
    except ValueError:
        network = None
    overlaps = []
    if network is not None:
        for other in rows:
            if other.id == row.id:
                continue
            try:
                candidate = ipaddress.ip_network(other.network_cidr, strict=False)
            except ValueError:
                continue
            if candidate.version == network.version and candidate.overlaps(network):
                overlaps.append(other.network_cidr)
    return {"id": row.id, "name": row.name, "network_cidr": row.network_cidr, "is_enabled": row.is_enabled, "overlaps": overlaps, "policy": local_network_policy(row.network_cidr)}


def _commit_local_network_change(db: Session, request: Request, user, action: str, row_id: int, detail: str, metadata: dict) -> None:
    """Commit a local-network change only together with its audit event."""
    audit = write_audit(db, user, action, "traffic_local_network", str(row_id), trusted_client_ip(request), detail=detail, metadata=metadata, force=True, commit=False)
    if audit is None:
        db.rollback()
        raise HTTPException(status_code=500, detail="The local network change could not be audited and was not saved.")
    db.commit()


@router.get("/traffic/local-networks")
def traffic_local_networks(db: Session = Depends(get_db), user=Depends(require_user)):
    rows = db.query(TrafficLocalNetwork).order_by(TrafficLocalNetwork.network_cidr.asc()).all()
    return {"local_networks": [_local_network_view(row, rows) for row in rows]}


@router.post("/traffic/local-networks", status_code=201)
def create_traffic_local_network(request: Request, payload: TrafficLocalNetworkPayload, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    try:
        cidr = validate_local_network(payload.network_cidr)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not payload.name.strip():
        raise HTTPException(status_code=400, detail="Local network name must not be blank.")
    if db.query(TrafficLocalNetwork).filter_by(network_cidr=cidr).first():
        raise HTTPException(status_code=409, detail="Local network already exists.")
    policy = local_network_policy(cidr)
    if policy["broad"] and not payload.confirm_broad:
        raise HTTPException(status_code=428, detail=f"{cidr} is a broad range: every address inside it will be accounted. Confirm to add it.")
    row = TrafficLocalNetwork(name=payload.name.strip(), network_cidr=cidr, is_enabled=payload.is_enabled)
    db.add(row)
    db.flush()
    _commit_local_network_change(db, request, user, "create", row.id, "Created traffic local network", {"network_cidr": cidr, "is_enabled": row.is_enabled, "broad_confirmed": policy["broad"]})
    return _local_network_view(row, db.query(TrafficLocalNetwork).all())


@router.patch("/traffic/local-networks/{network_id}")
def update_traffic_local_network(request: Request, network_id: int, payload: TrafficLocalNetworkUpdatePayload, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    row = db.get(TrafficLocalNetwork, network_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Local network not found.")
    if payload.name is not None and not payload.name.strip():
        raise HTTPException(status_code=400, detail="Local network name must not be blank.")
    if payload.is_enabled and not row.is_enabled and not local_network_policy(row.network_cidr)["allowed"]:
        raise HTTPException(status_code=400, detail="This local network is broader than the permitted limit and cannot be re-enabled. Remove it and add a narrower range.")
    before = {"name": row.name, "is_enabled": row.is_enabled}
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.is_enabled is not None:
        row.is_enabled = payload.is_enabled
    after = {"name": row.name, "is_enabled": row.is_enabled}
    if after != before:
        _commit_local_network_change(db, request, user, "update", row.id, "Updated traffic local network", {"network_cidr": row.network_cidr, "before": before, "after": after})
    return _local_network_view(row, db.query(TrafficLocalNetwork).all())


@router.delete("/traffic/local-networks/{network_id}")
def delete_traffic_local_network(request: Request, network_id: int, db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, request.headers.get("x-csrf-token"))
    row = db.get(TrafficLocalNetwork, network_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Local network not found.")
    metadata = {"network_cidr": row.network_cidr, "name": row.name}
    db.delete(row)
    db.flush()
    # Recorded usage is retained; only new flows in this range stop being eligible.
    _commit_local_network_change(db, request, user, "delete", network_id, "Removed traffic local network", metadata)
    return {"deleted": network_id}


@router.post("/{monitor_id}/refresh")
def refresh_monitor(request: Request, monitor_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor or not monitor.is_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")
    run_monitor_check_by_id(monitor.id)
    write_audit(db, user, "check_now", "network_monitor", str(monitor.id), trusted_client_ip(request), detail="Manual monitor check requested")
    if request.headers.get("x-requested-with") == "fetch":
        return JSONResponse({"ok": True})
    return RedirectResponse(f"/networking/ip-wan-monitor/{monitor.id}", status_code=303)


@router.get("/{monitor_id}")
def monitor_detail(
    request: Request,
    monitor_id: int,
    range: str = Query("24h", max_length=8),
    check_page: int = Query(1, ge=1, le=100000),
    check_status: str = Query("all", max_length=20),
    check_q: str = Query("", max_length=100),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    monitor = db.query(NetworkMonitor).options(selectinload(NetworkMonitor.ip_address)).filter(NetworkMonitor.id == monitor_id).first()
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    if check_status not in {"all", "healthy", "warning", "critical", "offline", "maintenance"}:
        raise HTTPException(status_code=400, detail="Unsupported check status")
    accessible_modules = getattr(user, "_accessible_module_keys", frozenset())
    remote_access = db.query(RemoteAccess).filter(RemoteAccess.ip_address_id == monitor.ip_address_id, RemoteAccess.is_enabled == True).first()  # noqa: E712
    return templates.TemplateResponse(request, "network_monitor_detail.html", {
        "user": user, "title": "Uptime - " + (monitor.display_name or monitor.ip_address.name or monitor.ip_address.address), "remote_access": remote_access,
        "can_remote": "remote_manager" in accessible_modules,
        "can_dns": "dns_manager" in accessible_modules,
        "can_ip_manager": "vlan_ip_manager" in accessible_modules,
        **monitor_detail_context(db, monitor, range, check_page, check_status, check_q), **csrf_context(request),
    })


@router.get("/{monitor_id}/performance-data")
def monitor_performance_data(
    monitor_id: int,
    range: str = Query("24h", max_length=10),
    start: str | None = Query(None, max_length=40),
    end: str | None = Query(None, max_length=40),
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(50, ge=10, le=100),
    sort: str = Query("time", max_length=20),
    direction: str = Query("desc", max_length=4),
    q: str = Query("", max_length=50),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    return JSONResponse(
        performance_history(db, monitor, range, start, end, page, page_size, sort, direction, q),
        headers={"Cache-Control": "no-store"},
    )


@router.get("/{monitor_id}/performance.csv")
def export_monitor_performance(
    request: Request,
    monitor_id: int,
    range: str = Query("24h", max_length=10),
    start: str | None = Query(None, max_length=40),
    end: str | None = Query(None, max_length=40),
    format: str = Query("csv", max_length=8),
    columns: str = Query("", max_length=300),
    filters: str = Query("", max_length=2000),
    sort: str = Query("time", max_length=20),
    direction: str = Query("asc", max_length=4),
    q: str = Query("", max_length=50),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    format = validate_export_format(format)
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    column_map = {
        "time": ("Date/time", lambda row: row["at"]),
        "latency-min": ("Latency min", lambda row: row["latency_min"]),
        "latency-avg": ("Latency avg", lambda row: row["latency_avg"]),
        "latency-max": ("Latency max", lambda row: row["latency_max"]),
        "jitter": ("Jitter", lambda row: row["jitter_avg"]),
        "packet-loss": ("Packet loss", lambda row: row["packet_loss"]),
        "availability": ("Availability", lambda row: row["availability"]),
        "successful": ("Successful", lambda row: row["successful"]),
        "failed": ("Failed", lambda row: row["failed"]),
        "status": ("Status", lambda row: row["status"]),
    }
    selected_columns = validate_export_columns(columns, list(column_map))
    active_filters = validate_export_filters(filters, list(column_map))
    payload = performance_history(db, monitor, range, start, end, 1, 1000000, sort, direction, q)
    table_rows = payload["table"]["rows"]
    table_rows = [row for row in table_rows if export_row_matches(row, column_map, active_filters)]
    write_audit(
        db, user, "export", "network_monitor_performance", str(monitor.id), trusted_client_ip(request),
        detail=f"Exported {len(table_rows)} performance rows as {format} for {range}; search applied={bool(q.strip())}",
    )
    return table_export_response(
        table_name=f"ip-wan-monitor-{monitor.id}-performance",
        headers=[column_map[key][0] for key in selected_columns],
        rows=([column_map[key][1](row) for key in selected_columns] for row in table_rows),
        export_format=format,
    )
@router.get("/{monitor_id}/checks.csv")
def export_monitor_checks(
    request: Request, monitor_id: int, range: str = Query("24h", max_length=8),
    check_status: str = Query("all", max_length=20), check_q: str = Query("", max_length=100),
    format: str = Query("csv", max_length=8), columns: str = Query("", max_length=200),
    filters: str = Query("", max_length=2000),
    db: Session = Depends(get_db), user=Depends(require_user),
):
    format = validate_export_format(format)
    if check_status not in {"all", "healthy", "warning", "critical", "offline", "maintenance"}:
        raise HTTPException(status_code=422, detail="Invalid monitor check status filter")
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    start = range_start(range)
    rows = db.query(NetworkMonitorCheck).filter(
        NetworkMonitorCheck.monitor_id == monitor.id,
        NetworkMonitorCheck.checked_at >= start,
    ).order_by(NetworkMonitorCheck.checked_at.desc()).limit(10000).all()
    thresholds = effective_monitor_thresholds(db, monitor)
    filtered_rows = []
    clean_query = check_q.strip().lower()
    for row in rows:
        row.export_health = row.health_state or point_health(thresholds, row.latency_ms, row.packet_loss_percent, row.status == "up")
        searchable = " ".join(str(value or "") for value in (row.checked_at, row.export_health, row.status, row.latency_ms, row.packet_loss_percent, row.error)).lower()
        if (check_status == "all" or row.export_health == check_status) and (not clean_query or clean_query in searchable):
            filtered_rows.append(row)
    column_map = {
        "timestamp": ("Timestamp", lambda row: row.checked_at.isoformat() + "Z"),
        "status": ("Status", lambda row: row.export_health.title()),
        "latency": ("Latency", lambda row: row.latency_ms),
        "packet-loss": ("Packet loss", lambda row: row.packet_loss_percent),
        "response": ("Response", lambda row: row.response_time_ms),
        "failure-reason": ("Failure reason", lambda row: row.error or ""),
    }
    selected_columns = validate_export_columns(columns, list(column_map))
    active_filters = validate_export_filters(filters, list(column_map))
    filtered_rows = [row for row in filtered_rows if export_row_matches(row, column_map, active_filters)]
    write_audit(db, user, "export", "network_monitor_checks", str(monitor.id), trusted_client_ip(request), detail=f"Exported {len(filtered_rows)} checks as {format} for {range}; filters applied={bool(clean_query or check_status != 'all')}")
    return table_export_response(
        table_name=f"ip-wan-monitor-{monitor.id}-checks",
        headers=[column_map[key][0] for key in selected_columns],
        rows=([column_map[key][1](row) for key in selected_columns] for row in filtered_rows),
        export_format=format,
    )


@router.post("/{monitor_id}/toggle")
def toggle_monitor(request: Request, monitor_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    changed_at = datetime.utcnow()
    monitor.is_enabled = not monitor.is_enabled
    monitor.last_status = "unknown" if monitor.is_enabled else "paused"
    monitor.state_reason = "Awaiting first check" if monitor.is_enabled else "Monitoring disabled"
    monitor.state_changed_at = changed_at
    monitor.consecutive_degraded = 0
    monitor.consecutive_failures = 0
    monitor.consecutive_successes = 0
    db.add(NetworkMonitorEvent(
        monitor_id=monitor.id, event_type="resumed" if monitor.is_enabled else "paused",
        severity="info", message="Monitoring resumed" if monitor.is_enabled else "Monitoring paused",
        occurred_at=changed_at,
    ))
    db.commit()
    write_audit(db, user, "resume" if monitor.is_enabled else "pause", "network_monitor", str(monitor.id), trusted_client_ip(request), detail="Monitor collection state changed")
    return RedirectResponse(f"/networking/ip-wan-monitor/{monitor.id}", status_code=303)


@router.post("/{monitor_id}/settings")
def update_monitor_settings(
    request: Request,
    monitor_id: int,
    interval_seconds: int = Form(...),
    timeout_ms: int = Form(...),
    maintenance_mode: str = Form(""),
    use_default_thresholds: str = Form(""),
    failure_threshold: int = Form(...),
    recovery_threshold: int = Form(...),
    degraded_threshold: int = Form(...),
    recovery_state_enabled: str = Form(""),
    latency_warning_ms: int = Form(...),
    latency_critical_ms: int = Form(...),
    packet_loss_warning_percent: int = Form(...),
    packet_loss_critical_percent: int = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_editor),
):
    validate_csrf_token(request, csrf_token)
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found")
    try:
        interval, timeout = validate_monitor_timing(interval_seconds, timeout_ms)
        values = validate_threshold_values({
            "failure_threshold": failure_threshold,
            "recovery_threshold": recovery_threshold,
            "degraded_threshold": degraded_threshold,
            "recovery_state_enabled": recovery_state_enabled == "1",
            "latency_warning_ms": latency_warning_ms,
            "latency_critical_ms": latency_critical_ms,
            "packet_loss_warning_percent": packet_loss_warning_percent,
            "packet_loss_critical_percent": packet_loss_critical_percent,
        })
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    old_values = {
        "interval_seconds": monitor.interval_seconds,
        "timeout_ms": monitor.timeout_ms,
        "use_default_thresholds": monitor.use_default_thresholds,
        "maintenance_mode": monitor.is_in_maintenance,
        **{key: getattr(monitor, key) for key in values},
    }
    maintenance_changed = old_values["maintenance_mode"] != (maintenance_mode == "1")
    maintenance_changed_at = datetime.utcnow() if maintenance_changed else None
    monitor.interval_seconds = interval
    monitor.timeout_ms = timeout
    monitor.is_in_maintenance = maintenance_mode == "1"
    if monitor.is_in_maintenance:
        monitor.last_status = "maintenance"
        monitor.state_reason = "Active maintenance window"
        monitor.state_changed_at = datetime.utcnow()
    elif monitor.last_status == "maintenance":
        monitor.last_status = "unknown"
        monitor.state_reason = "Awaiting first check after maintenance"
        monitor.state_changed_at = datetime.utcnow()
    if maintenance_changed:
        monitor.state_changed_at = maintenance_changed_at
    monitor.use_default_thresholds = use_default_thresholds == "1"
    for key, value in values.items():
        setattr(monitor, key, value)
    if maintenance_changed:
        db.add(NetworkMonitorEvent(
            monitor_id=monitor.id,
            event_type="maintenance_started" if monitor.is_in_maintenance else "maintenance_ended",
            severity="info",
            message="Maintenance mode started" if monitor.is_in_maintenance else "Maintenance mode ended",
            occurred_at=maintenance_changed_at,
        ))
    db.commit()
    new_values = {
        "interval_seconds": monitor.interval_seconds,
        "timeout_ms": monitor.timeout_ms,
        "use_default_thresholds": monitor.use_default_thresholds,
        "maintenance_mode": monitor.is_in_maintenance,
        **{key: getattr(monitor, key) for key in values},
    }
    write_audit(
        db, user, "update", "network_monitor", str(monitor.id),
        trusted_client_ip(request),
        detail="Updated per-host health thresholds and collection settings",
        metadata={"old": old_values, "new": new_values},
    )
    return RedirectResponse(f"/networking/ip-wan-monitor/{monitor.id}#settings", status_code=303)


@router.post("/{monitor_id}/delete")
def delete_monitor(request: Request, monitor_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    monitor = db.get(NetworkMonitor, monitor_id)
    if not monitor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitor not found")
    label = monitor_label(monitor)
    db.query(NetworkMonitorCheck).filter(NetworkMonitorCheck.monitor_id == monitor.id).delete(synchronize_session=False)
    db.query(NetworkMonitorEvent).filter(NetworkMonitorEvent.monitor_id == monitor.id).delete(synchronize_session=False)
    db.query(NetworkMonitorOutage).filter(NetworkMonitorOutage.monitor_id == monitor.id).delete(synchronize_session=False)
    db.query(NetworkMonitorStatistic).filter(NetworkMonitorStatistic.monitor_id == monitor.id).delete(synchronize_session=False)
    db.delete(monitor)
    db.commit()
    write_audit(db, user, "delete", "network_monitor", str(monitor_id), trusted_client_ip(request), detail=label)
    return RedirectResponse("/networking/ip-wan-monitor", status_code=303)
