"""Template-ready Security Centre view models.

Everything here is a pure function of rows already imported from a provider: no
database access, network access or writes. Evidence that is not current is never
presented as a clean result. Its last-known counts stay available, but they are
flagged so templates must label them.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta

from app.services.security_centre import sync_is_requested, sync_is_running

PATCH_STATUSES = ("security", "other", "ok", "unknown")
FRESHNESS_STATES = ("current", "overdue", "stale", "unavailable", "unknown")

# Labels, chips, icons and dots for each state. Colour is never the only signal.
PATCH_STATUS_DISPLAY = {
    "security": {"label": "Security updates", "chip": "chip-bad", "icon": "shield-alert", "dot": "dot-bad"},
    "other": {"label": "Updates pending", "chip": "chip-warn", "icon": "package", "dot": "dot-warn"},
    "ok": {"label": "Up to date", "chip": "chip-good", "icon": "circle-check", "dot": "dot-good"},
    "unknown": {"label": "Unknown", "chip": "chip-muted", "icon": "circle-help", "dot": ""},
}
FRESHNESS_DISPLAY = {
    "current": {"label": "Current", "chip": "chip-good", "icon": "activity", "dot": "dot-good"},
    "overdue": {"label": "Check-in overdue", "chip": "chip-warn", "icon": "clock", "dot": "dot-warn"},
    "stale": {"label": "Stale", "chip": "chip-muted", "icon": "clock", "dot": ""},
    "unavailable": {"label": "Unavailable", "chip": "chip-muted", "icon": "cloud-off", "dot": ""},
    "unknown": {"label": "Unknown", "chip": "chip-muted", "icon": "circle-help", "dot": ""},
    # Only in the list of retired hosts and on their pages: they are never part of a figure or filter.
    "retired": {"label": "Retired", "chip": "chip-muted", "icon": "archive", "dot": ""},
}
SOURCE_DISPLAY = {
    "healthy": {"label": "Healthy", "chip": "chip-good", "icon": "circle-check"},
    "stale": {"label": "Stale", "chip": "chip-muted", "icon": "clock"},
    "degraded": {"label": "Failing", "chip": "chip-bad", "icon": "circle-x"},
    "disabled": {"label": "Polling paused", "chip": "chip-muted", "icon": "circle-dashed"},
    "unvalidated": {"label": "Not validated", "chip": "chip-muted", "icon": "circle-dashed"},
    "awaiting synchronisation": {"label": "Awaiting first sync", "chip": "chip-muted", "icon": "clock"},
}
LIFECYCLE_DISPLAY = {
    "active": {"label": "Active", "chip": "chip-good", "icon": "circle-check"},
    "degraded": {"label": "Degraded", "chip": "chip-warn", "icon": "triangle-alert"},
    "paused": {"label": "Paused", "chip": "chip-muted", "icon": "circle-dashed"},
    "revalidation_required": {"label": "Needs revalidation", "chip": "chip-warn", "icon": "triangle-alert"},
    "setup_required": {"label": "Setup required", "chip": "chip-muted", "icon": "circle-dashed"},
    "disabled": {"label": "Inactive", "chip": "chip-muted", "icon": "circle-dashed"},
}
SYNC_INTERVALS = (300, 900, 1800, 3600, 21600, 43200, 86400)
COVERAGE_LABELS = {
    "empty": "No hosts imported",
    "complete": "Current",
    "incomplete": "Incomplete",
    "stale": "Stale",
    "unavailable": "Unavailable",
}
# The only synchronisation wording shown outside Site Administration. Never add provider messages here.
SYNC_ERRORS = {
    "connection_failed": "Couldn't reach PatchMon",
    "certificate_error": "Couldn't verify PatchMon's certificate",
    "credentials_rejected": "Credential rejected",
    "configuration_invalid": "The integration's settings need attention",
    "address_blocked": "PatchMon's address isn't allowed",
    "provider_error": "PatchMon returned an error",
    "invalid_response": "PatchMon sent data Kaya couldn't use",
    "time_limit": "Synchronisation took too long",
    "interrupted": "Synchronisation was interrupted",
    "internal_error": "Synchronisation failed",
    "worker_not_responding": "Waiting for the sync worker. It may not be running.",
    "request_cancelled": "Sync request cancelled: settings changed",
}
SYNC_FAILED = "Synchronisation failed"
SYNC_PHASES = {
    "hosts": "Reading the host list", "packages": "Reading packages", "saving": "Saving the import",
}
WORKER_WAIT = timedelta(seconds=60)
CANCELLED_SHOWN_FOR = timedelta(minutes=10)
UNKNOWN_OS_LABEL = "Unknown operating system"

_PRIORITY = {"security": 0, "unknown": 1, "other": 2, "ok": 3}
_CLOCK_SKEW = timedelta(minutes=5)

PATCH_FILTERS = {
    "attention": "Needs attention",
    "security": "Security updates",
    "other": "Other updates only",
    "ok": "Up to date",
    "unknown": "Unknown",
}
ROWS_PER_PAGE = (10, 15, 25, 50)
DEFAULT_ROWS = 15
# Column key: (label, whether the first click sorts descending).
SORT_COLUMNS = {
    "name": ("Host", False),
    "os": ("Operating system", False),
    "status": ("Patch status", False),
    "security": ("Security", True),
    "total": ("Total", True),
    "reporting": ("Reporting", False),
    "asset": ("Asset", False),
}


def _json(raw: str | None, expected: type):
    try:
        value = json.loads(raw or "null")
    except (TypeError, ValueError):
        value = None
    return value if isinstance(value, expected) else expected()


def _count(stats: dict, key: str) -> int | None:
    value = stats.get(key)
    return value if type(value) is int and value >= 0 else None


def relative_time(value: datetime | None, now: datetime) -> str | None:
    """Describe a past UTC time, or return None when it is missing or implausible."""
    if value is None or value - now > _CLOCK_SKEW:
        return None
    minutes = max(0, int((now - value).total_seconds() // 60))
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    if minutes < 1440:
        hours, rest = divmod(minutes, 60)
        return f"{hours} h {rest} min ago" if rest else f"{hours} h ago"
    days = minutes // 1440
    return "1 day ago" if days == 1 else f"{days} days ago"


def reported_patch_status(stats: dict) -> str:
    """Classify the provider's evidence, ignoring its age.

    Missing or contradictory evidence is "unknown", never "ok".
    """
    total = _count(stats, "updates_count")
    security = _count(stats, "security_updates_count")
    state = stats.get("update_state")
    if security or state == "security_required":
        return "security"
    if state == "up_to_date":
        return "unknown" if total else "ok"
    if state == "updates_pending":
        return "unknown" if total == 0 else "other"
    if state is None and total == 0:
        return "ok"
    if state is None and total and security == 0:
        return "other"
    return "unknown"


def _reboot(value: bool | None, is_current: bool) -> str:
    if value is True:
        return "Required" if is_current else "Required when last reported"
    return "Not required" if value is False and is_current else "Unknown"


def _os_parts(os_type: str | None, os_version: str | None) -> tuple[str, str | None]:
    """Split "Debian GNU/Linux" and "13 (trixie)" into "Debian 13" and "trixie"."""
    version, codename = os_version or "", None
    match = re.fullmatch(r"([^()]*)\(([^()]+)\)\s*", version)
    if match:
        version, codename = match.group(1).strip(), match.group(2).strip() or None
    name = (os_type or "").replace("GNU/Linux", "").strip()
    return " ".join(part for part in (name, version) if part) or UNKNOWN_OS_LABEL, codename


def host_view(host, freshness_state: str, now: datetime) -> dict[str, object]:
    stats = _json(host.stats_json, dict)
    is_current = freshness_state == "current"
    known_status = reported_patch_status(stats)
    status = known_status if is_current else "unknown"
    total = _count(stats, "updates_count")
    security = _count(stats, "security_updates_count")
    needs_reboot = stats.get("needs_reboot") if isinstance(stats.get("needs_reboot"), bool) else None
    reboot_label = _reboot(needs_reboot, is_current)
    os_short, os_codename = _os_parts(host.os_type, host.os_version)
    groups = [
        group["name"] for group in _json(host.host_groups_json, list)
        if isinstance(group, dict) and isinstance(group.get("name"), str) and group["name"]
    ]
    return {
        "id": host.id,
        "name": host.friendly_name or host.hostname or host.provider_host_id,
        "hostname": host.hostname,
        "ip_address": host.ip_address,
        "os_label": " ".join(part for part in (host.os_type, host.os_version) if part) or UNKNOWN_OS_LABEL,
        "os_known": bool(host.os_type or host.os_version),
        "os_short": os_short,
        "os_codename": os_codename,
        "groups": groups,
        "agent_version": host.agent_version,
        "status": status,
        "status_display": PATCH_STATUS_DISPLAY[status],
        "known_status": known_status,
        "freshness": freshness_state,
        "freshness_display": FRESHNESS_DISPLAY[freshness_state],
        "is_current": is_current,
        "total_updates": total,
        "security_updates": security,
        "other_updates": total - security if total is not None and security is not None and security <= total else None,
        "counts_last_known": not is_current and (total is not None or security is not None),
        "installed_packages": _count(stats, "total_packages"),
        "needs_reboot": needs_reboot,
        "reboot_label": reboot_label,
        "reboot_note": None if reboot_label == "Unknown" else "Reported by the PatchMon agent",
        "last_check_in_at": host.last_update_at,
        "last_check_in": relative_time(host.last_update_at, now),
        "last_synced_at": host.last_synced_at,
        # The asset's name stays behind the Asset Manager permission.
        "is_mapped": host.asset_id is not None,
        "provider_host_id": host.provider_host_id,
        "retired_at": host.retired_at,
        "reported_again_at": host.reported_again_at,
    }


def priority_key(view: dict) -> tuple:
    """Security first, then unknown, other updates and up to date; worst counts first."""
    return (
        _PRIORITY[view["status"]],
        -(view["security_updates"] or 0),
        -(view["total_updates"] or 0),
        view["needs_reboot"] is not True,
        view["name"].casefold(),
        view["id"],
    )


def attention_list(views: list[dict]) -> list[dict]:
    """Every host not known to be up to date, most urgent first."""
    return sorted((view for view in views if view["status"] != "ok"), key=priority_key)


def _percent(part: int, whole: int) -> int | None:
    return round(part / whole * 100) if whole else None


def _known_sum(views: list[dict], key: str) -> int | None:
    """Sum the reported counts, or None when no host reported one."""
    values = [view[key] for view in views if view[key] is not None]
    return sum(values) if values else None


def _coverage(views: list[dict], integrations_healthy: bool) -> str:
    states = {view["freshness"] for view in views}
    if not views:
        return "empty"
    if "current" not in states:
        if "unavailable" in states:
            return "unavailable"
        return "stale" if states & {"stale", "overdue"} else "incomplete"
    counted = all(view["total_updates"] is not None and view["security_updates"] is not None for view in views)
    return "complete" if states == {"current"} and counted and integrations_healthy else "incomplete"


def coverage_summary(views: list[dict], *, integrations_healthy: bool) -> dict[str, object]:
    """Totals over current hosts, or over last-known evidence when none is current.

    ``coverage`` qualifies every number: anything but "complete" must be labelled.
    """
    current = [view for view in views if view["is_current"]]
    last_known = bool(views) and not current
    basis = current or views
    known = [view["known_status"] for view in basis]
    total, security = _known_sum(basis, "total_updates"), _known_sum(basis, "security_updates")
    every_count_known = all(
        view["total_updates"] is not None and view["security_updates"] is not None for view in basis
    )
    coverage = _coverage(views, integrations_healthy)
    return {
        "coverage": coverage,
        "coverage_label": COVERAGE_LABELS[coverage],
        "is_last_known": last_known,
        "total_hosts": len(views),
        "current_hosts": len(current),
        "not_current_hosts": len(views) - len(current),
        "up_to_date_hosts": known.count("ok"),
        "security_hosts": known.count("security"),
        "other_hosts": known.count("other"),
        "unclassified_hosts": known.count("unknown"),
        "outstanding_updates": total,
        "security_updates": security,
        "hosts_missing_counts": sum(
            view["total_updates"] is None or view["security_updates"] is None for view in basis
        ),
        "up_to_date_percent": _percent(known.count("ok"), len(views)),
        "security_hosts_percent": _percent(known.count("security"), len(views)),
        # A share is only meaningful when both totals cover the same hosts.
        "security_share_percent": _percent(security, total) if every_count_known and total else None,
    }


def status_distribution(views: list[dict]) -> list[dict[str, object]]:
    counts = [view["status"] for view in views]
    return [
        {"key": key, **PATCH_STATUS_DISPLAY[key], "count": counts.count(key),
         "percent": counts.count(key) / len(views) * 100 if views else 0}
        for key in PATCH_STATUSES
    ]


def freshness_distribution(views: list[dict]) -> list[dict[str, object]]:
    counts = [view["freshness"] for view in views]
    return [{"key": key, **FRESHNESS_DISPLAY[key], "count": counts.count(key)} for key in FRESHNESS_STATES]


def os_distribution(views: list[dict]) -> list[dict[str, object]]:
    """One row per reported operating system, largest first."""
    groups: dict[str, list[dict]] = {}
    for view in views:
        groups.setdefault(view["os_label"], []).append(view)
    rows = []
    for label, members in groups.items():
        current = [view for view in members if view["is_current"]]
        basis = current or members
        rows.append({
            "label": label,
            "hosts": len(members),
            "segments": status_distribution(members),
            "is_last_known": not current,
            "security_hosts": sum(view["known_status"] == "security" for view in basis),
            "outstanding_updates": _known_sum(basis, "total_updates"),
        })
    return sorted(rows, key=lambda row: (-row["hosts"], row["label"].casefold()))


def matches_filters(
    view: dict, *, q: str = "", group: str = "", os: str = "", patch: str = "", freshness: str = "", reboot: str = "",
) -> bool:
    if q and not any(q.casefold() in (view[key] or "").casefold() for key in ("name", "hostname", "ip_address")):
        return False
    if (group and group not in view["groups"]) or (os and view["os_label"] != os):
        return False
    if reboot and view["needs_reboot"] is not True:
        return False
    if patch == "attention" and view["status"] == "ok":
        return False
    if patch and patch != "attention" and view["status"] != patch:
        return False
    return not freshness or view["freshness"] == freshness


def parse_sort(value: str) -> tuple[str, bool] | None:
    """Read "column" or "column-desc". Anything else means the default priority order."""
    key, separator, direction = value.partition("-")
    if key not in SORT_COLUMNS or (separator and direction != "desc"):
        return None
    return key, bool(separator)


def sort_hosts(views: list[dict], sort: tuple[str, bool] | None) -> list[dict]:
    """Sort by one column with ties in priority order. Unknown values always come last."""
    views = sorted(views, key=priority_key)
    if sort is None:
        return views
    column, descending = sort
    value = {
        "name": lambda view: view["name"].casefold(),
        "os": lambda view: view["os_label"].casefold(),
        "status": lambda view: _PRIORITY[view["status"]],
        "security": lambda view: view["security_updates"],
        "total": lambda view: view["total_updates"],
        "reporting": lambda view: view["last_check_in_at"],
        # Only what the viewer may see, so the order cannot hint at a hidden asset name.
        "asset": lambda view: view["asset_label"].casefold() if view["is_mapped"] else None,
    }[column]
    known = [view for view in views if value(view) is not None]
    return sorted(known, key=value, reverse=descending) + [view for view in views if value(view) is None]


def page_numbers(page: int, pages: int) -> list[int | None]:
    """Page links to show, with None where numbers are skipped."""
    if pages <= 7:
        return list(range(1, pages + 1))
    shown = sorted({1, pages, *range(max(1, page - 1), min(pages, page + 1) + 1)})
    result: list[int | None] = []
    for number in shown:
        if result and number - shown[shown.index(number) - 1] > 1:
            result.append(None)
        result.append(number)
    return result


def quick_filters(views: list[dict]) -> list[dict[str, object]]:
    """The four summary cards. Status counts cover current evidence only."""
    current = [view for view in views if view["is_current"]]

    def card(key: str, key_total: str) -> dict[str, object]:
        members = [view for view in current if view["status"] == key]
        packages = _known_sum(members, key_total) if members else 0
        note = {
            "security": f"{packages} security packages outstanding" if packages is not None else "Package count unknown",
            "other": f"{packages} packages outstanding" if packages is not None else "Package count unknown",
            "ok": "No outstanding updates",
        }[key]
        return {
            "key": key, "label": PATCH_FILTERS[key], "dot": PATCH_STATUS_DISPLAY[key]["dot"], "count": len(members),
            "note": note if current else "No current evidence",
        }

    return [
        {"key": "", "label": "All hosts", "dot": "", "count": len(views), "note": f"{len(current)} reporting current data"},
        card("security", "security_updates"), card("other", "total_updates"), card("ok", "total_updates"),
    ]


def setup_steps(
    sources: list[dict], *, ready: bool, active: bool, member_count: int, intelligence: bool = False,
) -> list[dict[str, object]]:
    """The setup checklist, ticked from what is actually stored. The first open step is the next one."""
    patchmon = [source for source in sources if source["provider_key"] == "patchmon"]
    if intelligence and not patchmon:
        # Vulnerability intelligence works by itself. An inventory is a useful next step, not a requirement.
        steps = [
            ("Turn on vulnerability intelligence", "Downloads public advisories", True),
            ("Activate Security Centre", "Adds it to navigation and starts the first update", active),
            ("Assign module permissions", "Choose who can see it", active and member_count > 0),
            ("Add an inventory", "Connect PatchMon to check your own hosts", False),
        ]
        following = next(index for index, step in enumerate(steps) if not step[2])
        return [{"title": title, "description": description, "done": done, "is_next": index == following}
                for index, (title, description, done) in enumerate(steps)]
    steps = [
        ("Add an integration", "Choose PatchMon as the source", bool(patchmon)),
        ("Enter connection details", "Server URL and API credential",
         any(source["has_credentials"] and source["endpoint_url"] for source in patchmon)),
        ("Test the connection", "Kaya checks the certificate, credential and response",
         any(source["validation_state"] == "validated" for source in patchmon)),
        ("Enable the integration", "Turns on polling", ready),
        ("Activate Security Centre", "Adds it to navigation", active),
        ("Assign module permissions", "Choose who can see it", active and member_count > 0),
    ]
    following = next((index for index, step in enumerate(steps) if not step[2]), None)
    return [
        {"title": title, "description": description, "done": done, "is_next": index == following}
        for index, (title, description, done) in enumerate(steps)
    ]


def interval_label(seconds: int) -> str:
    if seconds >= 7200 and seconds % 3600 == 0:
        return f"{seconds // 3600} hours"
    return f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} seconds"


def worker_last_seen(states: list, now: datetime) -> datetime | None:
    """When the worker last showed activity on any integration. It handles them one at a time."""
    if any(state.worker_id and state.lease_expires_at and state.lease_expires_at > now for state in states):
        return now
    times = [value for state in states for value in (state.last_started_at, state.last_completed_at) if value]
    return max(times, default=None)


def sync_status(
    state, *, can_sync: bool, generation: int, settings_changed_at: datetime | None, worker_seen_at: datetime | None,
    now: datetime,
) -> dict[str, object]:
    """Describe one integration's synchronisation using fixed codes and wording only."""
    result: dict[str, object] = {
        "state": "idle", "phase": None, "processed": None, "total": None,
        "started_at": None, "finished_at": None, "error_code": None, "error_summary": None,
    }

    def error(code: str) -> None:
        # A code this version doesn't know is reported as a plain failure, never echoed.
        result["error_code"] = code if code in SYNC_ERRORS else "internal_error"
        result["error_summary"] = SYNC_ERRORS.get(code, SYNC_FAILED)

    if state is None:
        return result
    if can_sync and sync_is_running(state, generation, now):
        done, total = state.progress_done, state.progress_total
        result.update(state="running", started_at=state.last_started_at)
        if total is None or done is None:
            result["phase"] = "hosts"
        elif done < total:
            result.update(phase="packages", processed=done, total=total)
        else:
            result["phase"] = "saving"
    elif can_sync and sync_is_requested(state, generation):
        result["state"] = "queued"
        if now - max(state.requested_at, worker_seen_at or state.requested_at) > WORKER_WAIT:
            error("worker_not_responding")
    elif state.requested_at and settings_changed_at and now - settings_changed_at <= CANCELLED_SHOWN_FOR:
        result.update(state="cancelled", finished_at=settings_changed_at)
        error("request_cancelled")
    elif can_sync and state.last_error_code:
        result.update(state="failed", finished_at=state.last_completed_at)
        error(state.last_error_code)
    elif can_sync and state.last_completed_at:
        result.update(state="succeeded", finished_at=state.last_completed_at)
    return result


def sync_display(status: dict) -> str:
    """Which of the page's ready-made synchronisation messages applies."""
    if status["state"] == "queued" and status["error_code"]:
        return "waiting"
    return str(status["state"])


def can_synchronise(source) -> bool:
    return bool(source["is_enabled"]) and source["validation_state"] == "validated"


def integration_view(
    source: dict, sync, *, status: dict, interval_seconds: int, host_count: int, now: datetime,
) -> dict[str, object]:
    """Describe one source for display. Never include its credentials or full URL."""
    can_sync = can_synchronise(source)
    running = status["state"] == "running"
    last_success = source["last_success_at"]
    due = None
    if can_sync and not running:
        due = last_success + timedelta(seconds=interval_seconds) if last_success else now
        if sync and sync.next_attempt_at:
            due = sync.next_attempt_at if sync.last_error_code else max(due, sync.next_attempt_at)
    return {
        "id": source["id"],
        "name": source["display_name"],
        "health": source["health"],
        "display": SOURCE_DISPLAY[source["health"]],
        # Details stay in Site Administration.
        "error": SYNC_ERRORS.get(source["last_error_code"], SYNC_FAILED) if source["health"] == "degraded" else None,
        "can_sync": can_sync,
        "is_running": running,
        "is_queued": status["state"] == "queued",
        "sync": status,
        "sync_display": sync_display(status),
        "started": relative_time(status["started_at"], now),
        "last_success_at": last_success,
        "last_success": relative_time(last_success, now),
        "last_attempt_at": sync.last_completed_at if sync else None,
        "last_attempt_failed": bool(sync and sync.last_error_code),
        "next_due_at": due,
        # The worker wakes every 15 seconds, so a short delay is normal.
        "next_is_overdue": due is not None and now - due > timedelta(minutes=2),
        "host_count": host_count,
    }


def overview_notice(summary: dict, integrations: list[dict]) -> dict[str, object]:
    """Choose the single freshness message for the page, and say why totals are partial."""
    enabled = [item for item in integrations if item["health"] != "disabled"]
    failing = [item for item in enabled if item["health"] == "degraded"]
    coverage = summary["coverage"]
    if coverage == "complete":
        kind = "current"
    elif coverage in {"empty", "unavailable"}:
        kind = "failed" if failing else ("waiting" if coverage == "empty" and enabled else "paused")
    elif coverage == "stale":
        kind = "stale_source" if any(item["health"] == "stale" for item in enabled) else "stale_hosts"
    else:
        kind = "incomplete"
    reasons = []
    if kind == "incomplete":
        count = summary["not_current_hosts"]
        if count:
            reasons.append(f"{count} host{'' if count == 1 else 's'} {'is' if count == 1 else 'are'} not reporting current data.")
        count = summary["hosts_missing_counts"]
        if count:
            reasons.append(f"{count} host{'' if count == 1 else 's'} reported without a full update count.")
        reasons += [f"{item['name']}: {str(item['display']['label']).lower()}." for item in enabled if item["health"] != "healthy"]
    return {"kind": kind, "reasons": reasons, "failing": failing}


HOST_TABS = ("overview", "security", "other", "installed", "vulnerabilities", "history")


def evidence_warning(view: dict) -> dict[str, str] | None:
    """Explain why a host's evidence is not current, or return None when it is."""
    if view["is_current"]:
        return None
    seen = f"The agent last checked in {view['last_check_in']}." if view["last_check_in"] else "PatchMon gave no check-in time."
    return {
        "overdue": {"title": "This host's evidence is overdue.", "detail": seen},
        "stale": {"title": "This host's evidence is stale.", "detail": f"No current evidence has been received. {seen}"},
        "unavailable": {
            "title": "This host's evidence is unavailable.",
            "detail": "Its source failed to synchronise, is paused or needs validating.",
        },
        "unknown": {
            "title": "This host's evidence isn't confirmed as current.", "detail": "PatchMon didn't report a clear state.",
        },
        "retired": {"title": "This host is retired.", "detail": f"No current figure counts it, and imports skip it. {seen}"},
    }[view["freshness"]]


def history_chart(history: list[dict]) -> dict[str, object] | None:
    """Points for a two-line chart, oldest first. Imports without evidence leave a gap, not a zero."""
    imports = [row for row in reversed(history) if row["result"] != "failed"]
    known = [row for row in imports if row["total"] is not None]
    if len(known) < 2:
        return None
    top = max(1, *(row["total"] for row in known))
    step = 600 / (len(imports) - 1)

    def lines(key: str) -> list[str]:
        segments: list[list[str]] = [[]]
        for index, row in enumerate(imports):
            if row[key] is None:
                segments.append([])
            else:
                segments[-1].append(f"{index * step:.1f},{110 - row[key] / top * 100:.1f}")
        return [" ".join(segment) for segment in segments if len(segment) > 1]

    return {"total": lines("total"), "security": lines("security"), "imports": len(imports), "latest": known[-1]}
