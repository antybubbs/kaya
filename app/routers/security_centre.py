from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlsplit

from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.responses import JSONResponse

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import (
    HardwareAsset, SecurityCentreConfiguration, SecurityCentreDeletedHost, SecurityCentrePatchMonHost, SecurityCentreSource, SecurityCentreSyncState,
    User, UserModulePermission,
)
from app.routers.auth import require_admin, require_module_access, require_user
from app.services.audit import write_audit
from app.services.client_ip import client_ip
from app.services.security_centre import (
    MODULE_KEY,
    get_or_create_configuration,
    lifecycle_state,
    locked_configuration,
    normalise_provider_key,
    redacted_source,
    request_sync,
    save_source,
    set_source_enabled,
    update_configuration,
)
from app.services.table_export import table_export_response
from app.services.vulnerability.feeds import DISTRIBUTION_LABELS, INTERVALS, RELEASES, releases_in_use
from app.services.vulnerability.cleanup import intelligence_has_data
from app.services.vulnerability.storage import storage_usage
from app.services.vulnerability.views import (
    coverage_summary as vulnerability_coverage,
    feed_views,
    HOST_VIEWS,
    host_affected_count,
    host_remediation,
    intelligence_state,
    vulnerability_overview,
)
from app.services.security_centre_hosts import reporting_again
from app.services.modules import enabled_module_keys, has_module_access
from app.services.security_centre_evidence import (
    PACKAGES_PER_PAGE,
    PREVIEW_LIMIT,
    evidence_snapshot,
    import_history,
    list_packages,
    package_counts,
)
from app.services.security_centre_views import (
    DEFAULT_ROWS,
    FRESHNESS_DISPLAY,
    FRESHNESS_STATES,
    HOST_TABS,
    PATCH_FILTERS,
    ROWS_PER_PAGE,
    LIFECYCLE_DISPLAY,
    SORT_COLUMNS,
    SOURCE_DISPLAY,
    SYNC_INTERVALS,
    SYNC_PHASES,
    attention_list,
    can_synchronise,
    coverage_summary,
    evidence_warning,
    freshness_distribution,
    history_chart,
    host_view,
    integration_view,
    interval_label,
    matches_filters,
    os_distribution,
    overview_notice,
    page_numbers,
    parse_sort,
    quick_filters,
    setup_steps,
    sort_hosts,
    status_distribution,
    sync_status,
    worker_last_seen,
)
from app.services.patchmon import PatchMonClient, PatchMonError, validate_patchmon_endpoint

class SecurityCentreInactive(Exception):
    """An administrator opened a module page while Security Centre is switched off."""

    def __init__(self, user, lifecycle_state: str):
        super().__init__("Security Centre is inactive")
        self.user = user
        self.lifecycle_state = lifecycle_state


def require_module_page(module_key: str):
    """The standard module gate, except that administrators see setup guidance while inactive.

    The guidance holds no module data. Once active, administrators still need the
    module permission, and everyone else is always refused by the standard gate.
    """
    gate = require_module_access(module_key)

    def dependency(request: Request, db: Session = Depends(get_db)):
        if module_key not in enabled_module_keys(db):
            user = require_user(request, db)
            if user.role == "admin":
                raise SecurityCentreInactive(user, lifecycle_state(db))
        return gate(request, db)

    return dependency


class SecurityCentreRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def safe_handler(request):
            try:
                return await handler(request)
            except SecurityCentreInactive as inactive:
                return templates.TemplateResponse(request, "security_centre/inactive.html", {
                    "user": inactive.user, "title": "Security Centre", "lifecycle_state": inactive.lifecycle_state,
                    **csrf_context(request),
                })
            except RequestValidationError:
                # Framework errors can include raw form fields, including credentials.
                return JSONResponse({"detail": "Invalid Security Centre input."}, status_code=422)

        return safe_handler


router = APIRouter(route_class=SecurityCentreRoute)

ATTENTION_LIMIT = 8
NOT_REPORTING_LIMIT = 5
# Success and failure already show in the page's freshness state.
SYNC_MESSAGES = {
    "queued": "Synchronisation requested. It runs in the background, so you can keep using Kaya.",
    "already_queued": "A synchronisation is already queued.",
    "already_running": "A synchronisation is already running.",
    "too_soon": "This integration was synchronised less than a minute ago. Try again shortly.",
    "unavailable": "This integration isn't ready to synchronise.",
}
HOST_MESSAGES = {
    "retired": {"text": "Host retired. Its evidence is kept until your retention setting removes it."},
    "reinstated": {"text": "Host reinstated. Its evidence is out of date until the next synchronisation."},
    "deleted": {"text": "Host and its evidence deleted. Later imports skip it."},
    "allowed": {"text": "The next synchronisation can import this host again, as a new host without its earlier evidence."},
    "changed": {"text": "Nothing was changed, because this host has changed since you opened the page.", "warn": True},
}


def _expired(source, configuration):
    age = datetime.utcnow() - source.last_success_at
    return not timedelta(0) <= age <= timedelta(seconds=2 * configuration.sync_interval_seconds)



def _source_views(db: Session) -> list[dict[str, object]]:
    configuration = get_or_create_configuration(db)
    views = []
    for source in db.query(SecurityCentreSource).order_by(SecurityCentreSource.display_name).all():
        view = redacted_source(source)
        sync = db.query(SecurityCentreSyncState).filter_by(source_id=source.id).one_or_none()
        view["last_error_code"] = sync.last_error_code if sync else None
        view["next_attempt_at"] = sync.next_attempt_at if sync else None
        if not source.is_enabled:
            view["health"] = "disabled"
        elif source.validation_state != "validated":
            view["health"] = "unvalidated"
        elif source.validation_error or (sync and sync.last_error_code):
            view["health"] = "degraded"
        elif source.last_success_at:
            view["health"] = "stale" if _expired(source, configuration) else "healthy"
        else:
            view["health"] = "awaiting synchronisation"
        views.append(view)
    return views


def _host_freshness(host: SecurityCentrePatchMonHost, source: SecurityCentreSource | None, configuration: SecurityCentreConfiguration, failed=False) -> tuple[bool, str]:
    if host.retired_at is not None:
        return False, "retired"
    if source is None or not source.is_enabled or source.validation_state != "validated":
        return False, "unavailable"
    if configuration.lifecycle_state != "active" or source.last_success_at is None:
        return False, "stale"
    if failed or source.validation_error:
        return False, "unavailable"
    if _expired(source, configuration) or host.last_synced_at != source.last_success_at:
        return False, "stale"
    if host.reporting_state == "stale" or host.effective_status == "inactive":
        return False, "stale"
    if host.reporting_state == "overdue" or host.effective_status == "pending":
        return False, "overdue"
    if host.reporting_state != "reporting" or host.effective_status != "active" or host.status == "pending":
        return False, "unknown"
    return True, "current"


def _host_views(db: Session, hosts: list[SecurityCentrePatchMonHost], configuration: SecurityCentreConfiguration) -> tuple[dict[int, dict[str, object]], dict[int, dict[str, object]]]:
    sources = {source.id: source for source in db.query(SecurityCentreSource).all()}
    failed = {state.source_id for state in db.query(SecurityCentreSyncState).filter(
        SecurityCentreSyncState.last_error_code.isnot(None)
    )}
    stats_by_host: dict[int, dict[str, object]] = {}
    freshness: dict[int, dict[str, object]] = {}
    for host in hosts:
        try:
            value = json.loads(host.stats_json or "{}")
        except json.JSONDecodeError:
            value = {}
        stats = value if isinstance(value, dict) else {}
        stats_by_host[host.id] = stats
        current, state = _host_freshness(host, sources.get(host.source_id), configuration, host.source_id in failed)
        freshness[host.id] = {"is_current": current, "state": state}
    return stats_by_host, freshness


def _host_rows(hosts: list[SecurityCentrePatchMonHost], freshness: dict[int, dict[str, object]]) -> list[dict[str, object]]:
    now = datetime.utcnow()
    return [host_view(host, str(freshness[host.id]["state"]), now) for host in hosts]


def _settings_url(text: str, source_id: int, *, kind: str = "message") -> str:
    query = urlencode({kind: text, "source": source_id})
    return f"/system/site-administration/security-centre?{query}#integration-{source_id}"


def _configuration_context(
    request: Request,
    db: Session,
    user,
    *,
    configuration: SecurityCentreConfiguration | None = None,
    message: str | None = None,
    error: str | None = None,
    form_values: dict[str, object] | None = None,
    source_id: int | None = None,
) -> dict[str, object]:
    """Site Administration page. A result is shown beside the integration or form it belongs to."""
    configuration = configuration or get_or_create_configuration(db)
    sources = _source_views(db)
    form_values = form_values or {}
    for source in sources:
        # An untested integration also has polling off; here the missing test is what matters.
        untested = source["validation_state"] != "validated"
        source["display"] = SOURCE_DISPLAY["unvalidated" if untested else source["health"]]
        source["host"] = urlsplit(source["endpoint_url"] or "").netloc
        source["is_validated"] = source["validation_state"] == "validated"
    if source_id is None and form_values.get("source_key") and not form_values.get("new_source"):
        key = str(form_values["source_key"]).lower()
        source_id = next((item["id"] for item in sources if item["source_key"] == key), None)
    focused = next((item["id"] for item in sources if item["id"] == source_id), None)
    ready = any(
        item["provider_key"] == "patchmon" and item["is_enabled"] and item["is_validated"]
        and item["validation_method"] == "production_provider" for item in sources
    )
    intelligence = {
        "enabled": configuration.intelligence_enabled, "scope": configuration.catalogue_scope, "feeds": feed_views(db),
        "releases": releases_in_use(db), "labels": DISTRIBUTION_LABELS, "names": RELEASES, "storage": storage_usage(db),
        "has_data": intelligence_has_data(db), "intervals": [(value, interval_label(value)) for value in INTERVALS], "coverage": vulnerability_coverage(db),
    }
    active = configuration.lifecycle_state == "active"
    granted = {
        user_id for (user_id,) in
        db.query(UserModulePermission.user_id).filter_by(module_key=MODULE_KEY, allowed=True)
    }
    members = [
        {"id": member.id, "name": member.display_name, "email": member.email, "role": member.role,
         "has_access": member.id in granted}
        for member in db.query(User).filter(User.is_active.is_(True)).order_by(User.email)
    ]
    member_count = sum(member["has_access"] for member in members)
    intervals = sorted({*SYNC_INTERVALS, configuration.sync_interval_seconds})
    return {
        "user": user,
        "title": "Security Centre",
        "configuration": configuration,
        "lifecycle": LIFECYCLE_DISPLAY.get(configuration.lifecycle_state, LIFECYCLE_DISPLAY["disabled"]),
        "is_active": active,
        "can_activate": ready or configuration.intelligence_enabled,
        "intelligence": intelligence,
        "sources": sources,
        "steps": setup_steps(
            sources, ready=ready, active=active, member_count=member_count, intelligence=configuration.intelligence_enabled),
        "members": members,
        "member_count": member_count,
        "intervals": [(value, interval_label(value)) for value in intervals],
        "message": message,
        "error": error,
        "focused": focused,
        "add_open": bool(error and focused is None and form_values.get("source_key")),
        "form_values": form_values,
        **csrf_context(request),
    }


def _sync_statuses(db: Session, sources, now: datetime) -> dict[int, dict[str, object]]:
    """Status for each source, read from the shared sync state so any Kaya process can answer."""
    configuration = get_or_create_configuration(db)
    states = {state.source_id: state for state in db.query(SecurityCentreSyncState).all()}
    seen = worker_last_seen(list(states.values()), now)
    return {
        source["id"]: sync_status(
            states.get(source["id"]), can_sync=can_synchronise(source),
            generation=configuration.configuration_generation, settings_changed_at=configuration.updated_at,
            worker_seen_at=seen, now=now,
        )
        for source in sources
    }


def _json_time(value):
    return value.isoformat(timespec="seconds") + "Z" if isinstance(value, datetime) else value


def _live_sync(db: Session, sources, statuses: dict[int, dict[str, object]]) -> dict[str, object]:
    """What the top-bar pill needs on each page. Same wording rules as the status endpoint."""
    finished = dict(db.query(SecurityCentreSyncState.source_id, SecurityCentreSyncState.last_completed_at))
    return {
        "phases": SYNC_PHASES,
        "integrations": [
            {
                "id": source["id"], "name": source["display_name"],
                "last_finished_at": _json_time(finished.get(source["id"])),
                **{key: _json_time(value) for key, value in statuses[source["id"]].items()},
            }
            for source in sources if source["provider_key"] == "patchmon"
        ],
    }


def _module_state(db: Session, user) -> dict[str, object]:
    """Active hosts, integrations and the freshness notice shared by both module pages. Retired hosts are kept apart."""
    configuration = get_or_create_configuration(db)
    imported = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentreSource.provider_key == "patchmon"
    ).all()
    hosts = [host for host in imported if host.retired_at is None]
    retired = [host for host in imported if host.retired_at is not None]
    _, freshness = _host_views(db, hosts, configuration)
    rows = _host_rows(hosts, freshness)
    now = datetime.utcnow()
    sync_states = {state.source_id: state for state in db.query(SecurityCentreSyncState).all()}
    hosts_per_source = Counter(host.source_id for host in hosts)
    sources = _source_views(db)
    statuses = _sync_statuses(db, sources, now)
    integrations = [
        integration_view(
            source, sync_states.get(source["id"]), status=statuses[source["id"]], interval_seconds=configuration.sync_interval_seconds,
            host_count=hosts_per_source[source["id"]], now=now,
        )
        for source in sources
    ]
    healthy = all(item["health"] in {"healthy", "disabled"} for item in integrations)
    summary = coverage_summary(rows, integrations_healthy=healthy)
    syncable = [item for item in integrations if item["can_sync"]]
    return {
        "hosts": hosts,
        "rows": rows,
        "retired": retired,
        "page": {
            "retired_count": len(retired),
            "has_deleted": user.role == "admin" and db.query(SecurityCentreDeletedHost.id).first() is not None,
            "reporting_again": reporting_again(db) if user.role == "admin" else 0,
            "integrations": integrations,
            "syncable_count": len(syncable),
            "single": syncable[0] if len(syncable) == 1 else None,
            "interval": interval_label(configuration.sync_interval_seconds),
            "summary": summary,
            "notice": overview_notice(summary, integrations),
            "live_sync": _live_sync(db, sources, statuses),
            "sync_phases": SYNC_PHASES,
        },
    }


@router.get("/security-centre")
def overview(
    request: Request,
    sync: str = "",
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    state = _module_state(db, user)
    rows = state["rows"]
    attention = attention_list(rows)
    return templates.TemplateResponse(
        request,
        "security_centre/overview.html",
        {
            "user": user,
            "title": "Security Centre",
            **state["page"],
            "by_status": status_distribution(rows),
            "by_os": os_distribution(rows),
            "by_freshness": freshness_distribution(rows),
            "attention": attention[:ATTENTION_LIMIT],
            "attention_total": len(attention),
            "not_reporting": [row for row in attention if not row["is_current"]][:NOT_REPORTING_LIMIT],
            "sync_message": SYNC_MESSAGES.get(sync),
            **vulnerability_overview(db),
            **csrf_context(request),
        },
    )


def _compliance_query(
    q: str = Query("", max_length=1000),
    group: str = Query("", max_length=1000),
    os: str = Query("", max_length=1000),
    patch: str = Query("", max_length=1000),
    freshness: str = Query("", max_length=1000),
    reboot: str = Query("", max_length=1000),
    sort: str = Query("", max_length=1000),
    view: str = Query("", max_length=1000),
) -> dict[str, str]:
    """Allow-list every fixed value; group and OS are checked against known hosts later."""
    retired = view == "retired"
    return {
        "view": "retired" if retired else "",
        "q": q.strip()[:120],
        "group": group,
        "os": os,
        # Retired hosts have no current status to filter by.
        "patch": patch if patch in PATCH_FILTERS and not retired else "",
        "freshness": freshness if freshness in FRESHNESS_STATES and not retired else "",
        "reboot": "1" if reboot == "1" else "",
        "sort": sort if parse_sort(sort) else "",
    }


def _compliance_rows(db: Session, user, state: dict[str, object], query: dict[str, str]) -> dict[str, object]:
    """Choose active or retired hosts, label assets for this viewer, then filter and sort. The page and the export share this."""
    hosts, rows = state["hosts"], state["rows"]
    if query["view"] == "retired":
        hosts = state["retired"]
        rows = _host_rows(hosts, _host_views(db, hosts, get_or_create_configuration(db))[1])
    asset_ids = {host.id: host.asset_id for host in hosts if host.asset_id is not None}
    names = {}
    if asset_ids and has_module_access(db, user, "asset_manager"):
        names = dict(db.query(HardwareAsset.id, HardwareAsset.name).filter(HardwareAsset.id.in_(set(asset_ids.values()))))
    for row in rows:
        row["asset_label"] = (names.get(asset_ids[row["id"]]) or "Mapped") if row["is_mapped"] else "Not mapped"
    groups = sorted({name for row in rows for name in row["groups"]}, key=str.casefold)
    systems = sorted({row["os_label"] for row in rows}, key=str.casefold)
    query["group"] = query["group"] if query["group"] in groups else ""
    query["os"] = query["os"] if query["os"] in systems else ""
    filters = {key: value for key, value in query.items() if key not in ("sort", "view")}
    return {
        "listed": len(rows),
        "groups": groups,
        "systems": systems,
        "filters": filters,
        "matches": sort_hosts([row for row in rows if matches_filters(row, **filters)], parse_sort(query["sort"])),
    }


def _page_number(value: str, pages: int) -> int:
    """Read a page number from the URL, falling back to the nearest valid page."""
    return min(pages, max(1, int(value))) if re.fullmatch(r"[0-9]{1,6}", value) else 1


@router.get("/security-centre/patch-compliance")
def patch_compliance(
    request: Request,
    page: str = Query("", max_length=1000),
    rows: str = Query("", max_length=1000),
    done: str = Query("", max_length=1000),
    query: dict = Depends(_compliance_query),
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    state = _module_state(db, user)
    result = _compliance_rows(db, user, state, query)
    matches = result["matches"]
    per_page = int(rows) if rows in {str(value) for value in ROWS_PER_PAGE} else DEFAULT_ROWS
    pages = max(1, -(-len(matches) // per_page))
    number = _page_number(page, pages)
    start = (number - 1) * per_page
    applied = {**query, "rows": "" if per_page == DEFAULT_ROWS else str(per_page)}

    def link(**changes) -> str:
        """This page with some parameters changed. Leaving out page returns to page 1."""
        values = {key: value for key, value in {**applied, **changes}.items() if value not in ("", None)}
        return "/security-centre/patch-compliance" + (f"?{urlencode(values)}" if values else "")

    sort = parse_sort(query["sort"])
    return templates.TemplateResponse(
        request,
        "security_centre/patch_compliance.html",
        {
            "user": user,
            "title": "Patch Compliance",
            **state["page"],
            "listed": result["listed"],
            "result": HOST_MESSAGES.get(done),
            "deleted_hosts": db.query(SecurityCentreDeletedHost).order_by(
                SecurityCentreDeletedHost.reported_again_at.is_(None), SecurityCentreDeletedHost.deleted_at.desc(),
            ).all() if query["view"] == "retired" and user.role == "admin" else [],
            "groups": result["groups"],
            "systems": result["systems"],
            "filters": result["filters"],
            "has_filters": any(result["filters"].values()),
            "applied": applied,
            "patch_filters": PATCH_FILTERS,
            "freshness_filters": {key: FRESHNESS_DISPLAY[key]["label"] for key in FRESHNESS_STATES},
            "quick": quick_filters(state["rows"]),
            "sort": sort,
            "sort_columns": SORT_COLUMNS,
            "hosts": matches[start:start + per_page],
            "match_count": len(matches),
            "first": start + 1,
            "page": number,
            "pages": pages,
            "page_numbers": page_numbers(number, pages),
            "per_page": per_page,
            "rows_options": ROWS_PER_PAGE,
            "link": link,
            "export_url": link(rows=None).replace("/patch-compliance", "/patch-compliance/export", 1),
            **csrf_context(request),
        },
    )


@router.get("/security-centre/patch-compliance/export")
def export_patch_compliance(
    request: Request,
    query: dict = Depends(_compliance_query),
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    """Every host matching the current filters, with the columns this user can already see."""
    result = _compliance_rows(db, user, _module_state(db, user), query)
    matches = result["matches"]
    write_audit(
        db, user, "export", "security_centre", None, client_ip(request),
        detail=f"Exported {len(matches)} patch compliance rows as csv; filters applied={any(result['filters'].values())}",
    )

    def cell(value):
        return "Unknown" if value is None else value

    return table_export_response(
        table_name="patch-compliance",
        headers=["Host", "Hostname", "IP address", "Host groups", "Operating system", "Patch status", "Security updates",
                 "Total updates", "Counts", "Reboot", "Reporting", "Last check-in (UTC)", "Asset"],
        rows=([
            row["name"], row["hostname"], row["ip_address"], "; ".join(row["groups"]), row["os_label"],
            row["status_display"]["label"], cell(row["security_updates"]), cell(row["total_updates"]),
            "Current" if row["is_current"] else "Last known", row["reboot_label"], row["freshness_display"]["label"],
            row["last_check_in_at"].isoformat(timespec="seconds") if row["last_check_in_at"] else "Unknown", row["asset_label"],
        ] for row in matches),
        export_format="csv",
    )


@router.get("/security-centre/hosts/{host_id}")
def host_detail(
    request: Request,
    host_id: int,
    tab: str = Query("", max_length=1000),
    q: str = Query("", max_length=1000),
    updates: str = Query("", max_length=1000),
    show: str = Query("", max_length=1000),
    page: str = Query("", max_length=1000),
    done: str = Query("", max_length=1000),
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    host = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentrePatchMonHost.id == host_id,
        SecurityCentreSource.provider_key == "patchmon",
    ).one_or_none()
    if host is None:
        return RedirectResponse("/security-centre", status_code=303)
    tab = tab if tab in HOST_TABS else "overview"
    _, freshness = _host_views(db, [host], get_or_create_configuration(db))
    row = _host_rows([host], freshness)[0]
    snapshot = evidence_snapshot(db, host)
    context: dict[str, object] = {
        "packages": [], "package_total": 0, "history": [], "chart": None, "filters": {"q": "", "updates": ""},
        "page": 1, "pages": 1, "first": 1,
    }
    counts = package_counts(db, host.id, snapshot.id) if snapshot else None
    if snapshot and tab == "overview":
        context["packages"], context["package_total"] = list_packages(
            db, host.id, snapshot.id, kind="updates", limit=PREVIEW_LIMIT)
    elif snapshot and tab in {"security", "other"}:
        context["packages"], context["package_total"] = list_packages(db, host.id, snapshot.id, kind=tab)
    elif snapshot and tab == "installed":
        search = q.strip()[:120]
        kind = "updates" if updates == "1" else ""
        _, total = list_packages(db, host.id, snapshot.id, kind=kind, q=search, limit=0)
        pages = max(1, -(-total // PACKAGES_PER_PAGE))
        number = _page_number(page, pages)
        start = (number - 1) * PACKAGES_PER_PAGE
        context["packages"], _ = list_packages(
            db, host.id, snapshot.id, kind=kind, q=search, limit=PACKAGES_PER_PAGE, offset=start)
        context.update(package_total=total, page=number, pages=pages, first=start + 1,
                       filters={"q": search, "updates": "1" if kind else ""})
    elif tab == "vulnerabilities":
        show = {"affected": "fix", "potential": "verify"}.get(show, show)  # earlier links
        show = show if show in HOST_VIEWS else "fix"
        context["show"] = show
        found = host_remediation(db, host.id, show, int(page) if page.isascii() and page.isdigit() and len(page) < 7 else 1)
        context["vulnerabilities"] = found
        context["intelligence"] = intelligence_state(db)
        if found:
            paged = found["remediated"] if show == "remediated" and found["remediated"] else found
            context.update(page=paged["page"], pages=paged["pages"])
    elif tab == "history":
        context["history"] = import_history(db, host)
        context["chart"] = history_chart(context["history"])

    can_view_asset = has_module_access(db, user, "asset_manager")
    can_map_asset = user.role == "admin" and can_view_asset
    asset = host.asset if can_view_asset else None

    sources = _source_views(db)
    live_sync = _live_sync(db, sources, _sync_statuses(db, sources, datetime.utcnow()))

    def link(**changes) -> str:
        values = {"tab": tab, "show": context.get("show"), **context["filters"], **changes}
        return f"/security-centre/hosts/{host.id}?" + urlencode({key: value for key, value in values.items() if value})

    return templates.TemplateResponse(
        request,
        "security_centre/host_detail.html",
        {
            "user": user,
            "title": row["name"],
            "host": row,
            "warning": evidence_warning(row),
            "result": HOST_MESSAGES.get(done),
            "friendly_name": host.friendly_name,
            "source_name": host.source.display_name,
            "provider_host_id": host.provider_host_id,
            "has_evidence": snapshot is not None,
            "counts": counts,
            "vulnerability_count": host_affected_count(db, host.id),
            "tab": tab,
            **context,
            "page_numbers": page_numbers(context["page"], context["pages"]),
            "link": link,
            "live_sync": live_sync,
            "asset": {"id": asset.id, "name": asset.name, "tag": asset.asset_tag} if asset else None,
            "asset_id": host.asset_id if can_map_asset else None,
            "can_map_asset": can_map_asset,
            "assets": db.query(HardwareAsset).order_by(HardwareAsset.name, HardwareAsset.id).limit(1000).all() if can_map_asset else [],
            **csrf_context(request),
        },
    )


@router.get("/system/site-administration/security-centre")
def configuration_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    configuration = get_or_create_configuration(db)
    source = request.query_params.get("source", "")
    return templates.TemplateResponse(request, "security_centre/settings.html", _configuration_context(
        request, db, user, configuration=configuration,
        message=request.query_params.get("message"), error=request.query_params.get("error"),
        source_id=int(source) if source.isascii() and source.isdigit() and len(source) < 10 else None,
    ))


@router.post("/system/site-administration/security-centre")
def save_configuration(
    request: Request,
    provider_key: str = Form(""),
    source_key: str = Form(""),
    display_name: str = Form(""),
    credentials: str = Form("", max_length=4096),
    endpoint_url: str = Form("", max_length=500),
    api_key: str = Form("", max_length=200),
    api_secret: str = Form("", max_length=4096),
    network_scope: str = Form("", max_length=4096),
    ca_bundle: str = Form("", max_length=20000),
    source_enabled: bool = Form(False),
    sync_interval_seconds: int = Form(3600, ge=60, le=86400),
    retention_days: int = Form(90, ge=1, le=3650),
    operation: str = Form("save"),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    form_values = {
        "provider_key": provider_key.strip(),
        "source_key": source_key.strip(),
        "display_name": display_name.strip(),
        "network_scope": network_scope.strip(),
        "sync_interval_seconds": sync_interval_seconds,
        "retention_days": retention_days,
        "source_enabled": source_enabled,
    }
    try:
        if operation not in {"save", "activate", "disable"}:
            raise ValueError("Unsupported Security Centre configuration operation.")
        lifecycle_action = None
        if operation == "disable":
            lifecycle_action = False
        elif operation == "activate":
            lifecycle_action = True
        if any((provider_key.strip(), source_key.strip(), display_name.strip(), credentials.strip(),
                endpoint_url.strip(), api_key.strip(), api_secret)):
            provider_key = normalise_provider_key(provider_key)
            if provider_key == "patchmon" and (api_key.strip() or api_secret):
                credentials = json.dumps({"api_key": api_key.strip(), "api_secret": api_secret})
            if provider_key == "patchmon" and endpoint_url.strip():
                endpoint_url = validate_patchmon_endpoint(endpoint_url, network_scope or "[]")
            save_source(
                db,
                provider_key=provider_key,
                source_key=source_key,
                display_name=display_name,
                enabled=source_enabled,
                credentials=credentials,
                endpoint_url=endpoint_url,
                network_scope=network_scope or "[]",
                ca_bundle=ca_bundle,
            )
        configuration = update_configuration(
            db,
            actor=user,
            sync_interval_seconds=sync_interval_seconds,
            retention_days=retention_days,
            enabled=lifecycle_action,
        )
        db.commit()
        write_audit(
            db,
            user,
            "security_centre_configuration_changed",
            "security_centre",
            str(configuration.id),
            client_ip(request),
            detail="Security Centre configuration changed",
            metadata={"lifecycle_state": configuration.lifecycle_state, "source_configured": bool(provider_key.strip())},
            force=True,
        )
        db.commit()
        if operation == "activate":
            message = "Security Centre activated."
        elif operation == "disable":
            message = "Security Centre disabled; polling is paused."
        elif source_key.strip():
            message = "PatchMon source configuration saved."
        else:
            message = "Synchronisation settings saved."
        return RedirectResponse(f"/system/site-administration/security-centre?message={message.replace(' ', '+')}", status_code=303)
    except ValueError as exc:
        db.rollback()
        configuration = get_or_create_configuration(db)
        return templates.TemplateResponse(request, "security_centre/settings.html", _configuration_context(
            request, db, user, configuration=configuration, error=str(exc), form_values=form_values,
        ), status_code=422)


@router.post("/system/site-administration/security-centre/test")
def test_connection(
    request: Request,
    provider_key: str = Form(""),
    source_key: str = Form(""),
    display_name: str = Form(""),
    endpoint_url: str = Form("", max_length=500),
    api_key: str = Form("", max_length=200),
    api_secret: str = Form("", max_length=4096),
    network_scope: str = Form("", max_length=4096),
    ca_bundle: str = Form("", max_length=20000),
    new_source: bool = Form(False),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    persisted_source_id = None
    validation_generation = None
    try:
        provider_key = normalise_provider_key(provider_key)
        if provider_key != "patchmon":
            raise PatchMonError("Choose PatchMon for this connection test.")
        configuration = locked_configuration(db)
        existing = db.query(SecurityCentreSource).filter_by(source_key=source_key.strip()).one_or_none()
        if new_source and db.query(SecurityCentreSource).filter_by(source_key=source_key.strip().lower()).first():
            raise PatchMonError("An integration already uses this key. Choose another one.")
        if existing is not None and not endpoint_url.strip() and not api_key.strip() and not api_secret:
            persisted_source_id = existing.id
            configuration = get_or_create_configuration(db)
            validation_generation = configuration.configuration_generation
            db.expunge(existing)
            db.rollback()
            payload = PatchMonClient(existing).hosts()
            configuration = locked_configuration(db)
            source = db.get(SecurityCentreSource, persisted_source_id)
            if configuration.configuration_generation != validation_generation or source is None:
                raise PatchMonError("Configuration changed while PatchMon was being validated; retry the test.")
            configuration.configuration_generation += 1
            source.validation_state = "validated"
            source.validation_method = "production_provider"
            source.capabilities_json = json.dumps(["hosts", "host_groups", "stats", "packages"])
            source.validation_error = None
            source.last_validated_at = datetime.utcnow()
            db.commit()
            write_audit(
                db, user, "security_centre_patchmon_connection_tested", "security_centre_source", str(source.id),
                client_ip(request), detail="PatchMon connection validated", metadata={"host_count": len(payload)},
                force=True,
            )
            return RedirectResponse(_settings_url("PatchMon connection validated.", persisted_source_id), status_code=303)
        endpoint_url = validate_patchmon_endpoint(endpoint_url, network_scope or "[]")
        if not api_key.strip() or not api_secret:
            raise PatchMonError("Enter the PatchMon API key and secret for a new connection test.")
        source = save_source(
            db,
            provider_key=provider_key,
            source_key=source_key,
            display_name=display_name,
            enabled=False,
            credentials=json.dumps({"api_key": api_key.strip(), "api_secret": api_secret}),
            endpoint_url=endpoint_url,
            network_scope=network_scope or "[]",
            ca_bundle=ca_bundle,
        )
        db.flush()
        persisted_source_id = source.id
        configuration = get_or_create_configuration(db)
        validation_generation = configuration.configuration_generation
        db.expunge(source)
        db.commit()
        payload = PatchMonClient(source).hosts()
        configuration = locked_configuration(db)
        source = db.get(SecurityCentreSource, persisted_source_id)
        if configuration.configuration_generation != validation_generation or source is None:
            raise PatchMonError("Configuration changed while PatchMon was being validated; retry the test.")
        configuration.configuration_generation += 1
        source.validation_state = "validated"
        source.validation_method = "production_provider"
        source.capabilities_json = json.dumps(["hosts", "host_groups", "stats", "packages"])
        source.validation_error = None
        source.last_validated_at = datetime.utcnow()
        db.commit()
        write_audit(db, user, "security_centre_patchmon_connection_tested", "security_centre_source", str(source.id), client_ip(request), detail="PatchMon connection validated", metadata={"host_count": len(payload)}, force=True)
        db.commit()
        return RedirectResponse(_settings_url("PatchMon connection validated.", persisted_source_id), status_code=303)
    except (ValueError, PatchMonError) as exc:
        db.rollback()
        if persisted_source_id is not None:
            configuration = locked_configuration(db)
            source = db.get(SecurityCentreSource, persisted_source_id)
            if source is not None and (validation_generation is None or configuration.configuration_generation == validation_generation):
                configuration.configuration_generation += 1
                source.last_validated_at = None
                source.validation_state = "pending"
                source.validation_method = None
                source.validation_error = str(exc)[:500]
                source.is_enabled = False
                db.commit()
        return templates.TemplateResponse(
            request,
            "security_centre/settings.html",
            _configuration_context(
                request, db, user, error=str(exc), form_values={
                    "provider_key": provider_key.strip(),
                    "source_key": source_key.strip(),
                    "display_name": display_name.strip(),
                    "network_scope": network_scope.strip(),
                    # Once saved, the result belongs to the integration rather than the add form.
                    "new_source": new_source and persisted_source_id is None,
                    "replacing": not new_source and bool(api_key.strip() or api_secret),
                },
            ),
            status_code=422,
        )


@router.post("/system/site-administration/security-centre/sources/{source_id}/enabled")
def change_source_enabled(
    request: Request,
    source_id: int,
    enabled: bool = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    try:
        set_source_enabled(db, source_id, enabled)
        configuration = get_or_create_configuration(db)
        if not enabled and configuration.lifecycle_state == "active" and not configuration.intelligence_enabled:
            has_enabled_source = db.query(SecurityCentreSource).filter(SecurityCentreSource.is_enabled.is_(True)).count() > 0
            if not has_enabled_source:
                configuration.lifecycle_state = "paused"
        db.commit()
    except ValueError as exc:
        db.rollback()
        return RedirectResponse(_settings_url(str(exc)[:120], source_id, kind="error"), status_code=303)
    write_audit(
        db, user, "security_centre_source_enabled" if enabled else "security_centre_source_paused",
        "security_centre_source", str(source_id), client_ip(request),
        detail=f"Security Centre polling {'enabled' if enabled else 'paused'}", force=True,
    )
    return RedirectResponse(_settings_url("Polling enabled." if enabled else "Polling paused.", source_id), status_code=303)


@router.post("/security-centre/sources/{source_id}/sync")
def manual_sync(
    request: Request,
    source_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    validate_csrf_token(request, csrf_token)
    outcome = request_sync(db, source_id)
    if outcome != "queued":
        db.rollback()
    # This commits the request and its audit entry together, so neither exists alone.
    elif write_audit(
        db, user, "security_centre_sync_requested", "security_centre_source", str(source_id), client_ip(request),
        detail="PatchMon synchronisation requested", force=True,
    ) is None:
        raise HTTPException(500, "The request could not be recorded safely")
    return RedirectResponse(f"/security-centre?sync={outcome}", status_code=303)


@router.get("/security-centre/sync-status")
def synchronisation_status(
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    """Fixed codes and wording only: no names, addresses or provider messages."""
    sources = [
        redacted_source(source) for source in
        db.query(SecurityCentreSource).filter_by(provider_key="patchmon").order_by(SecurityCentreSource.id)
    ]
    statuses = _sync_statuses(db, sources, datetime.utcnow())

    return JSONResponse(
        {"integrations": [
            {"id": source_id, **{key: _json_time(value) for key, value in status.items()}}
            for source_id, status in statuses.items()
        ]},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/system/site-administration/security-centre/sources/{source_id}/remove")
def remove_source(
    request: Request,
    source_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    configuration = locked_configuration(db)
    source = db.get(SecurityCentreSource, source_id)
    if source is not None:
        db.delete(source)
        configuration = get_or_create_configuration(db)
        configuration.configuration_generation += 1
        remaining_sources = db.query(SecurityCentreSource).filter(SecurityCentreSource.id != source_id).count()
        if configuration.intelligence_enabled:
            pass  # vulnerability intelligence keeps the module useful without an inventory
        elif not remaining_sources:
            configuration.lifecycle_state = "disabled"
        elif configuration.lifecycle_state == "active" and not db.query(SecurityCentreSource).filter_by(
            provider_key="patchmon", is_enabled=True, validation_state="validated",
            validation_method="production_provider",
        ).filter(SecurityCentreSource.id != source_id).first():
            configuration.lifecycle_state = "paused"
        db.commit()
        write_audit(db, user, "security_centre_source_removed", "security_centre_source", str(source_id), client_ip(request), detail="Security Centre source removed", force=True)
        db.commit()
    return RedirectResponse("/system/site-administration/security-centre?message=Source+removed.", status_code=303)


@router.post("/security-centre/hosts/{host_id}/map")
def map_host_asset(
    request: Request,
    host_id: int,
    asset_id: int = Form(..., ge=1),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
    asset_module_user=Depends(require_module_access("asset_manager")),
):
    validate_csrf_token(request, csrf_token)
    host = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentrePatchMonHost.id == host_id,
        SecurityCentreSource.provider_key == "patchmon",
    ).one_or_none()
    asset = db.get(HardwareAsset, asset_id)
    if host is None or asset is None:
        return RedirectResponse("/security-centre", status_code=303)
    host.asset_id = asset.id
    host.mapping_state = "mapped"
    db.commit()
    write_audit(
        db, user, "security_centre_patchmon_host_mapped", "security_centre_patchmon_host", str(host.id),
        client_ip(request), detail="PatchMon host explicitly mapped to an existing asset",
        metadata={"asset_id": asset.id}, force=True,
    )
    db.commit()
    return RedirectResponse(f"/security-centre/hosts/{host.id}", status_code=303)
