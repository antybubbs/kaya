"""Vulnerabilities and Threat Intelligence pages, and the administrator's intelligence settings."""
from __future__ import annotations

from datetime import datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import SecurityCentrePatchMonHost, SecurityInventorySubject, SecurityVulnerability
from app.routers.auth import require_admin, require_module_access
from app.routers.security_centre import SecurityCentreRoute, _host_views, require_module_page
from app.services.audit import write_audit
from app.services.client_ip import client_ip
from app.services.security_centre import MODULE_KEY, get_or_create_configuration, has_validated_source, locked_configuration
from app.services.security_centre_views import page_numbers
from app.services.vulnerability import views
from app.services.vulnerability.catalogue import CVE_ID
from app.services.vulnerability.cleanup import StillRunning, remove_downloaded_data
from app.services.vulnerability.feeds import FEEDS, configure, request_update

router = APIRouter(route_class=SecurityCentreRoute)
SETTINGS = "/system/site-administration/security-centre"
DAYS = ("7", "30", "90", "365")
UPDATE_MESSAGES = {
    "queued": "Update requested. It runs in the background.", "already_queued": "An update is already queued.",
    "already_running": "This source is already updating.", "too_soon": "This source was updated less than a minute ago. Try again shortly.",
    "not_needed": "This source isn't needed for the systems in your inventory.",
    "unavailable": "Turn on vulnerability intelligence and activate Security Centre first.",
}


def _one_of(value: str, allowed, default: str = "") -> str:
    return value if value in allowed else default


def _page(value: str, pages: int) -> int:
    number = int(value) if value.isascii() and value.isdigit() and len(value) < 7 else 1
    return min(max(1, number), pages)


def _paged(db: Session, conditions: list, sort: str, page: str) -> dict[str, object]:
    total = views.count_rows(db, conditions)
    pages = max(1, -(-total // views.PAGE_SIZE))
    number = _page(page, pages)
    return {"total": total, "page": number, "pages": pages, "page_numbers": page_numbers(number, pages), "first": (number - 1) * views.PAGE_SIZE + 1,
            "found": views.list_rows(db, conditions, sort, page=number)}


def _linker(path: str, values: dict[str, str], defaults: dict[str, str]):
    def link(**changes) -> str:
        merged = {**values, "page": "", **{key: str(value or "") for key, value in changes.items()}}
        query = urlencode({key: value for key, value in merged.items() if value and value != defaults.get(key)})
        return f"{path}?{query}" if query else path
    return link


@router.get("/security-centre/vulnerabilities")
def vulnerabilities(
    request: Request,
    q: str = Query("", max_length=1000),
    show: str = Query("", max_length=1000),
    severity: str = Query("", max_length=1000),
    fix: str = Query("", max_length=1000),
    exploited: str = Query("", max_length=1000),
    host: str = Query("", max_length=1000),
    sort: str = Query("", max_length=1000),
    page: str = Query("", max_length=1000),
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    state = views.intelligence_state(db)
    subjects = db.query(SecurityInventorySubject, SecurityCentrePatchMonHost).join(
        SecurityCentrePatchMonHost, SecurityCentrePatchMonHost.id == SecurityInventorySubject.patchmon_host_id).filter(
        SecurityCentrePatchMonHost.retired_at.is_(None)).all() if state["results_ready"] else []
    hosts = sorted(((str(subject.id), views.host_name(item, subject)) for subject, item in subjects), key=lambda entry: entry[1].casefold())
    filters = {
        "q": q.strip()[:120], "show": _one_of(show, views.VIEWS, "affected"), "severity": _one_of(severity, views.SEVERITIES),
        "fix": _one_of(fix, {"yes", "no"}), "exploited": _one_of(exploited, {"1"}), "host": _one_of(host, {key for key, _ in hosts}),
        "sort": _one_of(sort, views.SORTS, "priority"),
    }
    context: dict[str, object] = {"rows": [], "total": 0, "summary": None}
    if state["results_ready"]:
        context = _paged(db, views.local_filter(filters), filters["sort"], page)
        evidence = views.evidence_for(db, [row.cve_id for row in context["found"]], filters["show"], filters["host"])
        context["rows"] = [{**views.vulnerability_view(row), "evidence": evidence.get(row.cve_id)} for row in context.pop("found")]
        context.update(summary=views.local_summary(db), coverage=views.coverage_summary(db), top_hosts=views.most_affected_hosts(db),
                       kernels=views.outdated_kernels(db))
        _, freshness = _host_views(db, [item for _, item in subjects], get_or_create_configuration(db))
        context["stale_hosts"] = sum(not value["is_current"] for value in freshness.values())
    return templates.TemplateResponse(request, "security_centre/vulnerabilities.html", {
        "user": user, "title": "Vulnerabilities", "intelligence": state, "filters": filters, "hosts": hosts, "severities": views.SEVERITIES,
        "views": views.VIEWS, "sorts": views.SORTS, "has_filters": any(filters[key] for key in ("q", "severity", "fix", "exploited", "host")),
        "link": _linker("/security-centre/vulnerabilities", filters, {"show": "affected", "sort": "priority"}), **context, **csrf_context(request),
    })


@router.get("/security-centre/threat-intelligence")
def threat_intelligence(
    request: Request,
    q: str = Query("", max_length=1000),
    list_name: str = Query("", max_length=1000, alias="list"),
    severity: str = Query("", max_length=1000),
    relation: str = Query("", max_length=1000),
    days: str = Query("", max_length=1000),
    sort: str = Query("", max_length=1000),
    page: str = Query("", max_length=1000),
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    state, now = views.intelligence_state(db), datetime.utcnow()
    chosen = _one_of(list_name, {"recent", "exploited"}, "recent")
    filters = {
        "q": q.strip()[:120], "list": chosen, "severity": _one_of(severity, views.SEVERITIES),
        "relation": _one_of(relation, {"affected", "potential", "none"}) if state["results_ready"] else "", "days": _one_of(days, DAYS),
        "sort": _one_of(sort, {"published", "severity"}, "published"),
    }
    context: dict[str, object] = {"rows": [], "total": 0}
    if state["catalogue_ready"]:
        order = "kev" if chosen == "exploited" and filters["sort"] == "published" else filters["sort"]
        context = _paged(db, views.catalogue_filter(filters, now), order, page)
        context["rows"] = [views.vulnerability_view(row, bool(state["results_ready"])) for row in context.pop("found")]
        context["daily"] = views.daily_publications(db, now)
        context["exploited_total"] = views.count_rows(db, [SecurityVulnerability.kev_added_on.isnot(None)])
        context["summary"] = views.local_summary(db) if state["results_ready"] else None
    return templates.TemplateResponse(request, "security_centre/threat_intelligence.html", {
        "user": user, "title": "Threat Intelligence", "intelligence": state, "filters": filters, "severities": views.SEVERITIES, "days": DAYS,
        "has_filters": any(filters[key] for key in ("q", "severity", "relation", "days")),
        "link": _linker("/security-centre/threat-intelligence", filters, {"list": "recent", "sort": "published"}), **context, **csrf_context(request),
    })


@router.get("/security-centre/cves/{cve_id}")
def cve_page(request: Request, cve_id: str, db: Session = Depends(get_db), user=Depends(require_module_page(MODULE_KEY))):
    state = views.intelligence_state(db)
    row = db.query(SecurityVulnerability).filter_by(cve_id=cve_id).one_or_none() if CVE_ID.fullmatch(cve_id) and state["enabled"] else None
    # Nothing is shown from a catalogue that is still being built, unless local results already use it.
    if row is None or not (state["catalogue_ready"] or row.affected_hosts or row.potential_hosts):
        return RedirectResponse("/security-centre/threat-intelligence", status_code=303)
    detail = views.cve_detail(db, row)
    items = db.query(SecurityCentrePatchMonHost).filter(SecurityCentrePatchMonHost.id.in_({host["host_id"] for host in detail["hosts"] if host["host_id"]})).all()
    _, freshness = _host_views(db, items, get_or_create_configuration(db))
    for host in detail["hosts"]:
        host["is_current"] = freshness.get(host["host_id"], {}).get("is_current", False)
    return templates.TemplateResponse(request, "security_centre/cve_detail.html", {
        "user": user, "title": row.cve_id, "intelligence": state, **detail, **csrf_context(request),
    })


@router.get("/security-centre/intelligence/status")
def module_status(db: Session = Depends(get_db), user=Depends(require_module_access(MODULE_KEY))):
    return _status(db)


@router.get(f"{SETTINGS}/intelligence/status")
def administrator_status(db: Session = Depends(get_db), user=Depends(require_admin)):
    return _status(db)


def _status(db: Session) -> JSONResponse:
    return JSONResponse({"feeds": views.progress_view(db)}, headers={"Cache-Control": "no-store"})


def _settings_redirect(kind: str, text: str) -> RedirectResponse:
    return RedirectResponse(f"{SETTINGS}?{urlencode({kind: text})}#vulnerability-intelligence", status_code=303)


@router.post(f"{SETTINGS}/intelligence")
async def save_settings(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    form = await request.form(max_files=0, max_fields=40)

    def field(name: str) -> str:
        value = form.get(name)
        return value if isinstance(value, str) and len(value) <= 200 else ""

    validate_csrf_token(request, field("csrf_token"))
    operation = field("operation")
    if operation not in {"enable", "disable", "save"}:
        raise HTTPException(422, "Unsupported operation")
    configuration = locked_configuration(db)
    before = configuration.intelligence_enabled
    try:
        if operation == "save":
            sources = [key for key, spec in FEEDS.items() if spec.is_source]
            intervals = {key: int(field(f"interval_{key}")) if field(f"interval_{key}").isdigit() else 0 for key in sources}
            configure(db, enabled=None, scope=field("catalogue_scope"), intervals=intervals,
                      modes={key: "auto" if field(f"use_{key}") == "1" else "off" for key in sources})
        else:
            stored = views.feed_views(db)
            configure(db, enabled=operation == "enable", scope=configuration.catalogue_scope,
                      modes={item["key"]: item["mode"] for item in stored}, intervals={item["key"]: item["interval_seconds"] for item in stored})
            if operation == "disable" and configuration.lifecycle_state == "active" and not has_validated_source(db):
                configuration.lifecycle_state = "paused"
    except ValueError as exc:
        db.rollback()
        return _settings_redirect("error", str(exc))
    if write_audit(
        db, user, "security_centre_intelligence_changed", "security_centre", str(configuration.id), client_ip(request),
        detail=f"Vulnerability intelligence settings changed ({operation})",
        metadata={"enabled_before": before, "enabled": configuration.intelligence_enabled, "scope": configuration.catalogue_scope}, force=True,
    ) is None:
        raise HTTPException(500, "The change could not be recorded safely")
    if operation == "enable":
        active = configuration.lifecycle_state == "active"
        return _settings_redirect("message", "Vulnerability intelligence is on. " + (
            "The first update starts shortly." if active else "Activate Security Centre to start the first update."))
    return _settings_redirect("message", "Vulnerability intelligence is off. Data already downloaded is kept." if operation == "disable" else "Intelligence settings saved.")


@router.post(f"{SETTINGS}/intelligence/remove-data")
def remove_data(request: Request, csrf_token: str = Form(...), confirm: str = Form(""), db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, csrf_token)
    if confirm != "remove":
        return _settings_redirect("error", "Confirm that the downloaded data should be removed.")
    locked_configuration(db)
    try:
        counts = remove_downloaded_data(db)
    except ValueError as exc:
        db.rollback()
        return _settings_redirect("error", str(exc))
    except StillRunning:
        db.rollback()
        return _settings_redirect("error", "An update is still stopping. Try again in a few minutes.")
    if write_audit(
        db, user, "security_centre_intelligence_data_removed", "security_centre", "1", client_ip(request),
        detail="Downloaded vulnerability intelligence removed", metadata=counts, force=True,
    ) is None:
        db.rollback()
        raise HTTPException(500, "The change could not be recorded safely")
    db.commit()
    return _settings_redirect("message", "Downloaded intelligence data removed. Findings and settings are kept. "
                                         "Turning intelligence on again downloads everything again.")


@router.post(f"{SETTINGS}/intelligence/{{key}}/update")
def update_feed(request: Request, key: str, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, csrf_token)
    outcome = request_update(db, key)
    if outcome != "queued":
        db.rollback()
        return _settings_redirect("message", UPDATE_MESSAGES[outcome])
    if write_audit(
        db, user, "security_centre_intelligence_update_requested", "security_intelligence_feed", key, client_ip(request),
        detail="Intelligence source update requested", force=True,
    ) is None:
        raise HTTPException(500, "The request could not be recorded safely")
    return _settings_redirect("message", f"{FEEDS[key].label}: update requested. It runs in the background.")
