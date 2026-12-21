from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta

from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.responses import JSONResponse

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import HardwareAsset, SecurityCentreConfiguration, SecurityCentrePatchMonHost, SecurityCentrePatchMonPackage, SecurityCentrePatchMonSnapshot, SecurityCentreSource, SecurityCentreSyncState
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
    save_source,
    set_source_enabled,
    update_configuration,
)
from app.services.modules import enabled_module_keys, has_module_access
from app.services.security_centre_views import (
    FRESHNESS_STATES,
    PATCH_STATUSES,
    attention_list,
    coverage_summary,
    freshness_distribution,
    host_view,
    integration_view,
    interval_label,
    matches_filters,
    os_distribution,
    overview_notice,
    priority_key,
    status_distribution,
)
from app.services.patchmon import PatchMonClient, PatchMonError, sync_patchmon_source, validate_patchmon_endpoint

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
    "not_claimed": "Synchronisation did not start. Another one is running, or Kaya is waiting to retry.",
    "fenced": "Synchronisation was stopped because the configuration changed. Nothing was imported.",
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


def _configuration_context(
    request: Request,
    db: Session,
    user,
    *,
    configuration: SecurityCentreConfiguration | None = None,
    message: str | None = None,
    error: str | None = None,
    form_values: dict[str, object] | None = None,
) -> dict[str, object]:
    configuration = configuration or get_or_create_configuration(db)
    return {
        "user": user,
        "configuration": configuration,
        "sources": _source_views(db),
        "message": message,
        "error": error,
        "form_values": form_values or {},
        **csrf_context(request),
    }


@router.get("/security-centre")
def overview(
    request: Request,
    sync: str = "",
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    configuration = get_or_create_configuration(db)
    hosts = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentreSource.provider_key == "patchmon"
    ).all()
    _, freshness = _host_views(db, hosts, configuration)
    rows = _host_rows(hosts, freshness)
    now = datetime.utcnow()
    sync_states = {state.source_id: state for state in db.query(SecurityCentreSyncState).all()}
    hosts_per_source = Counter(host.source_id for host in hosts)
    integrations = [
        integration_view(
            source, sync_states.get(source["id"]), interval_seconds=configuration.sync_interval_seconds,
            host_count=hosts_per_source[source["id"]], now=now,
        )
        for source in _source_views(db)
    ]
    healthy = all(item["health"] in {"healthy", "disabled"} for item in integrations)
    summary = coverage_summary(rows, integrations_healthy=healthy)
    attention = attention_list(rows)
    return templates.TemplateResponse(
        request,
        "security_centre/overview.html",
        {
            "user": user,
            "title": "Security Centre",
            "integrations": integrations,
            "interval": interval_label(configuration.sync_interval_seconds),
            "summary": summary,
            "notice": overview_notice(summary, integrations),
            "by_status": status_distribution(rows),
            "by_os": os_distribution(rows),
            "by_freshness": freshness_distribution(rows),
            "attention": attention[:ATTENTION_LIMIT],
            "attention_total": len(attention),
            "not_reporting": [row for row in attention if not row["is_current"]][:NOT_REPORTING_LIMIT],
            "sync_message": SYNC_MESSAGES.get(sync),
            **csrf_context(request),
        },
    )


@router.get("/security-centre/patch-compliance")
def patch_compliance(
    request: Request,
    q: str = "",
    status: str = "",
    update_state: str = "",
    patch: str = "",
    freshness: str = "",
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    q = q.strip()[:120]
    status = status.strip().lower()[:40]
    update_state = update_state.strip().lower()[:40]
    patch = patch if patch in {*PATCH_STATUSES, "attention"} else ""
    freshness = freshness if freshness in FRESHNESS_STATES else ""
    query = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(SecurityCentreSource.provider_key == "patchmon")
    if q:
        like = f"%{q}%"
        query = query.filter(
            (SecurityCentrePatchMonHost.friendly_name.ilike(like))
            | (SecurityCentrePatchMonHost.hostname.ilike(like))
            | (SecurityCentrePatchMonHost.ip_address.ilike(like))
        )
    if status:
        query = query.filter(SecurityCentrePatchMonHost.effective_status == status)
    hosts = query.order_by(SecurityCentrePatchMonHost.friendly_name, SecurityCentrePatchMonHost.hostname).all()
    host_stats, host_freshness = _host_views(db, hosts, get_or_create_configuration(db))
    if update_state:
        hosts = [host for host in hosts if host_freshness[host.id]["is_current"] and host_stats[host.id].get("update_state") == update_state]
    rows = sorted((
        row for row in _host_rows(hosts, host_freshness) if matches_filters(row, patch=patch, freshness=freshness)
    ), key=priority_key)
    shown = {row["id"] for row in rows}
    hosts = [host for host in hosts if host.id in shown]
    return templates.TemplateResponse(
        request,
        "security_centre/patch_compliance.html",
        {
            "user": user,
            "configuration": get_or_create_configuration(db),
            "hosts": hosts,
            "host_stats": host_stats,
            "host_freshness": host_freshness,
            "host_rows": rows,
            "filters": {"q": q, "status": status, "update_state": update_state, "patch": patch, "freshness": freshness},
            **csrf_context(request),
        },
    )


@router.get("/security-centre/hosts/{host_id}")
def host_detail(
    request: Request,
    host_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_module_page(MODULE_KEY)),
):
    host = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentrePatchMonHost.id == host_id,
        SecurityCentreSource.provider_key == "patchmon",
    ).one_or_none()
    if host is None:
        return RedirectResponse("/security-centre", status_code=303)
    latest_snapshot_id = db.query(SecurityCentrePatchMonSnapshot.id).filter(
        SecurityCentrePatchMonSnapshot.source_id == host.source_id,
        SecurityCentrePatchMonSnapshot.status == "complete",
    ).order_by(SecurityCentrePatchMonSnapshot.completed_at.desc(), SecurityCentrePatchMonSnapshot.id.desc()).limit(1).scalar_subquery()
    packages = db.query(SecurityCentrePatchMonPackage).filter(
        SecurityCentrePatchMonPackage.host_id == host.id,
        SecurityCentrePatchMonPackage.snapshot_id == latest_snapshot_id,
    ).order_by(SecurityCentrePatchMonPackage.observed_at.desc(), SecurityCentrePatchMonPackage.is_security_update.desc(), SecurityCentrePatchMonPackage.package_name).limit(200).all()
    can_asset_manager = user.role == "admin" and has_module_access(db, user, "asset_manager")
    configuration = get_or_create_configuration(db)
    _, freshness = _host_views(db, [host], configuration)
    freshness_state = freshness[host.id]["state"]
    host_row = _host_rows([host], freshness)[0]
    assets = db.query(HardwareAsset).order_by(HardwareAsset.name, HardwareAsset.id).limit(1000).all() if can_asset_manager else []
    return templates.TemplateResponse(
        request,
        "security_centre/host_detail.html",
        {"user": user, "host": host, "host_row": host_row, "packages": packages, "assets": assets, "can_asset_manager": can_asset_manager, "freshness_state": freshness_state, **csrf_context(request)},
    )


@router.get("/system/site-administration/security-centre")
def configuration_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    configuration = get_or_create_configuration(db)
    return templates.TemplateResponse(request, "security_centre/settings.html", _configuration_context(
        request, db, user, configuration=configuration,
        message=request.query_params.get("message"), error=request.query_params.get("error"),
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
        else:
            message = "PatchMon source configuration saved."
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
            return RedirectResponse("/system/site-administration/security-centre?message=PatchMon+connection+validated.", status_code=303)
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
        return RedirectResponse("/system/site-administration/security-centre?message=PatchMon+connection+validated.", status_code=303)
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
        if not enabled and configuration.lifecycle_state == "active":
            has_enabled_source = db.query(SecurityCentreSource).filter(SecurityCentreSource.is_enabled.is_(True)).count() > 0
            if not has_enabled_source:
                configuration.lifecycle_state = "paused"
        db.commit()
    except ValueError as exc:
        db.rollback()
        return RedirectResponse(f"/system/site-administration/security-centre?error={str(exc)[:120]}", status_code=303)
    return RedirectResponse("/system/site-administration/security-centre?message=Source+state+updated.", status_code=303)


@router.post("/security-centre/sources/{source_id}/sync")
def manual_sync(
    request: Request,
    source_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    validate_csrf_token(request, csrf_token)
    result = sync_patchmon_source(db, source_id, f"manual:{user.id}")
    return RedirectResponse(f"/security-centre?sync={result.get('status', 'unknown')}", status_code=303)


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
        if not remaining_sources:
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
