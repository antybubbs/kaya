from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import HardwareAsset, SecurityCentrePatchMonHost, SecurityCentrePatchMonPackage, SecurityCentreSource
from app.routers.auth import require_admin, require_module_access
from app.services.audit import write_audit
from app.services.client_ip import client_ip
from app.services.security_centre import (
    MODULE_KEY,
    get_or_create_configuration,
    redacted_source,
    save_source,
    update_configuration,
)
from app.services.patchmon import PatchMonClient, PatchMonError, encode_patchmon_credentials, sync_patchmon_source, validate_patchmon_endpoint

router = APIRouter()


@router.get("/security-centre")
def overview(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    configuration = get_or_create_configuration(db)
    hosts = db.query(SecurityCentrePatchMonHost).filter(SecurityCentrePatchMonHost.source_id.in_(
        db.query(SecurityCentreSource.id).filter(SecurityCentreSource.provider_key == "patchmon")
    )).order_by(SecurityCentrePatchMonHost.friendly_name, SecurityCentrePatchMonHost.hostname).all()
    summary = {
        "total": len(hosts),
        "up_to_date": sum(1 for host in hosts if host.effective_status in {"active", "online", "up_to_date"} and not json.loads(host.stats_json or "{}").get("outdated_packages")),
        "outstanding": sum(max(0, int(json.loads(host.stats_json or "{}").get("outdated_packages", 0) or 0)) for host in hosts),
        "security": sum(max(0, int(json.loads(host.stats_json or "{}").get("security_updates", 0) or 0)) for host in hosts),
    }
    host_stats = {host.id: json.loads(host.stats_json or "{}") for host in hosts}
    return templates.TemplateResponse(
        request,
        "security_centre/overview.html",
        {
            "user": user,
            "configuration": configuration,
            "sources": [redacted_source(source) for source in db.query(SecurityCentreSource).order_by(SecurityCentreSource.display_name).all()],
            "hosts": hosts,
            "host_stats": host_stats,
            "summary": summary,
            **csrf_context(request),
        },
    )


@router.get("/security-centre/hosts/{host_id}")
def host_detail(
    request: Request,
    host_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    host = db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentrePatchMonHost.id == host_id,
        SecurityCentreSource.provider_key == "patchmon",
    ).one_or_none()
    if host is None:
        return RedirectResponse("/security-centre", status_code=303)
    packages = db.query(SecurityCentrePatchMonPackage).filter(
        SecurityCentrePatchMonPackage.host_id == host.id,
    ).order_by(SecurityCentrePatchMonPackage.is_security_update.desc(), SecurityCentrePatchMonPackage.package_name).limit(200).all()
    assets = db.query(HardwareAsset).order_by(HardwareAsset.name, HardwareAsset.id).limit(1000).all()
    return templates.TemplateResponse(
        request,
        "security_centre/host_detail.html",
        {"user": user, "host": host, "packages": packages, "assets": assets, **csrf_context(request)},
    )


@router.get("/system/site-administration/security-centre")
def configuration_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    configuration = get_or_create_configuration(db)
    return templates.TemplateResponse(
        request,
        "security_centre/settings.html",
        {
            "user": user,
            "configuration": configuration,
            "sources": [redacted_source(source) for source in db.query(SecurityCentreSource).order_by(SecurityCentreSource.display_name).all()],
            "message": None,
            "error": request.query_params.get("error"),
            **csrf_context(request),
        },
    )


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
    activate: bool = Form(False),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    try:
        if provider_key.strip() or source_key.strip() or display_name.strip() or credentials.strip():
            if provider_key.strip() == "patchmon" and (api_key.strip() or api_secret):
                credentials = json.dumps({"api_key": api_key.strip(), "api_secret": api_secret})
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
            enabled=activate,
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
        return RedirectResponse("/system/site-administration/security-centre", status_code=303)
    except ValueError as exc:
        db.rollback()
        configuration = get_or_create_configuration(db)
        return templates.TemplateResponse(
            request,
            "security_centre/settings.html",
            {
                "user": user,
                "configuration": configuration,
                "sources": [redacted_source(source) for source in db.query(SecurityCentreSource).order_by(SecurityCentreSource.display_name).all()],
                "message": None,
                "error": str(exc),
                **csrf_context(request),
            },
            status_code=422,
        )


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
    try:
        if provider_key != "patchmon":
            raise PatchMonError("Choose PatchMon for this connection test.")
        existing = db.query(SecurityCentreSource).filter_by(source_key=source_key.strip()).one_or_none()
        if existing is not None and not endpoint_url.strip() and not api_key.strip() and not api_secret:
            payload = PatchMonClient(existing).hosts()
            existing.validation_state = "validated"
            existing.validation_method = "production_provider"
            existing.capabilities_json = json.dumps(["hosts", "host_groups", "stats", "packages"])
            existing.validation_error = None
            db.commit()
            return RedirectResponse("/system/site-administration/security-centre", status_code=303)
        validate_patchmon_endpoint(endpoint_url, network_scope or "[]")
        blob = encode_patchmon_credentials(api_key, api_secret)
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
        source.encrypted_credentials = blob
        db.flush()
        payload = PatchMonClient(source).hosts()
        source.validation_state = "validated"
        source.validation_method = "production_provider"
        source.capabilities_json = json.dumps(["hosts", "host_groups", "stats", "packages"])
        source.validation_error = None
        db.commit()
        write_audit(db, user, "security_centre_patchmon_connection_tested", "security_centre_source", str(source.id), client_ip(request), detail="PatchMon connection validated", metadata={"host_count": len(payload)}, force=True)
        db.commit()
        return RedirectResponse("/system/site-administration/security-centre", status_code=303)
    except (ValueError, PatchMonError) as exc:
        db.rollback()
        return RedirectResponse(f"/system/site-administration/security-centre?error={str(exc)[:120]}", status_code=303)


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
    source = db.get(SecurityCentreSource, source_id)
    if source is not None:
        db.delete(source)
        db.commit()
        write_audit(db, user, "security_centre_source_removed", "security_centre_source", str(source_id), client_ip(request), detail="Security Centre source removed", force=True)
        db.commit()
    return RedirectResponse("/system/site-administration/security-centre", status_code=303)


@router.post("/security-centre/hosts/{host_id}/map")
def map_host_asset(
    request: Request,
    host_id: int,
    asset_id: int = Form(..., ge=1),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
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
