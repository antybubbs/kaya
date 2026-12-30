"""Retiring, reinstating and deleting hosts in Security Centre. Administrators only; PatchMon is never changed."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import SecurityCentrePatchMonHost, SecurityCentreSource
from app.routers.auth import require_admin, require_module_access
from app.routers.security_centre import SecurityCentreRoute
from app.services.audit import write_audit
from app.services.client_ip import client_ip
from app.services.security_centre import MODULE_KEY
from app.services.security_centre_hosts import (
    HostChanged, ResultsUpdating, allow_import, delete_host, host_name, reinstate_host, retire_host, stored_evidence,
)

router = APIRouter(route_class=SecurityCentreRoute)
RETIRED = "/security-centre/patch-compliance?view=retired"


def _changed(db: Session) -> RedirectResponse:
    db.rollback()
    return RedirectResponse(f"{RETIRED}&done=changed", status_code=303)


def _save(db: Session, request: Request, user, action: str, entity: str, entity_id: int, detail: str, metadata: dict) -> None:
    """Commit the change and its audit entry together, so neither exists alone."""
    if write_audit(db, user, action, entity, str(entity_id), client_ip(request), detail=detail, metadata=metadata, force=True) is None:
        raise HTTPException(500, "The change could not be recorded safely")


@router.post("/security-centre/hosts/{host_id}/retire")
def retire(
    request: Request,
    host_id: int,
    provider_host_id: str = Form(..., max_length=120),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
):
    validate_csrf_token(request, csrf_token)
    try:
        host = retire_host(db, host_id, provider_host_id)
    except HostChanged:
        return _changed(db)
    page = f"/security-centre/hosts/{host.id}"  # the stored record's number, not the one in the request
    _save(db, request, user, "security_centre_host_retired", "security_centre_patchmon_host", host_id,
          "Host retired. Its evidence is kept.", {"source_id": host.source_id, "provider_host_id": provider_host_id})
    return RedirectResponse(f"{page}?done=retired", status_code=303)


@router.post("/security-centre/hosts/{host_id}/reinstate")
def reinstate(
    request: Request,
    host_id: int,
    provider_host_id: str = Form(..., max_length=120),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
):
    validate_csrf_token(request, csrf_token)
    try:
        host = reinstate_host(db, host_id, provider_host_id)
    except HostChanged:
        return _changed(db)
    page = f"/security-centre/hosts/{host.id}"  # the stored record's number, not the one in the request
    _save(db, request, user, "security_centre_host_reinstated", "security_centre_patchmon_host", host_id,
          "Retired host reinstated", {"source_id": host.source_id, "provider_host_id": provider_host_id})
    return RedirectResponse(f"{page}?done=reinstated", status_code=303)


def _confirmation(request: Request, db: Session, user, host, *, error: str | None = None):
    # Other hosts with the same name are shown so that the right one is deleted. They are never touched.
    others = db.query(SecurityCentrePatchMonHost).filter(
        SecurityCentrePatchMonHost.id != host.id, SecurityCentrePatchMonHost.hostname == host.hostname,
    ).order_by(SecurityCentrePatchMonHost.id).limit(5).all() if host.hostname else []
    return templates.TemplateResponse(request, "security_centre/host_delete.html", {
        "user": user, "title": f"Delete {host_name(host)}", "host": host, "name": host_name(host), "evidence": stored_evidence(db, host),
        "others": [{"id": item.id, "name": host_name(item), "provider_host_id": item.provider_host_id, "retired": item.retired_at is not None,
                    "last_update_at": item.last_update_at} for item in others],
        "error": error, **csrf_context(request),
    }, status_code=409 if error else 200)


def _retired_host(db: Session, host_id: int) -> SecurityCentrePatchMonHost | None:
    return db.query(SecurityCentrePatchMonHost).join(SecurityCentreSource).filter(
        SecurityCentrePatchMonHost.id == host_id, SecurityCentrePatchMonHost.retired_at.isnot(None),
        SecurityCentreSource.provider_key == "patchmon",
    ).one_or_none()


@router.get("/security-centre/hosts/{host_id}/delete")
def confirm_delete(
    request: Request,
    host_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
):
    host = _retired_host(db, host_id)
    return _changed(db) if host is None else _confirmation(request, db, user, host)


@router.post("/security-centre/hosts/{host_id}/delete")
def delete(
    request: Request,
    host_id: int,
    provider_host_id: str = Form(..., max_length=120),
    confirm: str = Form("", max_length=10),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
):
    validate_csrf_token(request, csrf_token)
    error = None if confirm == "delete" else "Tick the box to confirm that this host's evidence should be deleted."
    if error is None:
        try:
            name, source_id, removed = delete_host(db, host_id, provider_host_id)
        except HostChanged:
            return _changed(db)
        except ResultsUpdating:
            db.rollback()
            error = "Kaya is checking hosts for vulnerabilities at the moment. Nothing was deleted. Try again in a few minutes."
        else:
            _save(db, request, user, "security_centre_host_deleted", "security_centre_patchmon_host", host_id,
                  "Retired host and its evidence deleted. Later imports skip it.",
                  {"source_id": source_id, "provider_host_id": provider_host_id, "name": name, "removed": removed})
            return RedirectResponse(f"{RETIRED}&done=deleted", status_code=303)
    host = _retired_host(db, host_id)
    return _changed(db) if host is None else _confirmation(request, db, user, host, error=error)


@router.post("/security-centre/deleted-hosts/{deleted_id}/allow")
def allow(
    request: Request,
    deleted_id: int,
    provider_host_id: str = Form(..., max_length=120),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    module_user=Depends(require_module_access(MODULE_KEY)),
):
    validate_csrf_token(request, csrf_token)
    try:
        record = allow_import(db, deleted_id, provider_host_id)
    except HostChanged:
        return _changed(db)
    _save(db, request, user, "security_centre_deleted_host_allowed", "security_centre_deleted_host", deleted_id,
          "A deleted host can be imported again", {"source_id": record.source_id, "provider_host_id": provider_host_id})
    return RedirectResponse(f"{RETIRED}&done=allowed", status_code=303)
