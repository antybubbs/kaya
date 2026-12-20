from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import SecurityCentreSource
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

router = APIRouter()


@router.get("/security-centre")
def overview(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_module_access(MODULE_KEY)),
):
    configuration = get_or_create_configuration(db)
    return templates.TemplateResponse(
        request,
        "security_centre/overview.html",
        {
            "user": user,
            "configuration": configuration,
            "sources": [redacted_source(source) for source in db.query(SecurityCentreSource).order_by(SecurityCentreSource.display_name).all()],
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
    return templates.TemplateResponse(
        request,
        "security_centre/settings.html",
        {
            "user": user,
            "configuration": configuration,
            "sources": [redacted_source(source) for source in db.query(SecurityCentreSource).order_by(SecurityCentreSource.display_name).all()],
            "message": None,
            "error": None,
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
            save_source(
                db,
                provider_key=provider_key,
                source_key=source_key,
                display_name=display_name,
                enabled=source_enabled,
                credentials=credentials,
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
