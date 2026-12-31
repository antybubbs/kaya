"""Exercise the real access gate for every Security Centre page."""
import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.models import AuditLog, User, UserModulePermission
from app.routers import auth, security_centre as routes
from app.services.security_centre import get_or_create_configuration

PAGES = ("/security-centre", "/security-centre/patch-compliance", "/security-centre/hosts/1")
SETUP = "Security Centre isn&#39;t active yet"


@pytest.fixture()
def site(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    app = FastAPI()
    app.include_router(routes.router)
    for name in ("static", "manifest"):
        app.add_api_route(f"/{name}/{{path:path}}" if name == "static" else "/manifest", lambda: {}, name=name)
    app.add_exception_handler(PermissionError, lambda request, exc: PlainTextResponse("Forbidden", status_code=403))

    @app.middleware("http")
    async def test_session(request, call_next):
        request.scope["session"] = {"csrf_token": "fixture-csrf"}
        return await call_next(request)

    with Session(engine) as db, TestClient(app, follow_redirects=False) as client:
        app.dependency_overrides[routes.get_db] = lambda: db

        def sign_in(role, *, permitted, active):
            get_or_create_configuration(db).lifecycle_state = "active" if active else "disabled"
            user = User(email=f"{role}@example.invalid", role=role, is_active=True)
            db.add(user)
            db.flush()
            if permitted:
                db.add(UserModulePermission(user_id=user.id, module_key="security_centre", allowed=True))
            db.commit()
            monkeypatch.setattr(auth, "current_user", lambda *_: user)

        client.sign_in, client.db = sign_in, db
        yield client


@pytest.mark.parametrize("permitted", [True, False])
@pytest.mark.parametrize("page", PAGES)
def test_inactive_module_guides_only_administrators(site, page, permitted):
    site.sign_in("admin", permitted=permitted, active=False)
    response = site.get(page)
    assert response.status_code == 200 and SETUP in response.text
    assert 'href="/system/site-administration/security-centre"' in response.text
    site.sign_in("user", permitted=permitted, active=False)
    assert site.get(page).status_code == 403
    assert site.db.query(AuditLog).filter_by(action="module_access_denied").count() == 1


@pytest.mark.parametrize("role", ["admin", "user"])
@pytest.mark.parametrize("page", PAGES)
def test_active_module_still_needs_the_permission(site, page, role):
    site.sign_in(role, permitted=False, active=True)
    response = site.get(page)
    assert response.status_code == 403 and SETUP not in response.text


def test_inactive_module_refuses_an_administrators_sync(site):
    site.sign_in("admin", permitted=True, active=False)
    assert site.post("/security-centre/sources/1/sync", data={"csrf_token": "fixture-csrf"}).status_code == 403


def test_signed_out_visitors_never_see_guidance(site, monkeypatch):
    monkeypatch.setattr(auth, "current_user", lambda *_: None)
    for page in PAGES:
        assert site.get(page).status_code == 403


def test_export_uses_the_standard_gate(site):
    export = "/security-centre/patch-compliance/export"
    for role, permitted, active in (("admin", True, False), ("editor", False, True), ("user", True, False)):
        site.sign_in(role, permitted=permitted, active=active)
        assert site.get(export).status_code == 403
