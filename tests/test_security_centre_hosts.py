"""Retiring, reinstating and deleting hosts: a reinstalled machine, later imports, races and access."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import json
import re
from threading import Event
import time

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from app.models.models import (
    AuditLog, HardwareAsset, SecurityCentreDeletedHost as DeletedHost, SecurityCentrePatchMonHost as Host,
    SecurityCentrePatchMonHostImport as HostImport, SecurityCentrePatchMonPackage as Package, SecurityCentrePatchMonSnapshot as Snapshot,
    SecurityCentreSource, SecurityFinding, SecurityInventorySubject, SecurityPackage, SecuritySubjectPackage, User, UserModulePermission,
)
from app.routers import auth, security_centre as routes, security_centre_hosts, vulnerabilities
from app.services import security_centre_hosts as hosts
from app.services.patchmon import PatchMonClient, encode_patchmon_credentials, sync_patchmon_source
from app.services.security_centre import get_or_create_configuration, save_source, set_source_enabled
from app.services.vulnerability import feeds, views
from tests.vulnerability_support import kaya  # noqa: F401 - shared fixture

# One machine, reinstalled: the same name and address, but two PatchMon records.
OLD, NEW = "0a000000-0000-4000-8000-000000000001", "0a000000-0000-4000-8000-000000000002"
PACKAGES = [
    {"name": "openssl", "current_version": "3.0.13-0ubuntu3", "available_version": "3.0.13-0ubuntu3.4", "needs_update": True, "is_security_update": True},
    {"name": "bash", "current_version": "5.2.21-2ubuntu4", "needs_update": False, "is_security_update": False},
]


class PatchMon:
    """A synthetic PatchMon server. Only reads are possible, and each one is recorded."""

    def __init__(self, engine, db, source_id):
        self.engine, self.db, self.source_id, self.read, self.hook = engine, db, source_id, [], None
        long_ago = datetime.utcnow() - timedelta(days=9)
        self.checked_in = {OLD: long_ago, NEW: datetime.utcnow()}

    def get(self, path, params=None):
        if path.endswith("/hosts"):
            return {"hosts": [{
                "id": key, "hostname": "hal-example", "friendly_name": "hal-example", "ip": "192.0.2.77", "os_type": "Ubuntu", "os_version": "24.04",
                "last_update": at.isoformat() + "Z", "effective_status": "active" if key == NEW else "inactive",
                "reporting_state": "reporting" if key == NEW else "stale", "update_state": "security_required", "updates_count": 1,
                "security_updates_count": 1, "total_packages": 2,
            } for key, at in self.checked_in.items()]}
        self.read.append(next(key for key in (OLD, NEW) if key in path))
        if self.hook:
            hook, self.hook = self.hook, None
            hook()
        return {"packages": PACKAGES}

    def sync(self):
        self.read = []
        result = sync_patchmon_source(self.db, self.source_id, "fixture-worker")
        assert result["status"] == "complete", result
        self.db.expire_all()
        return result

    def host(self, key):
        self.db.expire_all()
        return self.db.query(Host).filter_by(provider_host_id=key).one_or_none()

    def change(self, action, key):
        """As the route does: the change and its audit entry in one transaction."""
        host = self.host(key)
        result = action(self.db, host.id, key)
        self.db.commit()
        return result


@pytest.fixture()
def patchmon(security_centre_engine, monkeypatch):
    if security_centre_engine.dialect.name == "sqlite":
        with security_centre_engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")  # as Kaya's own SQLite connections do
    monkeypatch.setattr("app.services.patchmon.socket.getaddrinfo", lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))])
    with Session(security_centre_engine) as db:
        source = save_source(db, provider_key="patchmon", display_name="Synthetic PatchMon", source_key="retirement", enabled=True,
                             credentials="synthetic", endpoint_url="https://patchmon.example.invalid", network_scope="[]")
        source.encrypted_credentials = encode_patchmon_credentials("patchmon_ae_fake", "synthetic-secret")
        source.validation_state, source.validation_method = "validated", "production_provider"
        set_source_enabled(db, source.id, True)
        get_or_create_configuration(db).lifecycle_state = "active"
        db.commit()
        server = PatchMon(security_centre_engine, db, source.id)
        monkeypatch.setattr(PatchMonClient, "_get_json", lambda client, path, params=None: server.get(path, params))
        server.sync()
        yield server


def _evidence(patchmon, key):
    host = patchmon.host(key)
    counts = {
        "imports": patchmon.db.query(HostImport).filter_by(host_id=host.id).count(),
        "packages": patchmon.db.query(Package).filter_by(host_id=host.id).count(),
    }
    return {**counts, "seen": host.last_update_at, "synced": host.last_synced_at, "stats": host.stats_json, "asset": host.asset_id}


def test_a_retired_host_keeps_its_evidence_and_later_imports_leave_it_alone(patchmon):
    patchmon.change(hosts.retire_host, OLD)
    before = _evidence(patchmon, OLD)
    assert before["imports"] == 1 and before["packages"] == 2
    result = patchmon.sync()
    assert result["host_count"] == 1 and patchmon.read == [NEW]  # its packages aren't even asked for
    host = patchmon.host(OLD)
    assert host.retired_at is not None and host.reported_again_at is None  # still listed, but its agent hasn't checked in
    assert _evidence(patchmon, OLD) == before
    assert _evidence(patchmon, NEW)["imports"] == 2 and patchmon.host(NEW).retired_at is None


def test_a_retired_host_missing_from_patchmon_is_left_as_it_was(patchmon):
    patchmon.change(hosts.retire_host, NEW)
    del patchmon.checked_in[NEW]
    patchmon.sync()
    assert patchmon.host(NEW).reporting_state == "reporting"


def test_renewed_reporting_is_noticed_once_and_changes_nothing_else(patchmon):
    patchmon.change(hosts.retire_host, OLD)
    before = _evidence(patchmon, OLD)
    again = datetime.utcnow().replace(microsecond=0) + timedelta(seconds=30)
    for minutes in (0, 5):
        patchmon.checked_in[OLD] = again + timedelta(minutes=minutes)
        patchmon.sync()
    host = patchmon.host(OLD)
    assert host.retired_at and host.reported_again_at == again + timedelta(minutes=5) and _evidence(patchmon, OLD) == before
    assert hosts.reporting_again(patchmon.db) == 1
    entry = patchmon.db.query(AuditLog).filter_by(action="security_centre_host_reporting_again").one()
    assert json.loads(entry.metadata_json) == {"source_id": patchmon.source_id, "provider_host_id": OLD}


def test_a_reinstated_host_is_imported_again_with_its_history(patchmon):
    patchmon.change(hosts.retire_host, OLD)
    patchmon.sync()
    host_id = patchmon.host(OLD).id
    patchmon.change(hosts.reinstate_host, OLD)
    assert patchmon.sync()["host_count"] == 2
    host = patchmon.host(OLD)
    assert host.id == host_id and host.retired_at is None and _evidence(patchmon, OLD)["imports"] == 2
    with pytest.raises(hosts.HostChanged):
        hosts.reinstate_host(patchmon.db, host_id, OLD)  # a second administrator's click


def test_deleting_removes_only_that_host_and_it_never_returns(patchmon):
    db = patchmon.db
    asset = HardwareAsset(name="hal-example", status="In use")
    db.add(asset)
    db.flush()
    for key in (OLD, NEW):
        patchmon.host(key).asset_id = asset.id
        db.flush()
    db.commit()
    other = _evidence(patchmon, NEW)
    with pytest.raises(hosts.HostChanged):
        hosts.delete_host(db, patchmon.host(OLD).id, OLD)  # active hosts can't be deleted
    db.rollback()
    patchmon.change(hosts.retire_host, OLD)
    old_id = patchmon.host(OLD).id
    name, _, removed = patchmon.change(hosts.delete_host, OLD)
    assert (name, removed) == ("hal-example", {"imports": 1, "packages": 2, "findings": 0})
    assert db.query(Package).filter_by(host_id=old_id).count() == db.query(HostImport).filter_by(host_id=old_id).count() == 0
    assert _evidence(patchmon, NEW) == other and db.get(HardwareAsset, asset.id).name == "hal-example"
    patchmon.sync()
    assert patchmon.host(OLD) is None and patchmon.read == [NEW] and hosts.reporting_again(db) == 0
    patchmon.checked_in[OLD] = datetime.utcnow() + timedelta(minutes=1)
    patchmon.sync()
    assert patchmon.host(OLD) is None and hosts.reporting_again(db) == 1
    assert db.query(DeletedHost).one().provider_host_id == OLD


def test_a_deleted_host_can_be_allowed_back_as_a_new_one(patchmon):
    patchmon.change(hosts.retire_host, OLD)
    patchmon.change(hosts.delete_host, OLD)
    record = patchmon.db.query(DeletedHost).one()
    hosts.allow_import(patchmon.db, record.id, OLD)
    patchmon.db.commit()
    patchmon.sync()
    host = patchmon.host(OLD)
    assert host.retired_at is None and host.asset_id is None and _evidence(patchmon, OLD)["imports"] == 1


def test_the_same_patchmon_id_in_another_integration_is_another_host(patchmon):
    db = patchmon.db
    other = SecurityCentreSource(source_key="second", provider_key="patchmon", display_name="Second PatchMon")
    db.add(other)
    db.flush()
    db.add(Host(source_id=other.id, provider_host_id=OLD, hostname="hal-example"))
    db.commit()
    first = db.query(Host).filter_by(source_id=patchmon.source_id, provider_host_id=OLD).one().id
    hosts.retire_host(db, first, OLD)
    hosts.delete_host(db, first, OLD)
    db.commit()
    assert db.query(Host).filter_by(provider_host_id=OLD).one().source_id == other.id
    assert OLD not in hosts.held_back(db, other.id)


@pytest.mark.parametrize("action", ["retire", "delete", "reinstate"])
def test_a_change_during_an_import_wins(patchmon, action):
    """The administrator acts after the import read its list, but before it saves."""
    if action != "retire":
        patchmon.change(hosts.retire_host, OLD)
    before, old_id = _evidence(patchmon, OLD), patchmon.host(OLD).id

    def act():
        if patchmon.engine.dialect.name == "sqlite":
            db = patchmon.db  # the in-memory database has a single connection
            {"retire": hosts.retire_host, "delete": hosts.delete_host, "reinstate": hosts.reinstate_host}[action](db, old_id, OLD)
            db.commit()
            return
        with Session(patchmon.engine) as db:
            {"retire": hosts.retire_host, "delete": hosts.delete_host, "reinstate": hosts.reinstate_host}[action](db, old_id, OLD)
            db.commit()

    patchmon.hook = act
    patchmon.sync()
    if action == "delete":
        assert patchmon.host(OLD) is None and patchmon.db.query(DeletedHost).count() == 1
        return
    assert _evidence(patchmon, OLD) == before
    if action == "reinstate":
        patchmon.sync()
        assert _evidence(patchmon, OLD)["imports"] == before["imports"] + 1


def _needs_postgres(engine):
    if engine.dialect.name != "postgresql":
        pytest.skip("Needs separate connections")


def test_an_import_waits_for_a_deletion_that_is_being_saved(patchmon):
    _needs_postgres(patchmon.engine)
    patchmon.change(hosts.retire_host, OLD)
    old_id, saving = patchmon.host(OLD).id, Event()
    patchmon.db.rollback()

    def import_now():
        with Session(patchmon.engine) as db:
            patchmon.hook = saving.set
            return sync_patchmon_source(db, patchmon.source_id, "second-worker")["status"]

    with ThreadPoolExecutor(max_workers=1) as pool, Session(patchmon.engine) as db:
        hosts.delete_host(db, old_id, OLD)
        running = pool.submit(import_now)
        assert saving.wait(20)
        time.sleep(0.5)
        assert not running.done()  # held at the configuration lock
        db.commit()
        assert running.result(20) == "complete"
    assert patchmon.host(OLD) is None and patchmon.host(NEW) is not None


def test_two_administrators_deleting_at_once_delete_one_host(patchmon):
    _needs_postgres(patchmon.engine)
    patchmon.change(hosts.retire_host, OLD)
    old_id = patchmon.host(OLD).id
    patchmon.db.rollback()

    def delete(_):
        with Session(patchmon.engine) as db:
            try:
                hosts.delete_host(db, old_id, OLD)
                db.commit()
                return "deleted"
            except hosts.HostChanged:
                return "changed"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(delete, range(2))) == ["changed", "deleted"]
    assert patchmon.db.query(DeletedHost).count() == 1


def test_matching_cannot_start_while_a_host_is_being_deleted(patchmon):
    _needs_postgres(patchmon.engine)
    get_or_create_configuration(patchmon.db).intelligence_enabled = True
    patchmon.db.commit()
    patchmon.change(hosts.retire_host, OLD)
    old_id = patchmon.host(OLD).id
    patchmon.db.rollback()

    def claim():
        with Session(patchmon.engine) as db:
            return feeds.claim(db, "matching", "fixture-matcher") is not None

    with ThreadPoolExecutor(max_workers=1) as pool, Session(patchmon.engine) as db:
        hosts.delete_host(db, old_id, OLD)
        claimed = pool.submit(claim)
        time.sleep(0.5)
        assert not claimed.done()
        db.commit()
        assert claimed.result(20)


# ---------------------------------------------------------------- vulnerability results

OPENSSH = {"openssh-server": ("1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.5"), "linux-image-6.8.0-45-generic": "6.8.0-45.45"}


def _figures(kaya):  # noqa: F811
    kaya.db.expire_all()
    return {"summary": views.local_summary(kaya.db), "hosts": [item["name"] for item in views.most_affected_hosts(kaya.db)],
            "coverage": views.coverage_summary(kaya.db)["hosts"], "kernels": views.outdated_kernels(kaya.db)["total"]}


def test_retired_results_leave_every_figure_and_return_unchanged(kaya):  # noqa: F811
    kaya.host("hal-old", OPENSSH)
    kaya.host("hal-new", {"bash": "5.2.21-2ubuntu4"})
    kaya.everything()
    before, found = _figures(kaya), kaya.findings("hal-old")
    affected = [cve for cve, (state, _) in found.items() if state == "confirmed"]
    assert affected and before["hosts"] == ["hal-old"] and before["coverage"] == 2
    old = kaya.db.query(Host).filter_by(provider_host_id="hal-old").one()
    hosts.retire_host(kaya.db, old.id, "hal-old")
    kaya.db.commit()
    after = _figures(kaya)
    assert after["summary"]["affected"] == after["summary"]["affected_hosts"] == 0 and after["hosts"] == [] and after["coverage"] == 1
    assert kaya.cve(affected[0]).affected_hosts == 0
    assert "hal-old" not in [item["host_name"] for item in views.cve_detail(kaya.db, kaya.cve(affected[0]))["hosts"]]
    assert kaya.findings("hal-old") == found and views.host_affected_count(kaya.db, old.id) == len(affected)
    kaya.run("matching")  # a later check keeps both the results and the figures
    assert kaya.findings("hal-old") == found and _figures(kaya) == after
    hosts.reinstate_host(kaya.db, old.id, "hal-old")
    kaya.db.commit()
    assert _figures(kaya) == before


def test_deleting_keeps_package_versions_that_other_hosts_share(kaya):  # noqa: F811
    kaya.host("hal-old", OPENSSH)
    kaya.host("hal-new", OPENSSH)
    kaya.everything()
    kept = kaya.findings("hal-new")
    old = kaya.db.query(Host).filter_by(provider_host_id="hal-old").one()
    old_id = old.id
    hosts.retire_host(kaya.db, old_id, "hal-old")
    kaya.db.commit()
    job = feeds.claim(kaya.db, "matching", "fixture-matcher")
    with pytest.raises(hosts.ResultsUpdating):
        hosts.delete_host(kaya.db, old_id, "hal-old")
    kaya.db.rollback()
    job.release()
    _, _, removed = hosts.delete_host(kaya.db, old_id, "hal-old")
    kaya.db.commit()
    assert removed["findings"] == len(kept) > 0
    assert kaya.findings() == kept and kaya.db.query(SecurityInventorySubject).one().external_id == "hal-new"
    assert kaya.db.query(SecurityPackage).count() == kaya.db.query(SecuritySubjectPackage).count() == 2
    assert kaya.db.query(SecurityFinding).count() == len(kept)
    assert _figures(kaya)["summary"]["affected_hosts"] == 1
    kaya.everything()
    assert kaya.findings() == kept


def test_removed_intelligence_data_isnt_rebuilt_by_retiring(kaya):  # noqa: F811
    from app.services.vulnerability.cleanup import intelligence_has_data, remove_downloaded_data

    old_id = kaya.host("hal-old", OPENSSH).id
    kaya.everything()
    get_or_create_configuration(kaya.db).intelligence_enabled = False
    remove_downloaded_data(kaya.db)
    kaya.db.commit()
    hosts.retire_host(kaya.db, old_id, "hal-old")
    kaya.db.commit()
    assert not intelligence_has_data(kaya.db)


# ---------------------------------------------------------------- pages and access

@pytest.fixture()
def web(patchmon, monkeypatch):
    app = FastAPI()
    for module in (routes, security_centre_hosts, vulnerabilities):
        app.include_router(module.router)
    for name in ("static", "manifest"):
        app.add_api_route(f"/{name}/{{path:path}}" if name == "static" else "/manifest", lambda: {}, name=name)
    app.add_exception_handler(PermissionError, lambda request, exc: PlainTextResponse("Forbidden", status_code=403))

    @app.middleware("http")
    async def test_session(request, call_next):
        request.scope["session"] = {"csrf_token": "fixture-csrf"}
        return await call_next(request)

    app.dependency_overrides[routes.get_db] = lambda: patchmon.db

    def sign_in(role, *, permitted=True):
        user = User(email=f"{role}-{permitted}@example.invalid", role=role, is_active=True)
        patchmon.db.add(user)
        patchmon.db.flush()
        if permitted:
            patchmon.db.add(UserModulePermission(user_id=user.id, module_key="security_centre", allowed=True))
        patchmon.db.commit()
        monkeypatch.setattr(auth, "current_user", lambda *_: user)

    with TestClient(app, follow_redirects=False) as client:
        client.sign_in, client.patchmon = sign_in, patchmon
        yield client


def _post(client, path, key, **data):
    return client.post(path, data={"csrf_token": "fixture-csrf", "provider_host_id": key, **data})


def _listed(client, **params):
    page = client.get("/security-centre/patch-compliance", params=params)
    assert page.status_code == 200
    return re.findall(r'<a class="sc-host-link[^"]*" href="/security-centre/hosts/(\d+)">', page.text), page.text


def test_retire_reinstate_and_delete_in_the_pages(web):
    web.sign_in("admin")
    old, new = web.patchmon.host(OLD).id, web.patchmon.host(NEW).id
    listed, page = _listed(web)
    assert set(listed) == {str(old), str(new)} and "Retired hosts" not in page and f"/hosts/{old}/retire" in page
    done = _post(web, f"/security-centre/hosts/{old}/retire", OLD)
    assert done.status_code == 303 and "data-host-result" in web.get(done.headers["location"]).text
    listed, page = _listed(web)
    assert listed == [str(new)] and "1 host" in page and "view=retired" in page
    listed, page = _listed(web, view="retired")
    assert listed == [str(old)] and f"/hosts/{old}/reinstate" in page and "Reporting again" not in page
    overview = web.get("/security-centre").text
    assert "Every host" not in overview and f"/security-centre/hosts/{old}" not in overview

    confirm = web.get(f"/security-centre/hosts/{old}/delete").text
    assert "1 import<" in confirm and "2 stored package records" in confirm and NEW in confirm and "won't be changed" in confirm
    refused = _post(web, f"/security-centre/hosts/{old}/delete", OLD)
    assert refused.status_code == 409 and 'role="alert"' in refused.text and web.patchmon.host(OLD) is not None
    web.patchmon.checked_in[OLD] = datetime.utcnow() + timedelta(minutes=1)
    web.patchmon.sync()
    for path in ("/security-centre", "/security-centre/patch-compliance"):
        assert "data-reporting-again" in web.get(path).text
    assert "Reporting again" in _listed(web, view="retired")[1]

    assert _post(web, f"/security-centre/hosts/{old}/delete", OLD, confirm="delete").headers["location"].endswith("done=deleted")
    listed, page = _listed(web, view="retired")
    assert listed == [] and "Deleted hosts" in page and "Allow import" in page
    record = web.patchmon.db.query(DeletedHost).one()
    assert _post(web, f"/security-centre/deleted-hosts/{record.id}/allow", OLD).status_code == 303
    actions = [row.action for row in web.patchmon.db.query(AuditLog).order_by(AuditLog.id) if row.action.startswith("security_centre_") and "host" in row.action]
    assert actions == ["security_centre_host_retired", "security_centre_host_reporting_again", "security_centre_host_deleted", "security_centre_deleted_host_allowed"]


def test_retired_hosts_are_searched_sorted_and_exported_apart(web):
    web.sign_in("admin")
    old = web.patchmon.host(OLD).id
    _post(web, f"/security-centre/hosts/{old}/retire", OLD)
    assert _listed(web, view="retired", q="192.0.2.77", sort="name", patch="ok")[0] == [str(old)]
    assert _listed(web, view="retired", q="nothing")[0] == []
    assert _listed(web, view="<script>")[0] == [str(web.patchmon.host(NEW).id)]
    export = "/security-centre/patch-compliance/export"
    assert web.get(export).text.count("hal-example") == 2 and ",Retired," not in web.get(export).text
    assert ",Retired," in web.get(export, params={"view": "retired"}).text


def test_every_host_retired_is_explained(web):
    web.sign_in("admin")
    for key in (OLD, NEW):
        _post(web, f"/security-centre/hosts/{web.patchmon.host(key).id}/retire", key)
    page = _listed(web)[1]
    assert "No active hosts" in page and "Waiting for the first import" not in page
    assert web.get("/security-centre").status_code == 200


def test_a_stale_page_or_reused_number_changes_nothing(web):
    web.sign_in("admin")
    old, new = web.patchmon.host(OLD).id, web.patchmon.host(NEW).id
    for path, key in ((f"/security-centre/hosts/{new}/retire", OLD), (f"/security-centre/hosts/{old}/reinstate", OLD),
                      ("/security-centre/hosts/999/retire", OLD), (f"/security-centre/hosts/{old}/delete", OLD)):
        assert _post(web, path, key, confirm="delete").headers["location"].endswith("done=changed")
    assert web.get(f"/security-centre/hosts/{old}/delete").status_code == 303
    assert web.patchmon.host(OLD).retired_at is None and web.patchmon.host(NEW).retired_at is None


def test_retiring_and_reinstating_only_ever_return_to_the_hosts_own_page(web):
    """The address comes from the stored record. Nothing in the request can choose it."""
    web.sign_in("admin")
    old = web.patchmon.host(OLD).id
    hostile = {"next": "https://attacker.example.invalid/", "return_to": "//attacker.example.invalid", "done": "x"}
    for action, done in (("retire", "retired"), ("reinstate", "reinstated")):
        answer = web.post(f"/security-centre/hosts/{old}/{action}", params=hostile, headers={"referer": hostile["next"]},
                          data={"csrf_token": "fixture-csrf", "provider_host_id": OLD, **hostile})
        assert (answer.status_code, answer.headers["location"]) == (303, f"/security-centre/hosts/{old}?done={done}")
        for number in ("attacker.example.invalid", "%2F%2Fattacker.example.invalid", "//attacker.example.invalid", "\\\\attacker", f"{old}%0d%0aLocation:x"):
            refused = _post(web, f"/security-centre/hosts/{number}/{action}", OLD)
            assert refused.status_code in (404, 422) and "location" not in refused.headers, number
        changed = _post(web, f"/security-centre/hosts/{old}/{action}", "https://attacker.example.invalid/")
        assert changed.headers["location"] == f"{security_centre_hosts.RETIRED}&done=changed"


@pytest.mark.parametrize(("role", "permitted"), [("viewer", True), ("editor", True), ("admin", False)])
def test_only_administrators_with_the_module_can_act(web, role, permitted):
    web.patchmon.change(hosts.retire_host, OLD)
    old, new = web.patchmon.host(OLD).id, web.patchmon.host(NEW).id
    web.sign_in(role, permitted=permitted)
    for path, key in ((f"/security-centre/hosts/{new}/retire", NEW), (f"/security-centre/hosts/{old}/reinstate", OLD),
                      (f"/security-centre/hosts/{old}/delete", OLD), ("/security-centre/deleted-hosts/1/allow", OLD)):
        assert _post(web, path, key, confirm="delete").status_code == 403
    assert web.get(f"/security-centre/hosts/{old}/delete").status_code == 403
    assert web.patchmon.host(OLD).retired_at is not None and web.patchmon.host(NEW).retired_at is None
    if permitted:
        listed, page = _listed(web, view="retired")
        assert listed == [str(old)] and "data-menu" not in page
        assert "data-menu" not in web.get(f"/security-centre/hosts/{old}").text


def test_every_action_needs_a_csrf_token(web):
    web.sign_in("admin")
    old = web.patchmon.host(OLD).id
    for path in (f"/security-centre/hosts/{old}/retire", f"/security-centre/hosts/{old}/reinstate", f"/security-centre/hosts/{old}/delete",
                 "/security-centre/deleted-hosts/1/allow"):
        assert web.post(path, data={"provider_host_id": OLD, "confirm": "delete", "csrf_token": "wrong"}).status_code in (400, 403)
        assert web.post(path, data={"provider_host_id": OLD, "confirm": "delete"}).status_code == 422
    assert web.patchmon.host(OLD).retired_at is None


def test_nothing_changes_when_the_audit_entry_cannot_be_saved(web, monkeypatch):
    web.sign_in("admin")
    old = web.patchmon.host(OLD).id

    def fail(db, *args, **kwargs):
        db.rollback()

    monkeypatch.setattr(security_centre_hosts, "write_audit", fail)
    assert _post(web, f"/security-centre/hosts/{old}/retire", OLD).status_code == 500
    assert web.patchmon.host(OLD).retired_at is None


def test_removing_the_integration_removes_its_retired_and_deleted_hosts(patchmon):
    patchmon.change(hosts.retire_host, OLD)
    patchmon.change(hosts.delete_host, OLD)
    patchmon.change(hosts.retire_host, NEW)
    patchmon.db.delete(patchmon.db.get(SecurityCentreSource, patchmon.source_id))
    patchmon.db.commit()
    assert patchmon.db.query(DeletedHost).count() == patchmon.db.query(Host).count() == patchmon.db.query(Snapshot).count() == 0
