from datetime import datetime, timedelta
import inspect
import json

from types import SimpleNamespace
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.models import SecurityCentrePatchMonHost, SecurityCentrePatchMonHostImport, SecurityCentrePatchMonPackage, SecurityCentreSource
from app.core.security import encrypt_secret
from app.services.patchmon import (
    PatchMonClient,
    PatchMonError,
    encode_patchmon_credentials,
    sync_patchmon_source,
    validate_patchmon_endpoint,
)
from app.services.security_centre import get_or_create_configuration, save_source, set_source_enabled


@pytest.fixture()
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session

def _source(db):
    source = save_source(
        db,
        provider_key="patchmon",
        display_name="Synthetic PatchMon",
        source_key="patchmon_synthetic",
        enabled=True,
        credentials=json.dumps({"api_key": "patchmon_ae_fake", "api_secret": "synthetic-secret"}),
        endpoint_url="https://patchmon.example.invalid",
        network_scope="[]",
    )
    source.encrypted_credentials = encode_patchmon_credentials("patchmon_ae_fake", "synthetic-secret")
    source.validation_state = "validated"
    source.validation_method = "production_provider"
    set_source_enabled(db, source.id, True)
    config = get_or_create_configuration(db)
    config.lifecycle_state = "active"
    db.commit()
    return source


def test_patchmon_endpoint_requires_https_and_explicit_private_scope(monkeypatch):
    with pytest.raises(PatchMonError):
        validate_patchmon_endpoint("http://patchmon.example.invalid")
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("192.168.50.10", 443))],
    )
    with pytest.raises(PatchMonError, match="approved"):
        validate_patchmon_endpoint("https://patchmon.example.invalid")
    assert validate_patchmon_endpoint("https://patchmon.example.invalid", "192.168.50.0/24")


def test_patchmon_endpoint_rejects_mixed_dns_resolution(monkeypatch):
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (None, None, None, None, ("93.184.216.34", 443)),
            (None, None, None, None, ("10.0.0.8", 443)),
        ],
    )
    with pytest.raises(PatchMonError, match="explicit approved"):
        validate_patchmon_endpoint("https://patchmon.example.invalid")


def test_patchmon_requires_explicit_scope_for_shared_address_space(monkeypatch):
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("100.64.0.10", 443))],
    )
    with pytest.raises(PatchMonError, match="approved network scope"):
        validate_patchmon_endpoint("https://patchmon.example.invalid")
    assert validate_patchmon_endpoint("https://patchmon.example.invalid", "100.64.0.0/24")


def test_patchmon_rejects_invalid_private_ca_and_redirects(monkeypatch, db):
    source = _source(db)
    source.encrypted_ca_bundle = encrypt_secret("not-a-certificate")
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))],
    )
    with pytest.raises(PatchMonError, match="certificate configuration is invalid"):
        PatchMonClient(source)

    class Response:
        status = 302
        _headers = {"location": "https://elsewhere.example.invalid"}

        def getheader(self, name):
            return self._headers.get(name)

        def read(self, _limit):
            return b""

    class Connection:
        def __init__(self, *_args, **_kwargs):
            pass

        def request(self, *_args, **_kwargs):
            pass

        def getresponse(self):
            return Response()

        def close(self):
            pass

        def expire(self):
            pass

    client = object.__new__(PatchMonClient)
    client.hostname = "patchmon.example.invalid"
    client.approved_addresses = ("93.184.216.34",)
    client.network_scope = []
    client.authorization = "Basic synthetic"
    client.verify = True
    monkeypatch.setattr("app.services.patchmon._PinnedHTTPSConnection", Connection)
    with pytest.raises(PatchMonError, match="HTTP 302"):
        client._get_json("/api/v1/api/hosts")


def test_patchmon_rejects_oversized_provider_response(monkeypatch):
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))],
    )
    class Response:
        status = 200

        def getheader(self, name):
            return str(5 * 1024 * 1024) if name == "content-length" else None

        def read(self, _limit):
            return b""

    class Connection:
        def __init__(self, *_args, **_kwargs):
            pass

        def request(self, *_args, **_kwargs):
            pass

        def getresponse(self):
            return Response()

        def close(self):
            pass

        def expire(self):
            pass

    client = object.__new__(PatchMonClient)
    client.hostname = "patchmon.example.invalid"
    client.approved_addresses = ("93.184.216.34",)
    client.network_scope = []
    client.authorization = "Basic synthetic"
    client.verify = True
    monkeypatch.setattr("app.services.patchmon._PinnedHTTPSConnection", Connection)
    with pytest.raises(PatchMonError, match="exceeded"):
        client._get_json("/api/v1/api/hosts")


def test_patchmon_credentials_are_encrypted_and_contract_is_read_only():
    ciphertext = encode_patchmon_credentials("patchmon_ae_fake", "synthetic-secret")
    assert "synthetic-secret" not in ciphertext
    assert "DELETE" not in inspect.getsource(PatchMonClient)


def test_patchmon_sync_is_idempotent_and_persists_bounded_evidence(db, monkeypatch):
    source = _source(db)
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))],
    )

    def fake_get_json(self, path, params=None):
        if path.endswith("/hosts"):
            return {"hosts": [{"id": "550e8400-e29b-41d4-a716-446655440000", "hostname": "server-1", "friendly_name": "Server 1", "os_type": "Ubuntu", "os_version": "24.04", "last_update": "2026-12-20T10:00:00Z", "effective_status": "active", "reporting_state": "reporting", "update_state": "updates_pending", "needs_reboot": False, "updates_count": 1, "security_updates_count": 1, "total_packages": 2}]}
        return {"packages": [{"name": "openssl", "current_version": "1", "available_version": "2", "needs_update": True, "is_security_update": True, "last_checked": "2026-12-20T10:00:00Z"}]}

    monkeypatch.setattr(PatchMonClient, "_get_json", fake_get_json)
    first = sync_patchmon_source(db, source.id, "test-worker")
    assert first["status"] == "complete"
    assert db.query(SecurityCentrePatchMonHost).filter_by(provider_host_id="550e8400-e29b-41d4-a716-446655440000").count() == 1
    assert db.query(SecurityCentrePatchMonPackage).count() == 1
    second = sync_patchmon_source(db, source.id, "test-worker-2")
    assert second["status"] == "complete"
    assert db.query(SecurityCentrePatchMonHost).filter_by(provider_host_id="550e8400-e29b-41d4-a716-446655440000").count() == 1
    # The package list didn't change, so the second import refers to the first one's rows instead of copying them.
    assert db.query(SecurityCentrePatchMonPackage).count() == 1
    assert db.query(SecurityCentrePatchMonHostImport).count() == 2
    assert db.get(SecurityCentreSource, source.id).last_success_at is not None


def test_patchmon_uses_provider_update_semantics_and_keeps_unknown_counts(db, monkeypatch):
    source = _source(db)
    monkeypatch.setattr(
        "app.services.patchmon.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))],
    )

    def fake_get_json(self, path, params=None):
        if path.endswith("/hosts"):
            return {"hosts": [{"id": "550e8400-e29b-41d4-a716-446655440001", "hostname": "accuracy-1", "friendly_name": "Accuracy 1", "effective_status": "active", "reporting_state": "reporting", "update_state": "security_required", "needs_reboot": True, "updates_count": 2, "security_updates_count": 1, "total_packages": 2}]}
        return {"packages": [
            {"name": "openssl", "current_version": "1", "available_version": "2", "needs_update": True, "is_security_update": True},
            {"name": "bash", "current_version": "1", "available_version": None, "needs_update": False, "is_security_update": False, "last_checked": "2026-12-20T10:00:00Z"},
        ]}

    monkeypatch.setattr(PatchMonClient, "_get_json", fake_get_json)
    result = sync_patchmon_source(db, source.id, "accuracy-worker")
    assert result["status"] == "complete"
    host = db.query(SecurityCentrePatchMonHost).filter_by(provider_host_id="550e8400-e29b-41d4-a716-446655440001").one()
    assert json.loads(host.stats_json)["update_state"] == "security_required"
    assert json.loads(host.stats_json)["updates_count"] == 2
    assert json.loads(host.stats_json)["needs_reboot"] is True
    snapshot = db.query(SecurityCentrePatchMonPackage).filter_by(host_id=host.id).first()
    assert json.loads(snapshot.evidence_json)["needs_update"] is True


def test_patchmon_rejects_malformed_or_incomplete_provider_rows(monkeypatch):
    client = object.__new__(PatchMonClient)
    monkeypatch.setattr(PatchMonClient, "_get_json", lambda self, path, params=None: {"hosts": [{"id": "not-a-uuid"}]})
    with pytest.raises(PatchMonError, match="invalid host identifier"):
        client.hosts()
    monkeypatch.setattr(PatchMonClient, "_get_json", lambda self, path, params=None: {"packages": [{"name": "openssl", "current_version": "1"}]})
    with pytest.raises(PatchMonError, match="incomplete package"):
        client.packages("550e8400-e29b-41d4-a716-446655440000")


def test_patchmon_rejects_dns_rebinding_between_validation_and_request(monkeypatch, db):
    source = _source(db)
    addresses = iter([
        [(None, None, None, None, ("93.184.216.34", 443))],
        [(None, None, None, None, ("93.184.216.34", 443))],
        [(None, None, None, None, ("93.184.216.35", 443))],
    ])
    monkeypatch.setattr("app.services.patchmon.socket.getaddrinfo", lambda *args, **kwargs: next(addresses))
    client = PatchMonClient(source)
    with pytest.raises(PatchMonError, match="DNS resolution changed"):
        client._get_json("/api/v1/api/hosts")


def test_disabled_module_and_source_do_not_start_network_sync(db, monkeypatch):
    source = _source(db)
    source.is_enabled = False
    get_or_create_configuration(db).lifecycle_state = "paused"
    monkeypatch.setattr(PatchMonClient, "hosts", lambda self: pytest.fail("network sync started"))
    assert sync_patchmon_source(db, source.id, "disabled-test") == {"status": "not_claimed"}


def test_failed_import_does_not_mark_existing_host_compliant(db, monkeypatch):
    source = _source(db)
    host = SecurityCentrePatchMonHost(
        source_id=source.id,
        provider_host_id="550e8400-e29b-41d4-a716-446655440002",
        effective_status="unknown",
        stats_json=json.dumps({"outdated_packages": 4}),
    )
    db.add(host)
    db.commit()
    previous_success = source.last_success_at
    monkeypatch.setattr(PatchMonClient, "hosts", lambda self: (_ for _ in ()).throw(PatchMonError("malformed provider data")))
    result = sync_patchmon_source(db, source.id, "failed-import")
    assert result["status"] == "failed"
    db.refresh(host)
    db.refresh(source)
    assert host.effective_status == "unknown"
    assert json.loads(host.stats_json)["outdated_packages"] == 4
    assert source.last_success_at == previous_success


def test_documented_grouped_host_and_package_envelopes(monkeypatch, db):
    source = _source(db)
    monkeypatch.setattr("app.services.patchmon._resolved_addresses", lambda _: ["93.184.216.34"])
    identity = {"id": "550e8400-e29b-41d4-a716-446655440000", "hostname": "web01.example.invalid",
                "friendly_name": "web-server-01"}
    groups = [{"id": "660e8400-e29b-41d4-a716-446655440001", "name": "Production"}]
    row = {**identity, "ip": "192.0.2.10", "host_groups": groups, "os_type": "Ubuntu",
           "os_version": "24.04 LTS", "last_update": "2026-02-12T10:30:00.000Z",
           "status": "active", "effective_status": "active", "reporting_state": "reporting",
           "update_state": "security_required", "needs_reboot": False,
           "updates_count": 15, "security_updates_count": 3, "total_packages": 342}
    hosts = {"hosts": [row], "total": 1}
    packages = {"host": identity, "packages": [
        {"id": "package-host-uuid", "name": "nginx", "category": "web", "description": "Web server",
         "current_version": "1.18.0", "available_version": "1.24.0", "needs_update": True,
         "is_security_update": False, "last_checked": "2026-02-12T10:30:00.000Z"},
        {"id": "package-host-uuid-2", "name": "openssl", "category": "security",
         "current_version": "3.0.2", "available_version": "3.0.3", "needs_update": True,
         "is_security_update": True, "last_checked": "2026-02-12T10:30:00.000Z"},
    ], "total": 2}

    def response(client, path, params=None):
        if path == "/api/v1/api/hosts":
            assert params == {"include": "stats"}
            return hosts
        assert path == f"/api/v1/api/hosts/{identity['id']}/packages"
        return packages

    monkeypatch.setattr(PatchMonClient, "_get_json", response)
    assert sync_patchmon_source(db, source.id, "grouped")["status"] == "complete"
    host = db.query(SecurityCentrePatchMonHost).one()
    assert json.loads(host.host_groups_json) == groups
    stats = json.loads(host.stats_json)
    assert (stats["updates_count"], stats["security_updates_count"], stats["needs_reboot"]) == (15, 3, False)
    assert db.query(SecurityCentrePatchMonPackage).filter_by(package_name="nginx").one().package_type == "web"
    client = PatchMonClient(source)
    for invalid in [["Production"], [{}], [{"id": "bad", "name": "Production"}],
                    [{**groups[0], "name": " "}], groups * 2]:
        row["host_groups"] = invalid
        with pytest.raises(PatchMonError):
            client.hosts()
    row["host_groups"] = groups
    hosts["total"] = 2
    with pytest.raises(PatchMonError):
        client.hosts()
    hosts["hosts"].append(row)
    with pytest.raises(PatchMonError):
        client.hosts()
    packages["host"] = {"id": groups[0]["id"]}
    with pytest.raises(PatchMonError):
        client.packages(identity["id"])


def test_freshness_and_partial_totals(db, monkeypatch):
    from app.routers import security_centre as routes
    from app.models.models import SecurityCentreSyncState

    viewer = SimpleNamespace(role="user")
    source = _source(db)
    config = get_or_create_configuration(db)
    config.sync_interval_seconds = 60
    now = datetime.utcnow()
    source.last_success_at = now
    host = SecurityCentrePatchMonHost(source_id=source.id, provider_host_id="550e8400-e29b-41d4-a716-446655440002",
                                     last_synced_at=now, effective_status="active", reporting_state="reporting",
                                     stats_json=json.dumps({"updates_count": 0}))
    db.add(host)
    db.flush()
    monkeypatch.setattr(routes, "csrf_context", lambda _: {})
    monkeypatch.setattr(routes.templates, "TemplateResponse", lambda req, name, context: context)
    view = routes.overview(None, db=db, user=viewer)
    assert view["summary"]["outstanding_updates"] == 0 and view["summary"]["security_updates"] is None
    assert view["summary"]["coverage"] == "incomplete"
    assert view["integrations"][0]["health"] == "healthy"
    for state in ["overdue", "stale", None]:
        host.reporting_state = state
        summary = routes.overview(None, db=db, user=viewer)["summary"]
        assert summary["coverage"] != "complete" and summary["is_last_known"]
    host.reporting_state = "reporting"
    source.last_success_at = host.last_synced_at = now - timedelta(seconds=121)
    view = routes.overview(None, db=db, user=viewer)
    assert view["integrations"][0]["health"] == "stale" and view["notice"]["kind"] == "stale_source"
    source.last_success_at = host.last_synced_at = now
    db.add(SecurityCentreSyncState(source_id=source.id, last_error_code="provider_failure"))
    db.flush()
    view = routes.overview(None, db=db, user=viewer)
    assert view["summary"]["coverage"] == "unavailable" and view["summary"]["is_last_known"]
    assert view["integrations"][0]["health"] == "degraded" and view["notice"]["kind"] == "failed"
