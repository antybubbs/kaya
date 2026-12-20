import inspect
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.models import SecurityCentrePatchMonHost, SecurityCentrePatchMonPackage, SecurityCentreSource
from app.core.security import encrypt_secret
from app.services.patchmon import (
    PatchMonClient,
    PatchMonError,
    encode_patchmon_credentials,
    sync_patchmon_source,
    validate_patchmon_endpoint,
)
from app.services.security_centre import get_or_create_configuration, save_source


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
    with pytest.raises(PatchMonError, match="explicit approved"):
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
        status_code = 302
        headers = {"location": "https://elsewhere.example.invalid"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_bytes(self):
            return iter(())

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def stream(self, *args, **kwargs):
            return Response()

    client = object.__new__(PatchMonClient)
    client.base_url = "https://patchmon.example.invalid"
    client.auth = None
    client.verify = True
    monkeypatch.setattr("app.services.patchmon.httpx.Client", lambda *args, **kwargs: Client())
    with pytest.raises(PatchMonError, match="HTTP 302"):
        client._get_json("/api/v1/api/hosts")


def test_patchmon_rejects_oversized_provider_response(monkeypatch):
    class Response:
        status_code = 200
        headers = {"content-length": str(5 * 1024 * 1024)}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_bytes(self):
            return iter(())

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def stream(self, *args, **kwargs):
            return Response()

    client = object.__new__(PatchMonClient)
    client.base_url = "https://patchmon.example.invalid"
    client.auth = None
    client.verify = True
    monkeypatch.setattr("app.services.patchmon.httpx.Client", lambda *args, **kwargs: Client())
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
            return {"hosts": [{"id": "host-1", "hostname": "server-1", "os_type": "Ubuntu", "os_version": "24.04", "last_update": "2026-12-20T10:00:00Z", "stats": {"outdated_packages": 1, "security_updates": 1}}]}
        return {"packages": [{"name": "openssl", "installed_version": "1", "available_version": "2", "security_update": True}]}

    monkeypatch.setattr(PatchMonClient, "_get_json", fake_get_json)
    first = sync_patchmon_source(db, source.id, "test-worker")
    assert first["status"] == "complete"
    assert db.query(SecurityCentrePatchMonHost).filter_by(provider_host_id="host-1").count() == 1
    assert db.query(SecurityCentrePatchMonPackage).count() == 1
    second = sync_patchmon_source(db, source.id, "test-worker-2")
    assert second["status"] == "complete"
    assert db.query(SecurityCentrePatchMonHost).filter_by(provider_host_id="host-1").count() == 1
    assert db.query(SecurityCentrePatchMonPackage).count() == 2
    assert db.get(SecurityCentreSource, source.id).last_success_at is not None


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
        provider_host_id="host-stale",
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
