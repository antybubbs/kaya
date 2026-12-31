"""One PatchMon request has a total time limit, checked against a real local TLS server."""
from datetime import datetime, timedelta, timezone
import json
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

from app.services import patchmon

HOST = "patchmon.example.invalid"


@pytest.fixture()
def tls(tmp_path):
    """Server and client contexts for a throwaway self-signed certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    path = tmp_path / "fixture.pem"
    path.write_bytes(pem + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(path)
    return server, ssl.create_default_context(cadata=pem.decode())


def _client(monkeypatch, tls, behaviour):
    listener = socket.create_server(("127.0.0.1", 0))
    done = threading.Event()

    def serve():
        connection, _ = listener.accept()
        with connection:
            try:
                behaviour(connection, tls[0], done)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    original = patchmon._PinnedHTTPSConnection

    class Local(original):
        def __init__(self, *args):
            super().__init__(*args)
            self.port = listener.getsockname()[1]

    monkeypatch.setattr(patchmon, "_PinnedHTTPSConnection", Local)
    monkeypatch.setattr(patchmon, "_resolved_addresses", lambda _host: ("127.0.0.1",))
    monkeypatch.setattr(patchmon, "_validate_addresses", lambda *_: None)
    client = object.__new__(patchmon.PatchMonClient)
    client.hostname, client.network_scope, client.approved_addresses = HOST, [], ("127.0.0.1",)
    client.authorization, client.verify = "Basic fixture", tls[1]
    return client, listener, done


def _respond(connection, context, body, *, chunk, pause, done):
    with context.wrap_socket(connection, server_side=True) as secure:
        secure.recv(4096)
        secure.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
        for start in range(0, len(body), chunk):
            secure.sendall(body[start:start + chunk])
            if pause and done.wait(pause):
                return


def test_a_normal_response_still_works_over_verified_tls(monkeypatch, tls):
    body = json.dumps({"hosts": []}).encode()
    client, listener, _ = _client(monkeypatch, tls, lambda c, s, done: _respond(c, s, body, chunk=999, pause=0, done=done))
    with listener:
        assert client._get_json("/api/v1/api/hosts") == {"hosts": []}


def test_an_untrusted_certificate_is_still_refused(monkeypatch, tls):
    client, listener, _ = _client(monkeypatch, tls, lambda c, s, done: _respond(c, s, b"{}", chunk=9, pause=0, done=done))
    client.verify = ssl.create_default_context()
    with listener, pytest.raises(patchmon.PatchMonError, match="could not be verified") as error:
        client._get_json("/api/v1/api/hosts")
    assert error.value.code == "certificate_error"


@pytest.mark.parametrize("stall", ["trickled_body", "silent_handshake"])
def test_a_slow_server_cannot_outlast_the_request_limit(monkeypatch, tls, stall):
    def behaviour(connection, context, done):
        if stall == "silent_handshake":
            done.wait(6)
        else:
            _respond(connection, context, b" " * 60, chunk=1, pause=0.1, done=done)

    client, listener, done = _client(monkeypatch, tls, behaviour)
    # The trickled reads each arrive in time, so only the total limit can stop them. Linux also ends a
    # silent read at that limit; Windows can wait for the read's own timeout.
    monkeypatch.setattr(patchmon, "REQUEST_TIMEOUT_SECONDS", 2)
    monkeypatch.setattr(patchmon, "REQUEST_LIMIT_SECONDS", 1, raising=False)
    started = time.monotonic()
    with listener, pytest.raises(patchmon.PatchMonError, match="request failed"):
        client._get_json("/api/v1/api/hosts")
    elapsed = time.monotonic() - started
    done.set()
    assert elapsed < 3.5


def test_request_limit_is_well_inside_the_lease():
    slowest = patchmon.REQUEST_LIMIT_SECONDS + patchmon.REQUEST_TIMEOUT_SECONDS
    assert slowest + patchmon.LEASE_RENEW_SECONDS <= patchmon.LEASE_SECONDS * 0.6
