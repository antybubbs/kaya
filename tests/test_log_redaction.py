"""KAYA-RDP-001 and related: tokens in addresses must not reach any server log."""

import asyncio
import io
import logging
import subprocess
import sys
from types import SimpleNamespace
from urllib.parse import quote

import pytest
import uvicorn
import websockets
from cryptography.fernet import Fernet
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route, WebSocketRoute

from app.core.logging import install_log_redaction, redact

LINK_TOKEN = "synthetic_-" + "a1B2" * 8 + "Z"  # the shape of secrets.token_urlsafe(32)
SEND_TOKEN = "synthetic_-" + "a1B2" * 13 + "Z"  # the shape of secrets.token_urlsafe(48)
WALLBOARD = "/monitoring/ip-wan-monitor/wallboard/shared/"
TOKEN = Fernet(Fernet.generate_key()).encrypt(b'{"username":"synthetic","password":"fake"}').decode()


@pytest.fixture
def log():
    """Everything written by any logger, down to DEBUG, in Kaya's process."""
    original = logging.getLogRecordFactory()
    install_log_redaction()
    install_log_redaction()  # installing it again must not stack
    output = io.StringIO()
    handler = logging.StreamHandler(output)
    names = ("", "uvicorn", "uvicorn.error", "uvicorn.access", "websockets")
    saved = [(logger := logging.getLogger(name), logger.level, logger.propagate) for name in names]
    for logger, _level, _propagate in saved:
        logger.setLevel(logging.DEBUG)
        logger.propagate = True
    logging.getLogger().addHandler(handler)
    yield output
    logging.getLogger().removeHandler(handler)
    for logger, level, propagate in saved:
        logger.setLevel(level)
        logger.propagate = propagate
    logging.setLogRecordFactory(original)


async def accept(websocket):
    await websocket.accept()
    await websocket.close()


async def reject(websocket):
    await websocket.close(code=1008)


async def crash(websocket):
    raise RuntimeError(f"ws://127.0.0.1:30008/?token={quote(websocket.query_params['token'])}")


async def page(request):
    return PlainTextResponse("ok")


async def visit(path):
    """Open an address on a real Uvicorn server, as a browser or proxy would."""
    app = Starlette(
        routes=[
            WebSocketRoute("/remote-manager/1/{protocol}/ws", accept),
            WebSocketRoute("/remote-manager/2/{protocol}/ws", reject),
            WebSocketRoute("/remote-manager/3/{protocol}/ws", crash),
            Route("/remote-manager/1/{protocol}/ws", page),
            Route("/{path:path}", page, methods=["GET", "POST"]),
        ]
    )
    server = uvicorn.Server(uvicorn.Config(app, port=0, log_config=None))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        if path.startswith("http"):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(f"GET {path[4:]} HTTP/1.1\r\nHost: kaya\r\nConnection: close\r\n\r\n".encode())
            await reader.read()
            writer.close()
        else:
            try:
                async with websockets.connect(f"ws://127.0.0.1:{port}{path}") as client:
                    await client.wait_closed()
            except websockets.InvalidStatus:
                pass
    finally:
        server.should_exit = True
        await task


@pytest.mark.parametrize("protocol", ["rdp", "vnc"])
@pytest.mark.parametrize(
    ("prefix", "host", "expected"),
    [
        ("", 1, '/ws?[redacted]" [accepted]'),
        ("", 2, '/ws?[redacted]" 403'),
        ("", 3, "RuntimeError: ws://127.0.0.1:30008/?token=[redacted]"),
        ("http", 1, '/ws?[redacted] HTTP/1.1" 200'),
    ],
    ids=["accepted", "rejected", "exception", "http"],
)
def test_uvicorn_never_logs_a_session_token(log, protocol, prefix, host, expected):
    asyncio.run(visit(f"{prefix}/remote-manager/{host}/{protocol}/ws?token={quote(TOKEN)}&width=1024"))
    text = log.getvalue()
    assert TOKEN[:20] not in text
    assert expected in text
    assert f"/remote-manager/{host}/{protocol}/ws" in text  # still useful for support


@pytest.mark.parametrize("prefix", ["http", ""], ids=["http", "websocket"])
@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (f"/reset-password?token={LINK_TOKEN}", "/reset-password?[redacted]"),
        (f"/reset-password/?token={LINK_TOKEN}&utm=1", "/reset-password/?[redacted]"),
        (f"/kaya/reset-password?a=1&token={LINK_TOKEN}", "/kaya/reset-password?[redacted]"),
        (f"/auth/oidc/link/invitation?token={LINK_TOKEN}", "/auth/oidc/link/invitation?[redacted]"),
        (f"/auth/oidc/callback?code={LINK_TOKEN}&state={LINK_TOKEN}", "/auth/oidc/callback?[redacted]"),
        (f"{WALLBOARD}{LINK_TOKEN}", f"{WALLBOARD}[redacted]"),
        (f"{WALLBOARD}{LINK_TOKEN}/data?after=7", f"{WALLBOARD}[redacted]/data?after=7"),
        (f"/{SEND_TOKEN}", "/[redacted]"),
        (f"/{SEND_TOKEN}/unlock", "/[redacted]/unlock"),
    ],
)
def test_uvicorn_never_logs_a_link_token(log, prefix, path, expected):
    asyncio.run(visit(f"{prefix}{path}"))
    text = log.getvalue()
    assert LINK_TOKEN[:20] not in text
    assert SEND_TOKEN[:20] not in text
    assert f"{expected} HTTP/1.1" in text if prefix else f'"WebSocket {expected}" 403' in text


@pytest.mark.parametrize(
    "text",
    [
        "/reset-password",
        "/networking/dns-manager?tab=clients&q=reset-password",
        "/monitoring/ip-wan-monitor/wallboard/preferences",
        f"/var/lib/docker/overlay2/{'0a' * 32}/merged",  # 64 characters, but not a link
        f"sha256:{'0a' * 32}",
        f"/{'a' * 63}",
    ],
)
def test_addresses_without_a_token_are_unchanged(text):
    assert redact(text) == text


@pytest.mark.parametrize(
    "write",
    [
        lambda logger: logger.warning("failed for %s", f"ws://bridge/?token={quote(TOKEN)}"),
        lambda logger: logger.warning("failed for %(url)s", {"url": f"ws://bridge/?token={TOKEN}"}),
        lambda logger: logger.warning(f"failed for {TOKEN} on %s", "host"),
        lambda logger: logger.warning(f"failed for ws://bridge/?token={TOKEN}"),
        lambda logger: logger.error("failed: %s", ValueError(TOKEN)),
        lambda logger: logger.error(ValueError(TOKEN)),
    ],
)
def test_kaya_and_library_loggers_never_log_a_session_token(log, write):
    for name in ("app.routers.remote_manager", "websockets.client", "asyncio"):
        write(logging.getLogger(name))
    assert TOKEN[:20] not in log.getvalue()
    assert log.getvalue().count("[redacted]") == 3


def test_chained_exceptions_are_redacted(log):
    try:
        try:
            raise ValueError(TOKEN)
        except ValueError as error:
            raise RuntimeError("bridge failed") from error
    except RuntimeError:
        logging.getLogger("app").exception("Tunnel failed")
    text = log.getvalue()
    assert TOKEN[:20] not in text
    assert "RuntimeError: bridge failed" in text
    assert "ValueError: [redacted]" in text


def test_ordinary_messages_are_unchanged(log):
    logger = logging.getLogger("app")
    logger.info("host=%s port=%d ms=%.1f path=%s", "192.0.2.4", 3389, 1.25, "/remote-manager/4/panel?view=1")
    logger.info("100% done")
    assert log.getvalue() == "host=192.0.2.4 port=3389 ms=1.2 path=/remote-manager/4/panel?view=1\n100% done\n"


@pytest.mark.parametrize("module", ["app.main", "app.security_gateway"])
def test_kaya_and_the_secure_send_gateway_install_the_redaction(module):
    code = f"import logging, {module}; assert logging.getLogRecordFactory().redacts_credentials"
    subprocess.run([sys.executable, "-c", code], check=True, timeout=120)


@pytest.mark.parametrize("token_path", [f"{WALLBOARD}{LINK_TOKEN}/data", f"/{SEND_TOKEN}"])
def test_the_audit_log_never_contains_a_link_token(monkeypatch, token_path):
    import app.main as main

    details, written = [], []
    monkeypatch.setattr(main, "SessionLocal", lambda: SimpleNamespace(close=lambda: None, get=lambda *_: None))

    def write_audit(*args, **kwargs):
        details.append(kwargs["detail"])
        written.append(repr((args[1:], kwargs)))

    monkeypatch.setattr(main, "write_audit", write_audit)
    request = Request({"type": "http", "method": "GET", "path": token_path, "query_string": b"", "headers": []})

    async def missing(_request):
        return PlainTextResponse("missing", status_code=404)

    async def fail(_request):
        raise RuntimeError("synthetic")

    asyncio.run(main.audit_requests(request, missing))
    with pytest.raises(RuntimeError):
        asyncio.run(main.audit_requests(request, fail))
    expected = redact(token_path)
    assert "[redacted]" in expected
    assert details == [f"GET {expected} returned 404", f"GET {expected} raised RuntimeError"]
    assert LINK_TOKEN[:20] not in str(written)
    assert SEND_TOKEN[:20] not in str(written)


def test_performance_diagnostics_never_keep_a_link_token():
    from app.core.performance import _safe_route

    request = Request({"type": "http", "path": f"/{SEND_TOKEN}", "query_string": b"", "headers": [(b"host", b"kaya")]})
    assert _safe_route(request) == "/[redacted]"
