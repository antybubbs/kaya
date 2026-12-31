"""KAYA-RDP-001: remote session tokens must not reach any server log."""

import asyncio
import io
import logging
from urllib.parse import quote

import pytest
import uvicorn
import websockets
from cryptography.fernet import Fernet
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route, WebSocketRoute

from app.core.logging import install_log_redaction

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


def test_kaya_installs_the_redaction():
    import app.main  # noqa: F401

    assert getattr(logging.getLogRecordFactory(), "redacts_credentials", False)
