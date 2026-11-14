from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_core.models import SecurityConfig
from tornado.web import stream_request_body

from tornadoapi_guard import SecurityHandler, SecurityMiddleware

ATTACK = b"q=' OR 1=1 UNION SELECT password FROM users --"
SECURITY_HEADERS = ("x-content-type-options", "x-frame-options", "referrer-policy")

Serve = Callable[..., Awaitable[int]]


class Plain(SecurityHandler):
    async def get(self) -> None:
        self.write("ok")


@stream_request_body
class Upload(SecurityHandler):
    def data_received(self, chunk: bytes) -> None:
        pass

    async def post(self) -> None:
        self.write("done")


@pytest.fixture
async def serve() -> AsyncGenerator[Serve, None]:
    servers: list[tornado.httpserver.HTTPServer] = []

    async def start(**overrides: Any) -> int:
        settings: dict[str, Any] = {
            "enable_redis": False,
            "enable_rate_limiting": False,
            "enable_ip_banning": False,
            "ban_on_hostile_signals": False,
            "detection_max_body_inspect_bytes": 1024,
        }
        middleware = SecurityMiddleware(
            config=SecurityConfig(**{**settings, **overrides})
        )
        await middleware.initialize()
        app = tornado.web.Application(
            [(r"/plain", Plain), (r"/upload", Upload)],
            security_middleware=middleware,
        )
        sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
        server = tornado.httpserver.HTTPServer(app)
        server.add_sockets(sockets)
        servers.append(server)
        return int(sockets[0].getsockname()[1])

    yield start
    for server in servers:
        server.stop()


async def answer_headers(port: int, request: bytes) -> tuple[int, dict[str, str]]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(request)
        await writer.drain()
    except (ConnectionError, OSError):
        pass
    raw = await reader.read()
    writer.close()
    head = raw.partition(b"\r\n\r\n")[0].decode().split("\r\n")
    headers = {
        name.lower(): value
        for name, _, value in (line.partition(": ") for line in head[1:])
    }
    return int(head[0].split(" ", 2)[1]), headers


def upload_request(*, chunked: bool) -> bytes:
    framing = (
        "Transfer-Encoding: chunked\r\n"
        if chunked
        else f"Content-Length: {len(ATTACK)}\r\n"
    )
    body = b"%x\r\n%b\r\n0\r\n\r\n" % (len(ATTACK), ATTACK) if chunked else ATTACK
    head = "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\n"
    return head.encode() + framing.encode() + b"Connection: close\r\n\r\n" + body


async def test_a_refusal_in_prepare_carries_the_security_headers(
    serve: Serve,
) -> None:
    port = await serve(blacklist=["127.0.0.1"])
    request = b"GET /plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    status, headers = await answer_headers(port, request)
    assert status == 403
    assert all(name in headers for name in SECURITY_HEADERS)


async def test_a_refusal_at_the_streamed_body_scan_carries_the_security_headers(
    serve: Serve,
) -> None:
    port = await serve()
    status, headers = await answer_headers(port, upload_request(chunked=False))
    assert status == 400
    assert all(name in headers for name in SECURITY_HEADERS)


async def test_a_refusal_from_the_chunked_verb_wrapper_carries_the_security_headers(
    serve: Serve,
) -> None:
    port = await serve()
    status, headers = await answer_headers(port, upload_request(chunked=True))
    assert status == 400
    assert all(name in headers for name in SECURITY_HEADERS)
