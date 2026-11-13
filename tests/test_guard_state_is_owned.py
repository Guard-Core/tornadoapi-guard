from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_core.models import SecurityConfig

from tornadoapi_guard import SecurityHandler, SecurityMiddleware

FOREIGN = {"client_ip": "203.0.113.9", "is_whitelisted": True, "is_exempt": True}


class SetsTheNamesFirst(SecurityHandler):
    """A handler (or a base class of one) that sets the attributes the engine reads
    from its state, on itself and on its request, before the guard's prepare()."""

    async def prepare(self) -> None:
        for name, value in FOREIGN.items():
            setattr(self, name, value)
            setattr(self.request, name, value)
        await super().prepare()

    async def get(self) -> None:
        self.write(str(getattr(self, "client_ip", None)))


@pytest.fixture
async def port() -> AsyncGenerator[int, None]:
    middleware = SecurityMiddleware(
        config=SecurityConfig(
            enable_redis=False,
            enable_rate_limiting=False,
            enable_ip_banning=False,
            blacklist=["127.0.0.1"],
        )
    )
    await middleware.initialize()
    app = tornado.web.Application(
        [(r"/", SetsTheNamesFirst)], security_middleware=middleware
    )
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)
    try:
        yield int(sockets[0].getsockname()[1])
    finally:
        server.stop()


async def test_a_value_set_on_the_handler_or_request_does_not_bypass_the_blacklist(
    port: int,
) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    await writer.drain()
    response = await reader.read()
    writer.close()
    assert int(response.split(b" ", 2)[1]) == 403
