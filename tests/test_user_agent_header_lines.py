"""Every User-Agent field line reaches the engine, combined (LEDGER 6.1247).

tornado's ``HTTPHeaders`` keeps repeated lines and ``get`` joins them with ","
(one octet), so the engine receives that value. The pin drives tornado's own
``HTTPServer`` on loopback with a raw-socket client that sends two User-Agent lines,
because an ``HTTPClient`` takes headers as a dict and cannot send two. The
512-octet boundary counts the one-octet separator.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import NamedTuple

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_core.core.checks.implementations.user_agent import UserAgentCheck
from guard_core.models import SecurityConfig
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.protocols.response_protocol import GuardResponse

from tornadoapi_guard import SecurityHandler, SecurityMiddleware

BLOCKED = "evilbot"
OVER_LENGTH_OCTETS = 512
SEPARATOR = ","


class _IndexHandler(SecurityHandler):
    async def get(self) -> None:
        self.write("ok")


def _recording_check(
    append: Callable[[str], None],
) -> Callable[[UserAgentCheck, GuardRequest], Awaitable[GuardResponse | None]]:
    check = UserAgentCheck.check

    async def recording(
        self: UserAgentCheck, request: GuardRequest
    ) -> GuardResponse | None:
        append(request.headers.get("User-Agent", ""))
        return await check(self, request)

    return recording


class _Reply(NamedTuple):
    status: int
    engine_received: list[str]


class _Server(NamedTuple):
    port: int
    engine_received: list[str]

    async def send_lines(self, *lines: str) -> _Reply:
        head = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        head += "".join(f"User-Agent: {line}\r\n" for line in lines)
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write((head + "Connection: close\r\n\r\n").encode("ascii"))
            await writer.drain()
            reply = await reader.read()
        finally:
            writer.close()
            await writer.wait_closed()
        received = list(self.engine_received)
        self.engine_received.clear()
        return _Reply(int(reply.split(b" ", 2)[1]), received)


@pytest.fixture
async def server(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Server]:
    received: list[str] = []
    monkeypatch.setattr(UserAgentCheck, "check", _recording_check(received.append))
    middleware = SecurityMiddleware(
        config=SecurityConfig(
            geo_ip_handler=None,
            enable_redis=False,
            enable_rate_limiting=False,
            enable_ip_banning=False,
            blocked_user_agents=[BLOCKED],
        )
    )
    await middleware.initialize()
    app = tornado.web.Application(
        [(r"/", _IndexHandler)], security_middleware=middleware
    )
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    http_server = tornado.httpserver.HTTPServer(app)
    http_server.add_sockets(sockets)
    try:
        yield _Server(sockets[0].getsockname()[1], received)
    finally:
        http_server.stop()
        await http_server.close_all_connections()
        await middleware.reset()


async def test_a_second_line_naming_a_blocked_agent_is_blocked(server: _Server) -> None:
    reply = await server.send_lines("Mozilla/5.0", BLOCKED)

    assert reply.engine_received == [f"Mozilla/5.0{SEPARATOR}{BLOCKED}"]
    assert reply.status == 403


async def test_two_300_octet_lines_are_blocked_as_over_length(server: _Server) -> None:
    first, second = "a" * 300, "b" * 300

    reply = await server.send_lines(first, second)

    assert reply.engine_received == [first + SEPARATOR + second]
    assert len(reply.engine_received[0]) == 601 > OVER_LENGTH_OCTETS
    assert reply.status == 403


async def test_one_300_octet_line_passes(server: _Server) -> None:
    line = "a" * 300

    reply = await server.send_lines(line)

    assert reply.engine_received == [line]
    assert reply.status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
async def test_the_block_starts_above_512_combined_octets(
    server: _Server, combined: int, expected_status: int
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(SEPARATOR))

    reply = await server.send_lines(first, second)

    assert [len(value) for value in reply.engine_received] == [combined]
    assert reply.status == expected_status
