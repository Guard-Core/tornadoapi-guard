"""The host's shutdown stops the guard agent, so what it buffered is flushed, its
liveness key is deleted and `agent_stop_timeout` acts (LEDGER 6.1371)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_agent import GuardAgentHandler
from guard_agent.models import SecurityEvent
from guard_agent.transport import HTTPTransport
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import AgentHandlerProtocol
from tornado.httpclient import AsyncHTTPClient, HTTPClientError

from tornadoapi_guard import SecurityHandler, SecurityMiddleware


@dataclass
class AgentWire:
    events: list[SecurityEvent] = field(default_factory=list)
    stops: int = 0


@pytest.fixture
def agent_wire(monkeypatch: pytest.MonkeyPatch) -> Iterator[AgentWire]:
    wire = AgentWire()
    monkeypatch.setattr(GuardAgentHandler, "_instance", None)

    async def nothing(self: HTTPTransport) -> None:
        return None

    async def accept_events(
        self: HTTPTransport, events: list[SecurityEvent], *payload: object
    ) -> bool:
        wire.events.extend(events)
        return True

    async def accept_other(self: HTTPTransport, *payload: object) -> bool:
        return True

    monkeypatch.setattr(HTTPTransport, "initialize", nothing)
    monkeypatch.setattr(HTTPTransport, "close", nothing)
    monkeypatch.setattr(HTTPTransport, "_send_events_trimming", accept_events)
    monkeypatch.setattr(HTTPTransport, "_send_metrics_trimming", accept_other)
    monkeypatch.setattr(HTTPTransport, "send_status", accept_other)
    stop = GuardAgentHandler.stop

    async def counted_stop(self: GuardAgentHandler) -> None:
        wire.stops += 1
        await stop(self)

    monkeypatch.setattr(GuardAgentHandler, "stop", counted_stop)
    yield wire


class RootHandler(SecurityHandler):
    async def get(self) -> None:
        self.write({"ok": True})


def _config(stop_timeout: float | None = None) -> SecurityConfig:
    return SecurityConfig(
        geo_ip_handler=None,
        enable_redis=False,
        enable_agent=True,
        agent_api_key="sk-test-0123456789",
        agent_stop_timeout=stop_timeout,
        enable_rate_limiting=False,
        enable_ip_banning=False,
        blocked_user_agents=["badbot"],
    )


async def _serve_one_blocked_request(middleware: SecurityMiddleware) -> None:
    app = tornado.web.Application([(r"/", RootHandler)], security_middleware=middleware)
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)
    port = sockets[0].getsockname()[1]
    try:
        with pytest.raises(HTTPClientError) as refused:
            await AsyncHTTPClient().fetch(
                f"http://127.0.0.1:{port}/", headers={"User-Agent": "badbot"}
            )
    finally:
        server.stop()
    assert refused.value.code == 403


async def test_shutdown_stops_the_agent_once_and_sends_what_it_buffered(
    agent_wire: AgentWire,
) -> None:
    middleware = SecurityMiddleware(config=_config())
    await middleware.initialize()
    await _serve_one_blocked_request(middleware)
    assert agent_wire.events == []

    await middleware.shutdown()
    await middleware.shutdown()

    assert agent_wire.stops == 1
    assert [event.endpoint for event in agent_wire.events] == ["/"]
    await middleware.reset()


async def test_shutdown_without_an_agent_does_nothing(agent_wire: AgentWire) -> None:
    middleware = SecurityMiddleware(config=SecurityConfig(enable_redis=False))
    await middleware.initialize()

    await middleware.shutdown()

    assert agent_wire.stops == 0


async def test_a_stop_that_never_returns_does_not_hang_the_shutdown(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def hang(self: GuardAgentHandler) -> None:
        await asyncio.Event().wait()

    middleware = SecurityMiddleware(config=_config(stop_timeout=0.05))
    await middleware.initialize()
    monkeypatch.setattr(GuardAgentHandler, "stop", hang)

    with caplog.at_level(logging.WARNING):
        await middleware.shutdown()

    assert "did not finish stopping" in caplog.text


async def test_a_stop_cut_at_its_bound_is_not_repeated_by_a_second_shutdown(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def hang(self: GuardAgentHandler) -> None:
        agent_wire.stops += 1
        await asyncio.Event().wait()

    middleware = SecurityMiddleware(config=_config(stop_timeout=0.05))
    await middleware.initialize()
    monkeypatch.setattr(GuardAgentHandler, "stop", hang)

    with caplog.at_level(logging.WARNING):
        await middleware.shutdown()
        await middleware.shutdown()

    assert agent_wire.stops == 1
    assert caplog.text.count("did not finish stopping") == 1


async def test_an_overrun_is_logged_once_by_the_adapter_not_by_the_engine(
    agent_wire: AgentWire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def hang(self: GuardAgentHandler) -> None:
        await asyncio.Event().wait()

    middleware = SecurityMiddleware(config=_config(stop_timeout=0.05))
    await middleware.initialize()
    monkeypatch.setattr(GuardAgentHandler, "stop", hang)

    with caplog.at_level(logging.WARNING):
        await middleware.shutdown()

    lines = [r for r in caplog.records if "did not finish stopping" in r.getMessage()]
    assert [(r.name, Path(r.pathname).name) for r in lines] == [
        (middleware.logger.name, "_agent_shutdown.py")
    ]


async def test_a_handler_without_a_config_is_bound_by_agent_stop_timeout(
    agent_wire: AgentWire, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounds: list[float] = []
    real_wait_for = asyncio.wait_for

    async def spy(awaitable: Awaitable[object], timeout: float | None) -> object:
        if "NoConfigAgent.stop" not in getattr(awaitable, "__qualname__", ""):
            return await real_wait_for(awaitable, timeout)
        assert timeout is not None
        bounds.append(timeout)
        return await real_wait_for(awaitable, 0.02)

    class NoConfigAgent:
        async def stop(self) -> None:
            await asyncio.Event().wait()

    middleware = SecurityMiddleware(config=_config(stop_timeout=2.0))
    await middleware.initialize()
    composite = middleware.handler_initializer.composite_handler
    assert composite is not None
    composite._handlers = [cast(AgentHandlerProtocol, NoConfigAgent())]
    monkeypatch.setattr(asyncio, "wait_for", spy)

    await middleware.shutdown()

    assert bounds == [3.0]
