"""The line that logs a refused request follows ``log_client_ip``, with and without
the fallbacks of guard-core's log helpers: the engine passes the config to the
helper, so the line does not depend on a scope or on the other configs alive. The
handlers hold the app scope on their request path, and so does the engine's check
pipeline, so a second pin drops both (the adapter's ``hold_app_scope`` made a no-op
and the pipeline made to keep the scope it finds, the fallbacks off) and a third
pins that the adapter does hold the scope at the deny line (the pipeline's own
hold made to keep what the adapter set). Each runs on a refused HTTP request and on
a refused WebSocket upgrade."""

import logging
from collections.abc import Awaitable, Callable

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
import tornado.websocket
from guard_core._utils.app_scope import _current_app_scope
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.models import SecurityConfig
from tornado.httpclient import AsyncHTTPClient, HTTPClientError, HTTPRequest

from tornadoapi_guard import SecurityHandler, SecurityMiddleware
from tornadoapi_guard.handler import SecurityWebSocketHandler

CLIENT = "127.0.0.1"
SECRET = "deny-line-secret-for-the-hash-mode"


class _Index(SecurityHandler):
    async def get(self) -> None:
        self.write("ok")


class _Echo(SecurityWebSocketHandler):
    pass


async def _fetch_refused(port: int) -> int:
    with pytest.raises(HTTPClientError) as refused:
        await AsyncHTTPClient().fetch(
            f"http://127.0.0.1:{port}/", headers={"User-Agent": "badbot"}
        )
    return int(refused.value.code)


async def _upgrade_refused(port: int) -> int:
    with pytest.raises(HTTPClientError) as refused:
        await tornado.websocket.websocket_connect(
            HTTPRequest(f"ws://127.0.0.1:{port}/", headers={"User-Agent": "badbot"})
        )
    return int(refused.value.code)


_KINDS: dict[str, tuple[type, Callable[[int], Awaitable[int]]]] = {
    "http": (_Index, _fetch_refused),
    "websocket": (_Echo, _upgrade_refused),
}


class _SeesTheScope(logging.Filter):
    """Records whether an app scope is in force when a record is emitted."""

    def __init__(self) -> None:
        super().__init__()
        self.held: list[bool] = []

    def filter(self, record: logging.LogRecord) -> bool:
        if "Suspicious activity" in record.getMessage():
            self.held.append(_current_app_scope.get() is not None)
        return True


@pytest.fixture
def pipeline_keeps_the_scope_it_finds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        SecurityCheckPipeline, "_scope_in_force", lambda self: _current_app_scope.get()
    )


async def _refuse(
    caplog: pytest.LogCaptureFixture, mode: str, kind: str
) -> tuple[int, list[str], list[bool]]:
    handler, refuse = _KINDS[kind]
    fields = {
        "geo_ip_handler": None,
        "enable_redis": False,
        "enable_agent": False,
        "enable_rate_limiting": False,
        "enable_ip_banning": False,
        "blocked_user_agents": ["badbot"],
        "log_client_ip": mode,
        "log_ip_hash_secret": SECRET if mode == "hash" else None,
    }
    middleware = SecurityMiddleware(config=SecurityConfig.model_validate(fields))
    await middleware.initialize()
    app = tornado.web.Application([(r"/", handler)], security_middleware=middleware)
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)
    port = sockets[0].getsockname()[1]
    sees = _SeesTheScope()
    caplog.handler.addFilter(sees)
    caplog.clear()
    try:
        with caplog.at_level(logging.DEBUG):
            code = await refuse(port)
    finally:
        caplog.handler.removeFilter(sees)
        server.stop()
        await middleware.reset()
    deny = [
        r.getMessage() for r in caplog.records if "Suspicious activity" in r.message
    ]
    return code, deny, sees.held


def _from_the_client(lines: list[str]) -> list[str]:
    # the URL names the server's own loopback address; the client is the "from" one
    return [line for line in lines if f"from {CLIENT}" in line]


@pytest.mark.usefixtures("both_fallback_states")
@pytest.mark.parametrize("kind", sorted(_KINDS))
@pytest.mark.parametrize("mode", ["truncate", "hash"])
async def test_the_deny_line_of_a_refused_request_shows_no_full_address(
    caplog: pytest.LogCaptureFixture, mode: str, kind: str
) -> None:
    code, deny, _ = await _refuse(caplog, mode, kind)

    assert code == 403
    assert deny, "the deny line was not logged"
    assert _from_the_client(deny) == []


@pytest.mark.usefixtures("fallbacks_disabled", "pipeline_keeps_the_scope_it_finds")
@pytest.mark.parametrize("kind", sorted(_KINDS))
@pytest.mark.parametrize("mode", ["truncate", "hash"])
async def test_the_deny_line_follows_the_config_with_the_scope_dropped(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    kind: str,
) -> None:
    monkeypatch.setattr("tornadoapi_guard.handler.hold_app_scope", lambda config: None)
    code, deny, held = await _refuse(caplog, mode, kind)

    assert code == 403
    assert deny, "the deny line was not logged"
    assert held == [False] * len(deny), "the scope was not dropped"
    assert _from_the_client(deny) == []


@pytest.mark.usefixtures("pipeline_keeps_the_scope_it_finds")
@pytest.mark.parametrize("kind", sorted(_KINDS))
async def test_the_adapter_holds_the_app_scope_at_its_deny_line(
    caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    code, deny, held = await _refuse(caplog, "truncate", kind)

    assert code == 403
    assert deny, "the deny line was not logged"
    assert held == [True] * len(deny)


class _Probe(SecurityHandler):
    seen: list[bool] = []

    async def get(self) -> None:
        self.seen.append(_current_app_scope.get() is not None)
        self.write("ok")


async def _first_request_sees_the_scope() -> tuple[int, list[bool]]:
    """The app's first request: no scope exists when ``prepare`` starts, so the hold
    at its start finds none and the late hold after the pre-processing sets it."""
    _Probe.seen = []
    middleware = SecurityMiddleware(
        config=SecurityConfig.model_validate(
            {
                "geo_ip_handler": None,
                "enable_redis": False,
                "enable_agent": False,
                "enable_rate_limiting": False,
                "enable_ip_banning": False,
            }
        )
    )
    app = tornado.web.Application([(r"/", _Probe)], security_middleware=middleware)
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)
    port = sockets[0].getsockname()[1]
    try:
        response = await AsyncHTTPClient().fetch(f"http://127.0.0.1:{port}/")
    finally:
        server.stop()
        await middleware.reset()
    return response.code, list(_Probe.seen)


async def test_the_late_hold_gives_the_first_request_the_app_scope() -> None:
    code, seen = await _first_request_sees_the_scope()

    assert code == 200
    assert seen == [True]
