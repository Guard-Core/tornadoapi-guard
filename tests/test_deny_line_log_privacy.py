"""The line that logs a refused request follows ``log_client_ip``, with and without
the fallbacks of guard-core's log helpers: the engine passes the config to the
helper, so the line does not depend on a scope or on the other configs alive."""

import logging

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_core.models import SecurityConfig
from tornado.httpclient import AsyncHTTPClient, HTTPClientError

from tornadoapi_guard import SecurityHandler, SecurityMiddleware

CLIENT = "127.0.0.1"
SECRET = "deny-line-secret-for-the-hash-mode"


class _Index(SecurityHandler):
    async def get(self) -> None:
        self.write("ok")


@pytest.mark.usefixtures("both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
async def test_the_deny_line_of_a_refused_request_shows_no_full_address(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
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
    app = tornado.web.Application([(r"/", _Index)], security_middleware=middleware)
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)
    port = sockets[0].getsockname()[1]
    caplog.clear()
    try:
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(HTTPClientError) as refused:
                await AsyncHTTPClient().fetch(
                    f"http://127.0.0.1:{port}/", headers={"User-Agent": "badbot"}
                )
    finally:
        server.stop()
        await middleware.reset()
    deny = [
        r.getMessage() for r in caplog.records if "Suspicious activity" in r.message
    ]

    assert refused.value.code == 403
    assert deny, "the deny line was not logged"
    # the URL names the server's own loopback address; the client is the "from" one
    assert [line for line in deny if f"from {CLIENT}" in line] == []
