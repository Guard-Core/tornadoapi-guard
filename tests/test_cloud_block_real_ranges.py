import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.models import SecurityConfig
from guard_core.testing import OfflineCloudIpStore
from tornado.httpclient import AsyncHTTPClient

from tornadoapi_guard import SecurityHandler, SecurityMiddleware

INSIDE = "203.0.113.7"
OUTSIDE = "198.51.100.9"


class RootHandler(SecurityHandler):
    async def get(self) -> None:
        self.write("ok")


async def _status_for_client(address: str) -> int:
    config = SecurityConfig(
        geo_ip_handler=None,
        trusted_proxies=["127.0.0.1"],
        enable_redis=False,
        enable_penetration_detection=False,
        block_cloud_providers=frozenset({"AWS", "GCP", "Azure"}),
    )
    config.cloud_ip_store = OfflineCloudIpStore([f"{INSIDE}/32"])
    middleware = SecurityMiddleware(config=config)
    app = tornado.web.Application([(r"/", RootHandler)], security_middleware=middleware)
    await middleware.initialize()
    await cloud_handler_for(config, bind=True).refresh_async()
    sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
    server = tornado.httpserver.HTTPServer(app)
    server.add_sockets(sockets)
    try:
        response = await AsyncHTTPClient().fetch(
            f"http://127.0.0.1:{sockets[0].getsockname()[1]}/",
            headers={"X-Forwarded-For": address},
            raise_error=False,
        )
        return int(response.code)
    finally:
        server.stop()
        await middleware.reset()


async def test_a_client_inside_the_cloud_ranges_is_blocked_unpatched() -> None:
    assert await _status_for_client(INSIDE) == 403


async def test_a_client_outside_the_cloud_ranges_is_allowed() -> None:
    assert await _status_for_client(OUTSIDE) == 200
