---

title: SecurityHandler API - TornadoAPI Guard
description: Complete API reference for TornadoAPI Guard's SecurityHandler base class and its lifecycle hooks
keywords: tornado, security, middleware, request handler, lifecycle hooks, prepare, finish
---

SecurityHandler
===============

The `SecurityHandler` class is the Tornado-specific base class that every handler inherits from in order to participate in the `tornadoapi-guard` security pipeline.

!!! info "Why a base handler instead of middleware?"
    Tornado does not have an application-level middleware chain like ASGI frameworks (FastAPI, Starlette). There is no `app.add_middleware(...)` equivalent. Instead, Tornado exposes hooks on `tornado.web.RequestHandler` (`prepare`, `finish`). `tornadoapi-guard` plugs into these hooks through a base class: subclassing `SecurityHandler` is what "attaches" the security pipeline to a route.

___

Class Signature
---------------

```python
from tornado.web import RequestHandler


class SecurityHandler(RequestHandler):
    async def prepare(self) -> None: ...
    def finish(self, chunk=None) -> Future[None]: ...
    def _get_security_middleware(self) -> SecurityMiddleware | None: ...
```

Subclass `SecurityHandler` for every handler that needs security checks. Handlers that should run outside the pipeline (for example, a public `/health` endpoint) can keep inheriting from `tornado.web.RequestHandler` directly, or can be added to `SecurityConfig.exclude_paths`.

___

Lifecycle Hook: `prepare`
-------------------------

```python
async def prepare(self) -> None:
    middleware = self._get_security_middleware()
    if middleware is None:
        # refuses the request or warns once, see "Missing Middleware"
        return

    early = await middleware.run_pre_processing(self)
    if early is not None:
        apply_guard_response(self, early)
```

`prepare()` runs **before** the HTTP method (`get`, `post`, etc.) is dispatched. `SecurityHandler` overrides it to:

1. Look up the middleware via `self.application.settings["security_middleware"]`.
2. Call `middleware.run_pre_processing(self)`, which mirrors fastapi-guard's `dispatch`: the CORS preflight, the engine passthrough handling (excluded paths stay scoped so the checks that apply to them still run, and a request with no client address gets the `fail_secure` 403, or is logged and admitted under `passive_mode`), the route all-checks bypass (the real handler method is called and the response modifier applied), and the security pipeline of up to 18 checks (route config, emergency mode, HTTPS enforcement, request logging, request size/content, cloud IP refresh, IP security, cloud provider, user agent, CORS preflight, rate limit, required headers, authentication, referrer, custom validators, time window, suspicious activity, and custom request check).
3. If any of those produces a response (blocked, preflight, bypass, or the Redis-unavailable 503), `apply_guard_response()` writes the status, headers, and body back through the handler (via `clear`, `set_status`, `set_header`, `write`, `finish`) with the CORS headers attached. The actual HTTP method is **not** invoked again, and this response does not go through the response pass below, so it emits no request metrics.

Because `prepare()` is `async`, the pipeline can perform async work (Redis lookups, IPInfo API calls, agent event publishing) without blocking the Tornado IOLoop.

___

Response Pass: `finish`
-----------------------

```python
def finish(self, chunk=None) -> Future[None]: ...
```

When the request proceeds to your handler method, `SecurityHandler` overrides `finish()` so the engine response pass runs on the outgoing response **before it is flushed**, exactly like fastapi-guard's `_process_response`. `finish()` returns a future (like Tornado's own), so `await self.finish()` and a bare `self.finish()` both work, and a second call (for example Tornado's auto-finish) returns the same pending future. The pass:

- Processes route and global behavioral return rules, including body-based patterns, because the buffered body is visible before the flush.
- Collects request metrics (response time, status code).
- Applies the security headers, the CORS headers, and `custom_response_modifier`. Header, status and body changes made by the modifier reach the client.

If the handler already flushed part of the response (`flush()` before `finish()`), the headers are on the wire, so the pass still observes the response (metrics and return rules over what is buffered) but cannot change what was sent. If the pass itself raises, the error is logged and the response is finished unmodified.

___

Internal Lookup: `_get_security_middleware`
-------------------------------------------

```python
def _get_security_middleware(self) -> SecurityMiddleware | None:
    value = self.application.settings.get("security_middleware")
    if isinstance(value, SecurityMiddleware):
        return value
    return None
```

Internal lookup. Returns the `SecurityMiddleware` instance stored in `application.settings["security_middleware"]`, or `None` if no middleware is configured. When `None` is returned, `prepare()` refuses the request or warns, see [Missing Middleware](#missing-middleware) below.

___

Registration
------------

The `SecurityMiddleware` instance is attached to the Tornado `Application` via a settings entry named `security_middleware`. `SecurityHandler` looks it up from there on every request.

```python
import asyncio

import tornado.web

from tornadoapi_guard import SecurityConfig, SecurityHandler, SecurityMiddleware

config = SecurityConfig(
    rate_limit=100,
    enable_rate_limiting=True,
    enable_redis=False,
)
middleware = SecurityMiddleware(config=config)


class MyHandler(SecurityHandler):
    async def get(self) -> None:
        self.write({"status": "ok"})


async def main() -> None:
    await middleware.initialize()
    app = tornado.web.Application(
        [(r"/", MyHandler)],
        security_middleware=middleware,
    )
    app.listen(8000)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
```

Two things to notice:

- `await middleware.initialize()` must run **before** the application starts serving requests. It builds the security pipeline, initializes Redis handlers, and wires up agent integrations.
- The keyword argument `security_middleware=middleware` placed on `tornado.web.Application(...)` ends up in `app.settings["security_middleware"]`, which is exactly where `SecurityHandler._get_security_middleware` reads it from.

___

Guarding a `tornado.websocket.WebSocketHandler`
-----------------------------------------------

`SecurityHandler` extends `tornado.web.RequestHandler`, so a plain `tornado.websocket.WebSocketHandler` does not flow through the `tornadoapi-guard` pipeline. Subclass `SecurityWebSocketHandler` instead. Its `prepare()` runs the same pipeline as `SecurityHandler.prepare()` on the upgrade request, before Tornado starts the handshake, so every check runs against the WebSocket upgrade as it does against an HTTP request: emergency mode (with `emergency_exempt_paths`), IP ban, IP allow and block lists, blocked countries and cloud providers, user agent, rate limiting and penetration detection.

```python
from tornadoapi_guard import SecurityWebSocketHandler


class ProtectedWebSocketHandler(SecurityWebSocketHandler):
    def check_origin(self, origin: str) -> bool:
        return origin in {"https://example.com", "https://app.example.com"}

    async def on_message(self, message: str | bytes) -> None:
        await self.write_message(message)
```

Register it like any other handler, on an `Application` that carries `security_middleware=...`. A denied upgrade gets the response the HTTP pipeline gives (403, 429, 503) and no WebSocket is opened. With `passive_mode=True` the denial is logged with the `[PASSIVE MODE]` line and the upgrade proceeds. Without a `security_middleware` setting the handler behaves like a plain `WebSocketHandler`.

The response pass (return rules, security headers, metrics) belongs to an HTTP response, so it does not run for the `101 Switching Protocols` reply. The upgrade requests share the rate-limit bucket of the HTTP routes for the same client.

The example application in `examples/simple_app/main.py` ships with an `EchoWebSocketHandler` that guards its `/ws` endpoint this way.

___

Interaction with `set_default_headers`
--------------------------------------

`tornadoapi-guard` does **not** override `set_default_headers` on `SecurityHandler`. Security headers are applied by the engine response pass in `finish()`, because the `SecurityHeadersManager.get_headers()` method is asynchronous (it may read configuration from Redis) and Tornado's `set_default_headers` is **synchronous**.

You are free to override `set_default_headers` on your own handlers to add static headers (for example, `X-Service-Name`). The headers you set there are applied first, and the response pass then adds (or overrides) the guard-managed security and CORS headers on top. Like fastapi-guard, responses produced by the pipeline itself (a `429` for a rate-limited client, for example) carry the CORS headers but not the security headers, which are only added to responses that came out of your handler.

___

Missing Middleware
------------------

If a handler inherits from `SecurityHandler` (or `SecurityWebSocketHandler`) but the `Application` has no `SecurityMiddleware` under `settings["security_middleware"]` (the key is missing or misspelled), `prepare()` reports it instead of serving the request unguarded:

- With `fail_on_misconfiguration=True` (the default since 5.0.0) the request is refused with a `500` and a `MisconfigurationError` is logged.
- With `fail_on_misconfiguration=False` the request is served unguarded and a warning is logged once per application.

The error carries the stable misconfiguration kind `adapter.middleware_unwired` (`error.kinds`), and the warning's log record carries it in `problems`. The flag is read from a `SecurityMiddleware` stored under another settings key (the usual typo), and the message names that key. With no middleware anywhere in the settings there is no configuration to read the flag from, so the request is refused.

To use a handler in a test fixture without a middleware, subclass `tornado.web.RequestHandler` instead.

___

See Also
--------

- [SecurityMiddleware](security-middleware.md) - the orchestration layer that `SecurityHandler` delegates to.
- [Adapters](adapters.md) - `TornadoGuardRequest` / `TornadoGuardResponse` and `apply_guard_response()`.
- [SecurityDecorators](decorators.md) - route-level security via decorators on handler methods.
- [API Overview](overview.md) - complete API reference.
