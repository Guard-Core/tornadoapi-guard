from __future__ import annotations

import weakref
from collections import OrderedDict

from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.decorators.base import BaseSecurityDecorator
from tornado.httputil import (
    HTTPHeaders,
    HTTPServerRequest,
    RequestStartLine,
)
from tornado.web import (
    Application,
    RequestHandler,
)

from tornadoapi_guard._route_gate_host import route_gate_host, route_signature
from tornadoapi_guard._route_templates import (
    _ROUTE_TEMPLATE_CACHE_SIZE,
    _bounded_key_part,
    _matched_template,
    _path_params,
    _RouteSignatures,
    _rule_prefixes,
    handlers_reached_by,
    static_file_is_served,
)
from tornadoapi_guard.adapters import TornadoGuardRequest


class _RouteResolution:
    """Which handler and route template a path or a request reaches, and the guard
    state the middleware records about the endpoint."""

    guard_decorator: BaseSecurityDecorator | None
    security_pipeline: SecurityCheckPipeline | None
    _routing_application: weakref.ref[Application] | None
    _route_template_cache: OrderedDict[tuple[str | int, str | int], str | None]
    _route_template_signature: tuple[int, int] | None
    _route_signatures: _RouteSignatures

    def _populate_guard_state(
        self,
        guard_request: TornadoGuardRequest,
        handler: RequestHandler,
    ) -> None:
        app_decorator = self.guard_decorator or handler.application.settings.get(
            "guard_decorator"
        )
        if app_decorator:
            guard_request.state.guard_decorator = app_decorator

        self._note_application(handler.application)
        method_name = (handler.request.method or "get").lower()
        endpoint = getattr(handler, method_name, None)
        if endpoint is None:
            return

        route_id = getattr(endpoint, "_guard_route_id", None)
        if route_id:
            guard_request.state.guard_route_id = route_id

        module = getattr(endpoint, "__module__", None)
        qualname = getattr(endpoint, "__qualname__", None)
        if module and qualname:
            guard_request.state.guard_endpoint_id = f"{module}.{qualname}"

        if getattr(self.security_pipeline, "needs_route_identity", False):
            guard_request.state.guard_route_identity = (
                (type(handler), method_name),
                _path_params(handler.path_args, handler.path_kwargs),
            )

    def _note_application(self, application: Application) -> None:
        # Weak, so the middleware never keeps an Application alive; the ref is
        # rebuilt only when the application changes or the old one died.
        current = self._routing_application
        if current is None or current() is not application:
            self._routing_application = weakref.ref(application)

    def _live_application(self) -> Application | None:
        reference = self._routing_application
        return None if reference is None else reference()

    def _resolve_route_handlers(
        self, path: str
    ) -> tuple[tuple[tuple[type, str], tuple[tuple[str, str], ...]], ...]:
        application = self._live_application()
        return () if application is None else handlers_reached_by(application, path)

    def _route_template_of(self, path: str) -> str | None:
        application = self._live_application()
        if application is None:
            return None
        rules = application.default_router.rules
        signature = route_signature() or self._route_signatures.of(application)
        if signature != self._route_template_signature:
            self._route_template_cache.clear()
            self._route_template_signature = signature
        cache = self._route_template_cache
        host = route_gate_host()
        # The lookup depends on the request's Host (virtual hosts), so the key does
        # too. An attacker-sized path or Host is keyed by its hash (randomized per
        # process, so a collision cannot be built): the cache holds at most 4096 short
        # keys. Only a pair that is not cached under its own text pays for the length
        # check.
        raw = (host, path)
        if raw in cache:
            cache.move_to_end(raw)
            return cache[raw]
        key = (_bounded_key_part(host), _bounded_key_part(path))
        if key != raw and key in cache:
            cache.move_to_end(key)
            return cache[key]
        request = HTTPServerRequest(
            start_line=RequestStartLine("GET", path, "HTTP/1.1"),
            headers=HTTPHeaders({"Host": host}),
        )
        template = _matched_template(rules, request)
        cache[key] = template
        if len(cache) > _ROUTE_TEMPLATE_CACHE_SIZE:
            cache.popitem(last=False)
        return template

    async def _static_file_exists(self, path: str) -> bool:
        application = self._live_application()
        return application is not None and static_file_is_served(application, path)

    def _static_route_prefixes(self) -> tuple[str, ...]:
        application = self._live_application()
        if application is None:
            return ("/",)
        return tuple(_rule_prefixes(application.default_router.rules))
