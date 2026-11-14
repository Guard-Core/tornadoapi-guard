from __future__ import annotations

import asyncio
import inspect
import os
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from guard_core import apply_security_headers_settings
from guard_core.adapter_support import (
    Problem,
    capped_body_fetch_size,
    observe_sampled_key,
    resolve_inspect_cap,
)
from guard_core.core.behavioral import BehavioralContext, BehavioralProcessor
from guard_core.core.bypass import BypassContext, BypassHandler
from guard_core.core.checks.helpers import get_cached_detection_result
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.core.checks.route_prefixes import regex_route_prefix
from guard_core.core.events import MetricsCollector, SecurityEventBus
from guard_core.core.initialization import HandlerInitializer
from guard_core.core.responses import ErrorResponseFactory, ResponseContext
from guard_core.core.routing import RouteConfigResolver, RoutingContext
from guard_core.core.validation import RequestValidator, ValidationContext
from guard_core.decorators.base import BaseSecurityDecorator, RouteConfig
from guard_core.exceptions import AgentPackageNotInstalledError, GuardRedisError
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.handlers.cors_handler import CorsHandler, is_preflight
from guard_core.handlers.ratelimit_handler import RateLimitManager
from guard_core.handlers.security_headers_handler import security_headers_manager
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import AgentHandlerProtocol, JsonValue
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.utils import (
    extract_client_ip,
    invoke_error_hook,
    setup_custom_logging,
)
from tornado.httputil import (
    HTTPConnection,
    HTTPHeaders,
    HTTPServerRequest,
    RequestStartLine,
)
from tornado.routing import Rule
from tornado.web import (
    Application,
    ErrorHandler,
    HTTPError,
    RequestHandler,
    StaticFileHandler,
)

from tornadoapi_guard import _declared_path_params as declared
from tornadoapi_guard._declared_path_params import (
    report_declared_path_params,
)
from tornadoapi_guard._route_gate_host import (
    hold_route_gate_host,
    hold_route_signature,
    release_route_gate_host,
    release_route_signature,
    route_gate_host,
    route_signature,
)
from tornadoapi_guard.adapters import (
    HeldBodyRequest,
    TornadoGuardRequest,
    TornadoGuardResponse,
    TornadoResponseFactory,
    get_guard_state,
    merge_vary,
    sync_guard_response,
    unwrap_response,
)


def _path_params(
    args: Sequence[str], kwargs: Mapping[str, str]
) -> tuple[tuple[str, str], ...]:
    params = [(str(index), value) for index, value in enumerate(args)]
    params += list(kwargs.items())
    return tuple(sorted(params))


def _rule_prefixes(rules: Iterable[Rule]) -> list[str]:
    prefixes: list[str] = []
    for rule in rules:
        nested = getattr(rule.target, "rules", None)
        regex = getattr(rule.matcher, "regex", None)
        if nested is not None and regex is None:
            prefixes.extend(_rule_prefixes(nested))
        elif nested is None and regex is not None:
            prefixes.append(regex_route_prefix(regex.pattern))
        else:
            prefixes.append("/")
    return prefixes


_ROUTE_TEMPLATE_CACHE_SIZE = 4096
_ROUTE_TEMPLATE_KEY_MAX_LENGTH = 256


class _NoConnection(HTTPConnection):
    def set_close_callback(self, callback: Callable[[], None]) -> None:
        return None


def _bounded_key_part(text: str) -> str | int:
    return text if len(text) <= _ROUTE_TEMPLATE_KEY_MAX_LENGTH else hash(text)


@dataclass
class _PathParamsCheck:
    signature: tuple[int, int] | None
    problems: list[Problem]


def _nested_rules(target: object) -> list[Rule] | None:
    # A nested Application routes through its own default router, whose rules are
    # the ones its requests match.
    if isinstance(target, Application):
        return target.default_router.rules
    return getattr(target, "rules", None)


@dataclass(frozen=True)
class _NestedRules:
    # Weak, because a router that holds `.application` would keep its parent alive.
    owner: weakref.ref[object]
    rules_id: int
    length: int

    def is_unchanged(self) -> bool:
        owner = self.owner()
        rules = None if owner is None else _nested_rules(owner)
        return (
            rules is not None
            and id(rules) == self.rules_id
            and len(rules) == self.length
        )


@dataclass(frozen=True)
class _RouteSignature:
    # Only ids and lengths: the top-level rules reach the Application through
    # their router's `.application`, so holding the list would keep its key alive.
    value: tuple[int, int]
    top_length: int
    nested: tuple[_NestedRules, ...]

    def is_unchanged(self, rules: list[Rule]) -> bool:
        return (
            id(rules) == self.value[0]
            and len(rules) == self.top_length
            and all(container.is_unchanged() for container in self.nested)
        )


def _walk_route_signature(rules: list[Rule]) -> _RouteSignature:
    nested: list[_NestedRules] = []

    def count(level: list[Rule]) -> int:
        total = 0
        for rule in level:
            total += 1
            inner = _nested_rules(rule.target)
            if inner is not None:
                nested.append(
                    _NestedRules(weakref.ref(rule.target), id(inner), len(inner))
                )
                total += count(inner)
        return total

    return _RouteSignature((id(rules), count(rules)), len(rules), tuple(nested))


class _RouteSignatures:
    """The rule signature per Application, walked again when a rule list changed."""

    def __init__(self) -> None:
        self._by_application: weakref.WeakKeyDictionary[
            Application, _RouteSignature
        ] = weakref.WeakKeyDictionary()

    def of(self, application: Application) -> tuple[int, int] | None:
        router = getattr(application, "default_router", None)
        if router is None:
            return None
        known = self._by_application.get(application)
        if known is None or not known.is_unchanged(router.rules):
            known = _walk_route_signature(router.rules)
            self._by_application[application] = known
        return known.value


def _matched_template(rules: Iterable[Rule], request: HTTPServerRequest) -> str | None:
    for rule in rules:
        if rule.matcher.match(request) is None:
            continue
        nested = _nested_rules(rule.target)
        if nested is not None:
            inner = _matched_template(nested, request)
            if inner is not None:
                return inner
        regex = getattr(rule.matcher, "regex", None)
        pattern = getattr(regex, "pattern", None)
        return pattern if isinstance(pattern, str) else None
    return None


_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS = 60
_INIT_OUTAGE_SAMPLE_KEY = "redis_unavailable_during_initialization"
_init_outage_lock = threading.Lock()
_init_outage_samples: OrderedDict[str, float] = OrderedDict()


def _sample_init_outage_line() -> bool:
    return observe_sampled_key(
        _init_outage_samples,
        _init_outage_lock,
        _INIT_OUTAGE_SAMPLE_KEY,
        window=_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS,
        max_tracked=1,
    )


_BODY_SCAN_CHECK = "suspicious_activity"
_DETECTION_NOT_RUN = frozenset({"not_enabled", "disabled_by_decorator"})
_BODY_SCAN_CHECKS = frozenset({_BODY_SCAN_CHECK, "request_size_content"})
_PIPELINE_NOT_INITIALIZED = (
    "The security pipeline is not built: the middleware handled a request "
    "before initialize() completed"
)


class SecurityMiddleware:
    def __init__(self, *, config: SecurityConfig) -> None:
        self.config = config
        self.logger = setup_custom_logging(
            config.custom_log_file, log_format=config.log_format
        )
        self.last_cloud_ip_refresh = 0
        self.suspicious_request_counts: dict[str, dict[str, int]] = {}
        self.last_cleanup = time.time()
        self.rate_limit_handler = RateLimitManager(config)
        self.guard_decorator: BaseSecurityDecorator | None = None

        self._configure_security_headers(config)

        self.geo_ip_handler = config.geo_ip_handler

        self.redis_handler = None
        if config.enable_redis:
            from guard_core.handlers.redis_handler import RedisManager

            self.redis_handler = RedisManager(config)

        self.agent_handler: AgentHandlerProtocol | None = None
        self.agent_degraded = False
        if config.enable_agent:
            try:
                agent_config = config.to_agent_config()
                from guard_agent import GuardAgentHandler

                if agent_config is None:
                    raise ValueError(
                        "Agent enabled but configuration is invalid. "
                        "Check agent_api_key and other required fields."
                    )
                self.agent_handler = GuardAgentHandler(agent_config)
                self.logger.info("Guard Agent initialized successfully")
            except AgentPackageNotInstalledError as e:
                self._on_agent_init_failed(
                    config,
                    e,
                    "Agent enabled but guard-agent is not installed. "
                    "Install with: pip install tornadoapi-guard[agent]",
                )
            except Exception as e:
                self._on_agent_init_failed(
                    config, e, f"Failed to initialize Guard Agent: {e}"
                )

        self.security_pipeline: SecurityCheckPipeline | None = None
        self._routing_application: weakref.ref[Application] | None = None
        self._route_template_cache: OrderedDict[
            tuple[str | int, str | int], str | None
        ] = OrderedDict()
        self._route_template_signature: tuple[int, int] | None = None

        self._guard_response_factory = TornadoResponseFactory()
        self._cors_handler = CorsHandler(config)

        self.handler_initializer = HandlerInitializer(
            config=self.config,
            redis_handler=self.redis_handler,
            agent_handler=self.agent_handler,
            geo_ip_handler=self.geo_ip_handler,
            rate_limit_handler=self.rate_limit_handler,
            guard_decorator=self.guard_decorator,
            adapter="tornadoapi-guard",
        )

        routing_context = RoutingContext(
            config=self.config,
            logger=self.logger,
            guard_decorator=self.guard_decorator,
        )
        self.route_resolver = RouteConfigResolver(routing_context)

        self._build_event_bus_and_contexts()

        self._initialized = False
        self._path_params_state: weakref.WeakKeyDictionary[
            Application, _PathParamsCheck
        ] = weakref.WeakKeyDictionary()
        self._route_signatures = _RouteSignatures()
        self._init_lock = asyncio.Lock()

    def _is_initialized(self) -> bool:
        return self._initialized

    async def _ensure_initialized(self) -> None:
        if not self._is_initialized():
            async with self._init_lock:
                if not self._is_initialized():
                    await self.initialize()
                    self._initialized = True
        await self.handler_initializer.complete_decorator_adoption()

    def _build_event_bus_and_contexts(self) -> None:
        if self.handler_initializer.composite_handler is not None:
            self.event_bus = self.handler_initializer.build_event_bus(
                geo_ip_handler=self.geo_ip_handler
            )
            self.metrics_collector = self.handler_initializer.build_metrics_collector()
        else:
            self.event_bus = SecurityEventBus(
                self.agent_handler, self.config, self.geo_ip_handler
            )
            self.metrics_collector = MetricsCollector(self.agent_handler, self.config)

        response_context = ResponseContext(
            config=self.config,
            logger=self.logger,
            metrics_collector=self.metrics_collector,
            agent_handler=self.agent_handler,
            redis_handler=self.redis_handler,
            guard_decorator=self.guard_decorator,
            response_factory=self._guard_response_factory,
        )
        self.response_factory = ErrorResponseFactory(response_context)

        validation_context = ValidationContext(
            config=self.config,
            logger=self.logger,
            event_bus=self.event_bus,
        )
        self.validator = RequestValidator(validation_context)

        bypass_context = BypassContext(
            config=self.config,
            logger=self.logger,
            event_bus=self.event_bus,
            route_resolver=self.route_resolver,
            response_factory=self.response_factory,
            validator=self.validator,
        )
        self.bypass_handler = BypassHandler(bypass_context)

        behavioral_context = BehavioralContext(
            config=self.config,
            logger=self.logger,
            event_bus=self.event_bus,
            guard_decorator=self.guard_decorator,
            behavior_tracker=self.handler_initializer.behavior_tracker,
            middleware=self,
        )
        self.behavioral_processor = BehavioralProcessor(behavioral_context)
        self._global_throttle_rules = any(
            rule.action == "throttle" for rule in self.config.global_behavior_rules
        )

    @property
    def guard_response_factory(self) -> TornadoResponseFactory:
        return self._guard_response_factory

    def _on_agent_init_failed(
        self, config: SecurityConfig, exc: Exception, message: str
    ) -> None:
        self.agent_degraded = True
        invoke_error_hook(config.on_error, "agent_init", exc, {})
        if config.agent_strict:
            raise exc
        self.logger.error(message)
        self.logger.warning("Continuing without agent functionality")

    @property
    def agent_stats(self) -> dict[str, JsonValue]:
        if self.agent_handler is None:
            return {"enabled": False, "degraded": self.agent_degraded}
        handler_stats = self.agent_handler.get_stats()
        return {"enabled": True, "degraded": self.agent_degraded, **handler_stats}

    def _configure_security_headers(self, config: SecurityConfig) -> None:
        apply_security_headers_settings(security_headers_manager, config)

    def _build_security_pipeline(self) -> None:
        from guard_core.core.checks import build_default_pipeline

        pipeline = build_default_pipeline(self)
        self.security_pipeline = pipeline
        self.logger.info(
            f"Security pipeline initialized with {len(pipeline)} checks: "
            f"{pipeline.get_check_names()}"
        )

    def set_decorator_handler(
        self, decorator_handler: BaseSecurityDecorator | None
    ) -> None:
        # The engine goes first: it can raise, and then nothing here changes. The
        # contexts bind after it returns.
        initializer = self.handler_initializer
        initializer.adopt_decorator(decorator_handler)
        self.geo_ip_handler = initializer.geo_ip_handler
        self.guard_decorator = decorator_handler
        self.route_resolver.context.guard_decorator = decorator_handler
        self.response_factory.context.guard_decorator = decorator_handler
        behavioral = self.behavioral_processor.context
        behavioral.guard_decorator = decorator_handler
        behavioral.behavior_tracker = initializer.behavior_tracker

    async def _check_time_window(self, time_restrictions: dict[str, str]) -> bool:
        result: bool = await self.validator.check_time_window(time_restrictions)
        return result

    async def _check_route_ip_access(
        self, client_ip: str, route_config: RouteConfig
    ) -> bool | None:
        from guard_core.core.checks.helpers import check_route_ip_access

        result: bool | None = await check_route_ip_access(client_ip, route_config, self)
        return result

    async def _check_user_agent_allowed(
        self, user_agent: str, route_config: RouteConfig | None
    ) -> bool:
        from guard_core.core.checks.helpers import check_user_agent_allowed

        result: bool = await check_user_agent_allowed(
            user_agent, route_config, self.config
        )
        return result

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

    def resolve_route(
        self, path: str
    ) -> tuple[tuple[tuple[type, str], tuple[tuple[str, str], ...]], ...]:
        application = self._live_application()
        if application is None:
            return ()
        request = HTTPServerRequest(
            start_line=RequestStartLine("GET", path, "HTTP/1.1"),
            headers=HTTPHeaders({"Host": route_gate_host()}),
        )
        delegate = application.find_handler(request)
        handler_class = getattr(delegate, "handler_class", ErrorHandler)
        if issubclass(handler_class, ErrorHandler):
            return ()
        params = _path_params(
            [arg.decode("utf-8", "replace") for arg in delegate.path_args],
            {
                name: value.decode("utf-8", "replace")
                for name, value in delegate.path_kwargs.items()
            },
        )
        return tuple(
            ((handler_class, method.lower()), params)
            for method in handler_class.SUPPORTED_METHODS
            if getattr(handler_class, method.lower())
            is not getattr(RequestHandler, method.lower())
        )

    def route_template(self, path: str) -> str | None:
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

    async def static_file_exists(self, path: str) -> bool:
        application = self._live_application()
        if application is None:
            return False
        request = HTTPServerRequest(
            start_line=RequestStartLine("GET", path, "HTTP/1.1"),
            headers=HTTPHeaders({"Host": route_gate_host()}),
            connection=_NoConnection(),
        )
        delegate = application.find_handler(request)
        handler_class = getattr(delegate, "handler_class", None)
        if not (
            isinstance(handler_class, type)
            and issubclass(handler_class, StaticFileHandler)
        ):
            return False
        try:
            handler = handler_class(application, request, **delegate.handler_kwargs)
            raw = delegate.path_kwargs.get("path")
            if raw is None:
                raw = delegate.path_args[0] if delegate.path_args else b""
            handler.path = handler.parse_url_path(handler.decode_argument(raw))
            absolute = handler.get_absolute_path(handler.root, handler.path)
            if os.path.isdir(absolute) and not path.endswith("/"):
                # Tornado answers a directory without a trailing slash with a
                # redirect, which is no file served and needs a connection to build.
                return False
            validated = handler.validate_absolute_path(handler.root, absolute)
        except HTTPError:
            return False
        return validated is not None

    def static_route_prefixes(self) -> tuple[str, ...]:
        application = self._live_application()
        if application is None:
            return ("/",)
        return tuple(_rule_prefixes(application.default_router.rules))

    def _inject_cors(
        self, response: GuardResponse, request_headers: Mapping[str, str]
    ) -> None:
        if not self.config.enable_cors and "origin" not in {
            key.lower() for key in request_headers
        }:
            return
        cors_headers = self._cors_handler.build_response_headers(dict(request_headers))
        for key, value in cors_headers.items():
            if key.lower() == "vary":
                value = merge_vary(response.headers.get("Vary"), value)
            response.headers[key] = value

    def _view_caller(
        self, handler: RequestHandler
    ) -> Callable[[GuardRequest], Awaitable[GuardResponse]]:
        async def call_view(_guard_request: GuardRequest) -> GuardResponse:
            state = get_guard_state(handler)
            state.guard_capturing = True
            try:
                view = getattr(handler, (handler.request.method or "GET").lower())
                result = view(*handler.path_args, **handler.path_kwargs)
                if inspect.isawaitable(result):
                    await result
            finally:
                state.guard_capturing = False
            return TornadoGuardResponse.from_handler(handler)

        return call_view

    async def _handle_preflight(
        self, guard_request: TornadoGuardRequest
    ) -> GuardResponse | None:
        if not self.config.enable_cors:
            return None
        headers = dict(guard_request.headers)
        if not is_preflight(guard_request.method, headers):
            return None
        pipeline = self.security_pipeline
        if pipeline is None:
            raise RuntimeError(_PIPELINE_NOT_INITIALIZED)
        blocking = await pipeline.execute(guard_request)
        if blocking is not None:
            self._inject_cors(blocking, headers)
            return blocking
        preflight = self._cors_handler.build_preflight_response(headers)
        return TornadoGuardResponse(
            status_code=preflight.status_code,
            headers=dict(preflight.headers),
            body=preflight.body.encode("utf-8"),
        )

    async def _redis_unavailable_response(self) -> GuardResponse:
        response = await self.create_error_response(
            503, "Service temporarily unavailable"
        )
        response.headers["Retry-After"] = "5"
        return response

    async def _guard_phase(
        self, handler: RequestHandler, guard_request: TornadoGuardRequest
    ) -> GuardResponse | None:
        pipeline = self.security_pipeline
        if pipeline is None:
            raise RuntimeError(_PIPELINE_NOT_INITIALIZED)
        call_view = self._view_caller(handler)

        passthrough = await self.bypass_handler.handle_passthrough(
            guard_request, call_view
        )
        if passthrough is not None:
            return passthrough

        client_ip = await extract_client_ip(
            guard_request, self.config, self.agent_handler
        )
        route_config = self.route_resolver.get_route_config(guard_request)
        guard_request.state.route_config = route_config
        guard_request.state.client_ip = client_ip

        bypass = await self.bypass_handler.handle_security_bypass(
            guard_request, call_view, route_config
        )
        if bypass is not None:
            return bypass

        blocking = await pipeline.execute(guard_request)
        if blocking is not None:
            return blocking

        return await self._process_behavioral_usage(
            guard_request, client_ip, route_config
        )

    async def streamed_body_scan_applies(self, handler: RequestHandler) -> bool:
        pipeline = self.security_pipeline
        state = get_guard_state(handler)
        guard_request: TornadoGuardRequest | None = getattr(
            state, "guard_request", None
        )
        if (
            pipeline is None
            or guard_request is None
            or getattr(state, "is_whitelisted", False)
            or all(c.check_name != _BODY_SCAN_CHECK for c in pipeline.checks)
        ):
            return False
        route_config: RouteConfig | None = getattr(state, "route_config", None)
        scan_body = (
            self.config.detection_scan_body
            if route_config is None or route_config.detection_scan_body is None
            else route_config.detection_scan_body
        )
        if not scan_body:
            return False
        # The first pass cached the engine's own verdict on whether it scans this
        # request at all (detection off, a route decorator, a bypass), so it is read
        # back instead of re-derived.
        first_pass = await get_cached_detection_result(
            guard_request,
            route_config,
            self.config,
            self.route_resolver.should_bypass_check,
        )
        return first_pass.trigger_info not in _DETECTION_NOT_RUN

    async def streamed_body_hold_limit(self, handler: RequestHandler) -> int:
        # The bytes the engine asks a request's reader for: its inspect limit and the
        # overlap that catches a pattern straddling that limit.
        route_config = getattr(get_guard_state(handler), "route_config", None)
        content_type = handler.request.headers.get("Content-Type")
        cap = resolve_inspect_cap(self.config, route_config, content_type)
        return await capped_body_fetch_size(cap)

    async def scan_held_streamed_body(
        self, handler: RequestHandler, held: bytes
    ) -> GuardResponse | None:
        pipeline = self.security_pipeline
        if pipeline is None:
            raise RuntimeError(_PIPELINE_NOT_INITIALIZED)
        guard_request = HeldBodyRequest(handler, held)
        body_checks = [
            check for check in pipeline.checks if check.check_name in _BODY_SCAN_CHECKS
        ]
        # A pipeline of the checks that read the body, so a failing check and a
        # block go through the same error and block handling as in the first pass.
        body_pipeline = SecurityCheckPipeline(body_checks, pipeline.muted_check_logs)
        blocking = await body_pipeline.execute(guard_request)
        if blocking is not None:
            self._inject_cors(blocking, guard_request.headers)
        return blocking

    async def _process_behavioral_usage(
        self,
        guard_request: TornadoGuardRequest,
        client_ip: str,
        route_config: RouteConfig | None,
    ) -> GuardResponse | None:
        has_route_rules = route_config is not None and bool(route_config.behavior_rules)
        if not client_ip or not (has_route_rules or self._global_throttle_rules):
            return None
        return await self.behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )

    async def run_pre_processing(self, handler: RequestHandler) -> GuardResponse | None:
        host_token = hold_route_gate_host(handler.request.headers.get("Host", ""))
        signature_token = hold_route_signature(
            self._route_signatures.of(handler.application)
        )
        try:
            return await self._run_pre_processing(handler)
        finally:
            release_route_signature(signature_token)
            release_route_gate_host(host_token)

    def _adopt_settings_decorator(self, application: Application) -> None:
        # The settings path adopts like the setter; a decorator already set wins.
        declared_decorator = application.settings.get("guard_decorator")
        if self.guard_decorator is None and declared_decorator is not None:
            self.set_decorator_handler(declared_decorator)

    def _check_declared_path_params(self, application: Application) -> None:
        signature = route_signature()
        state = self._path_params_state.get(application)
        rebuilt = state is None or state.signature != signature
        if state is None or rebuilt:
            state = _PathParamsCheck(
                signature,
                declared.declared_path_param_problems(
                    application,
                    self.guard_decorator or application.settings.get("guard_decorator"),
                ),
            )
            self._path_params_state[application] = state
        report_declared_path_params(
            self.config,
            application,
            None,
            problems=state.problems,
            log_refusal=rebuilt,
        )

    async def _run_pre_processing(
        self, handler: RequestHandler
    ) -> GuardResponse | None:
        guard_request = TornadoGuardRequest(handler)
        self._adopt_settings_decorator(handler.application)
        self._check_declared_path_params(handler.application)
        try:
            await self._ensure_initialized()
        except GuardRedisError as e:
            if self.config.passive_mode:
                if _sample_init_outage_line():
                    self.logger.error(
                        "Redis unavailable during initialization: %s "
                        "(passive_mode=True, request passed through unguarded)",
                        e,
                    )
                return None
            self.logger.error("Redis unavailable during initialization: %s", e)
            unavailable = await self._redis_unavailable_response()
            self._inject_cors(unavailable, guard_request.headers)
            return unavailable

        self._populate_guard_state(guard_request, handler)
        guard_request.state.guard_request = guard_request
        guard_request.state.request_start_time = time.time()

        preflight = await self._handle_preflight(guard_request)
        if preflight is not None:
            return preflight

        early = await self._guard_phase(handler, guard_request)
        if early is not None:
            self._inject_cors(early, guard_request.headers)
            return early

        guard_request.state.guard_response_pass = True
        return None

    async def run_post_processing(self, handler: RequestHandler) -> None:
        state = get_guard_state(handler)
        guard_request: TornadoGuardRequest | None = getattr(
            state, "guard_request", None
        )
        if guard_request is None:
            return

        route_config: RouteConfig | None = getattr(state, "route_config", None)
        start_time: float = getattr(state, "request_start_time", time.time())
        response_time = time.time() - start_time

        guard_response = TornadoGuardResponse.from_handler(handler)
        before_headers = dict(guard_response.headers)
        before_body = guard_response.body

        result = await self.response_factory.process_response(
            guard_request,
            guard_response,
            response_time,
            route_config,
            process_behavioral_rules=self.behavioral_processor.process_return_rules,
            process_global_behavioral_rules=(
                self.behavioral_processor.process_global_return_rules
            ),
        )
        final = unwrap_response(result)
        self._inject_cors(final, guard_request.headers)
        if not handler._headers_written:
            sync_guard_response(handler, before_headers, before_body, final)

    async def apply_headers_before_flush(self, handler: RequestHandler) -> None:
        """Security and CORS headers for a response whose headers are about to go
        out with the first `flush()`, before the response pass can add them."""
        state = get_guard_state(handler)
        guard_request: TornadoGuardRequest = state.guard_request
        state.guard_headers_flushed = True
        guard_response = TornadoGuardResponse.from_handler(handler)
        before_headers = dict(guard_response.headers)
        factory = self.response_factory
        await factory.apply_security_headers(guard_response, guard_request.url_path)
        origin = guard_request.headers.get("origin")
        if origin:
            await factory.apply_cors_headers(guard_response, origin)
        self._inject_cors(guard_response, guard_request.headers)
        sync_guard_response(
            handler, before_headers, guard_response.body, guard_response
        )

    async def refresh_cloud_ip_ranges(self) -> None:
        if not self.config.block_cloud_providers:
            return

        cloud_manager = cloud_handler_for(self.config)
        if self.config.enable_redis and self.redis_handler:
            await cloud_manager.refresh_async(
                self.config.block_cloud_providers,
                ttl=self.config.cloud_ip_refresh_interval,
            )
        else:
            await cloud_manager.refresh(self.config.block_cloud_providers)
        self.last_cloud_ip_refresh = int(time.time())

    async def create_error_response(
        self, status_code: int, default_message: str
    ) -> GuardResponse:
        result: GuardResponse = await self.response_factory.create_error_response(
            status_code, default_message
        )
        return result

    async def reset(self) -> None:
        await self.rate_limit_handler.reset()

    async def initialize(self) -> None:
        if not self.security_pipeline:
            self._build_security_pipeline()

        await self.handler_initializer.initialize_redis_handlers()
        self.geo_ip_handler = self.handler_initializer.geo_ip_handler

        await self.handler_initializer.initialize_agent_integrations()

        if self.handler_initializer.composite_handler is not None:
            self.agent_handler = self.handler_initializer.composite_handler
            self._build_event_bus_and_contexts()
