from __future__ import annotations

from typing import TYPE_CHECKING

from guard_core.core.behavioral import BehavioralContext, BehavioralProcessor
from guard_core.core.bypass import BypassContext, BypassHandler
from guard_core.core.events import MetricsCollector, SecurityEventBus
from guard_core.core.responses import ErrorResponseFactory, ResponseContext
from guard_core.core.validation import RequestValidator, ValidationContext

if TYPE_CHECKING:
    from tornadoapi_guard.middleware import SecurityMiddleware


def build_event_bus_and_contexts(middleware: SecurityMiddleware) -> None:
    if middleware.handler_initializer.composite_handler is not None:
        middleware.event_bus = middleware.handler_initializer.build_event_bus(
            geo_ip_handler=middleware.geo_ip_handler
        )
        middleware.metrics_collector = (
            middleware.handler_initializer.build_metrics_collector()
        )
    else:
        middleware.event_bus = SecurityEventBus(
            middleware.agent_handler, middleware.config, middleware.geo_ip_handler
        )
        middleware.metrics_collector = MetricsCollector(
            middleware.agent_handler, middleware.config
        )

    response_context = ResponseContext(
        config=middleware.config,
        logger=middleware.logger,
        metrics_collector=middleware.metrics_collector,
        agent_handler=middleware.agent_handler,
        redis_handler=middleware.redis_handler,
        guard_decorator=middleware.guard_decorator,
        response_factory=middleware._guard_response_factory,
    )
    middleware.response_factory = ErrorResponseFactory(response_context)

    validation_context = ValidationContext(
        config=middleware.config,
        logger=middleware.logger,
        event_bus=middleware.event_bus,
    )
    middleware.validator = RequestValidator(validation_context)

    bypass_context = BypassContext(
        config=middleware.config,
        logger=middleware.logger,
        event_bus=middleware.event_bus,
        route_resolver=middleware.route_resolver,
        response_factory=middleware.response_factory,
        validator=middleware.validator,
    )
    middleware.bypass_handler = BypassHandler(bypass_context)

    behavioral_context = BehavioralContext(
        config=middleware.config,
        logger=middleware.logger,
        event_bus=middleware.event_bus,
        guard_decorator=middleware.guard_decorator,
        behavior_tracker=middleware.handler_initializer.behavior_tracker,
        middleware=middleware,
    )
    middleware.behavioral_processor = BehavioralProcessor(behavioral_context)
    middleware._global_throttle_rules = any(
        rule.action == "throttle" for rule in middleware.config.global_behavior_rules
    )


def build_security_pipeline(middleware: SecurityMiddleware) -> None:
    from guard_core.core.checks import build_default_pipeline

    pipeline = build_default_pipeline(middleware)
    middleware.security_pipeline = pipeline
    middleware.logger.info(
        f"Security pipeline initialized with {len(pipeline)} checks: "
        f"{pipeline.get_check_names()}"
    )
