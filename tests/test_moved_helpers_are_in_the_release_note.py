import importlib
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_MOVED_TO_ROUTE_RESOLUTION = [
    "_NestedRules",
    "_NoConnection",
    "_ROUTE_TEMPLATE_CACHE_SIZE",
    "_ROUTE_TEMPLATE_KEY_MAX_LENGTH",
    "_RouteSignature",
    "_bounded_key_part",
    "_matched_template",
    "_nested_rules",
    "_path_params",
    "_rule_prefixes",
    "_walk_route_signature",
]


def _unreleased(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text.split("Unreleased\n----------\n", 1)[1].split("\n___\n", 1)[0]


@pytest.mark.parametrize("name", _MOVED_TO_ROUTE_RESOLUTION)
def test_a_helper_that_left_the_middleware_module_is_named_in_both_release_notes(
    name: str,
) -> None:
    middleware = importlib.import_module("tornadoapi_guard.middleware")
    moved_to = importlib.import_module("tornadoapi_guard._route_templates")

    assert hasattr(moved_to, name)
    assert not hasattr(middleware, name)
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        assert f"`{name}`" in _unreleased(_ROOT / notes), notes


# Every public or private name the middleware module held before the split (the
# release's base), so the diff against its namespace now covers all of them, not a
# hand-kept list of the helpers.
_BASE_MODULE_NAMES = frozenset(
    {
        "AgentHandlerProtocol",
        "Application",
        "Awaitable",
        "BaseSecurityDecorator",
        "BehavioralContext",
        "BehavioralProcessor",
        "BypassContext",
        "BypassHandler",
        "Callable",
        "CorsHandler",
        "ErrorHandler",
        "ErrorResponseFactory",
        "GuardRedisError",
        "GuardRequest",
        "GuardResponse",
        "HTTPConnection",
        "HTTPError",
        "HTTPHeaders",
        "HTTPServerRequest",
        "HandlerInitializer",
        "HeldBodyRequest",
        "Iterable",
        "JsonValue",
        "Mapping",
        "MetricsCollector",
        "OrderedDict",
        "Problem",
        "RateLimitManager",
        "RequestHandler",
        "RequestStartLine",
        "RequestValidator",
        "ResponseContext",
        "RouteConfig",
        "RouteConfigResolver",
        "RoutingContext",
        "Rule",
        "SecurityCheckPipeline",
        "SecurityConfig",
        "SecurityEventBus",
        "SecurityMiddleware",
        "Sequence",
        "StaticFileHandler",
        "TYPE_CHECKING",
        "TornadoGuardRequest",
        "TornadoGuardResponse",
        "TornadoResponseFactory",
        "ValidationContext",
        "_BODY_SCAN_CHECK",
        "_BODY_SCAN_CHECKS",
        "_DETECTION_NOT_RUN",
        "_INIT_OUTAGE_SAMPLE_KEY",
        "_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS",
        "_NestedRules",
        "_NoConnection",
        "_PIPELINE_NOT_INITIALIZED",
        "_PathParamsCheck",
        "_ROUTE_TEMPLATE_CACHE_SIZE",
        "_ROUTE_TEMPLATE_KEY_MAX_LENGTH",
        "_RouteSignature",
        "_RouteSignatures",
        "_bounded_key_part",
        "_init_outage_lock",
        "_init_outage_samples",
        "_load_agent_handler_class",
        "_matched_template",
        "_nested_rules",
        "_path_params",
        "_rule_prefixes",
        "_sample_init_outage_line",
        "_walk_route_signature",
        "annotations",
        "apply_security_headers_settings",
        "asyncio",
        "capped_body_fetch_size",
        "cloud_handler_for",
        "dataclass",
        "declared",
        "extract_client_ip",
        "get_cached_detection_result",
        "get_guard_state",
        "hold_route_gate_host",
        "hold_route_signature",
        "initialize_agent_handler",
        "inspect",
        "is_preflight",
        "merge_vary",
        "observe_sampled_key",
        "os",
        "regex_route_prefix",
        "release_route_gate_host",
        "release_route_signature",
        "report_declared_path_params",
        "resolve_inspect_cap",
        "route_gate_host",
        "route_signature",
        "security_headers_manager",
        "setup_custom_logging",
        "sync_guard_response",
        "threading",
        "time",
        "unwrap_response",
        "weakref",
    }
)
# Annotation-only typing imports are not helpers a caller patches: the release notes
# exclude them by this rule, and the rule only holds while each one really is gone.
_TYPING_RE_EXPORTS = frozenset({"Iterable", "Sequence"})


def _lost_names() -> set[str]:
    middleware = importlib.import_module("tornadoapi_guard.middleware")
    return {name for name in _BASE_MODULE_NAMES if not hasattr(middleware, name)}


def test_every_name_the_middleware_module_lost_is_named_or_a_typing_re_export() -> None:
    lost = _lost_names() - _TYPING_RE_EXPORTS
    assert lost
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        text = _unreleased(_ROOT / notes)
        missing = sorted(name for name in lost if f"`{name}`" not in text)
        assert not missing, (notes, missing)


def test_the_typing_exclusion_names_only_names_the_module_really_lost() -> None:
    assert _TYPING_RE_EXPORTS <= _lost_names()
    for notes in ("CHANGELOG.md", "docs/release-notes.md"):
        assert "typing re-export" in _unreleased(_ROOT / notes)
