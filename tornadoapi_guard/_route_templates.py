from __future__ import annotations

import os
import weakref
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from guard_core.adapter_support import Problem
from guard_core.core.checks.route_prefixes import regex_route_prefix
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

from tornadoapi_guard._route_gate_host import route_gate_host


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


def handlers_reached_by(
    application: Application, path: str
) -> tuple[tuple[tuple[type, str], tuple[tuple[str, str], ...]], ...]:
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


def static_file_is_served(application: Application, path: str) -> bool:
    request = HTTPServerRequest(
        start_line=RequestStartLine("GET", path, "HTTP/1.1"),
        headers=HTTPHeaders({"Host": route_gate_host()}),
        connection=_NoConnection(),
    )
    delegate = application.find_handler(request)
    handler_class = getattr(delegate, "handler_class", None)
    if not (
        isinstance(handler_class, type) and issubclass(handler_class, StaticFileHandler)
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
