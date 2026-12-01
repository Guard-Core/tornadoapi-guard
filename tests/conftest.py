from __future__ import annotations

import os
import sys
import weakref
from collections.abc import AsyncGenerator, Callable, Generator, Iterator
from typing import Any, Concatenate, NoReturn, ParamSpec

import pytest
from guard_core import _parked_records, release_app
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers import cloud_handler as cloud_handler_module
from guard_core.handlers.cloud_handler import cloud_handler
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.handlers.ipban_handler import reset_global_state
from guard_core.handlers.ipinfo_handler import IPInfoManager
from guard_core.handlers.ratelimit_handler import (
    _managers,
    _managers_lock,
    rate_limit_handler,
)
from guard_core.handlers.security_headers_handler import security_headers_manager
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig

from tests import network_guard, thread_guard
from tests.redis_isolation import (
    REDIS_PREFIX,
    REDIS_URL,
    delete_every_key_under_the_suite_prefix,
    point_security_config_defaults_at_the_test_redis,
    refuse_connections_to_the_default_redis_port,
    refused_connections,
)
from tornadoapi_guard import SecurityMiddleware

network_guard.install()
thread_guard.install()

IPINFO_TOKEN = os.getenv("IPINFO_TOKEN", "")

point_security_config_defaults_at_the_test_redis()


@pytest.fixture(scope="session", autouse=True)
def _refuse_the_default_redis_port() -> Generator[None, None, None]:
    with pytest.MonkeyPatch.context() as monkeypatch:
        refuse_connections_to_the_default_redis_port(monkeypatch)
        yield


@pytest.fixture(autouse=True)
def _no_geo_or_cloud_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """The suite never reaches ipinfo.io or a cloud provider: a download fails at
    once, as it does without a network, instead of opening a socket that outlives
    the test."""

    async def refuse_database(self: IPInfoManager) -> None:
        raise ConnectionError("the test suite has no network")

    async def refuse_ranges(provider: str) -> NoReturn:
        raise ConnectionError("the test suite has no network")

    monkeypatch.setattr(IPInfoManager, "_fetch_and_store_database", refuse_database)
    monkeypatch.setattr(cloud_handler_module, "_fetch_provider_ranges", refuse_ranges)


@pytest.fixture(autouse=True)
def refused_redis_connections() -> Generator[list[tuple[Any, ...]], None, None]:
    refused_connections.clear()
    yield refused_connections
    attempts = list(refused_connections)
    refused_connections.clear()
    assert not attempts, f"the test connected to port 6379: {attempts}"


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    terminalreporter.write_line(
        f"redis isolation: REDIS_URL={REDIS_URL} REDIS_PREFIX={REDIS_PREFIX}"
    )


def _maybe_geo_ip() -> IPInfoManager | None:
    if not IPINFO_TOKEN:
        return None
    return IPInfoManager(IPINFO_TOKEN, None)


_P = ParamSpec("_P")


def _recording_the_config_it_binds(
    original: Callable[Concatenate[HandlerInitializer, _P], None],
    bound: list[weakref.ref[SecurityConfig]],
) -> Callable[Concatenate[HandlerInitializer, _P], None]:
    def initializer(
        self: HandlerInitializer, *args: _P.args, **kwargs: _P.kwargs
    ) -> None:
        original(self, *args, **kwargs)
        bound.append(weakref.ref(self.config))

    return initializer


@pytest.fixture(autouse=True)
def _release_every_app_between_tests(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[None]:
    """HandlerInitializer binds an app's config to the engine's managers; an app
    that nothing releases keeps that binding until the collector frees it, so
    which managers the next test gets would depend on collector timing (D-317)."""
    bound: list[weakref.ref[SecurityConfig]] = []
    monkeypatch.setattr(
        HandlerInitializer,
        "__init__",
        _recording_the_config_it_binds(HandlerInitializer.__init__, bound),
    )
    yield
    for reference in bound:
        config = reference()
        if config is not None:
            release_app(config)


@pytest.fixture(autouse=True)
async def reset_state() -> AsyncGenerator[None, None]:
    await reset_global_state()
    await security_headers_manager.reset()
    original_patterns = sus_patterns_handler.patterns.copy()

    cloud_instance = cloud_handler._instance
    if cloud_instance:
        cloud_instance.ip_ranges = {"AWS": set(), "GCP": set(), "Azure": set()}
        cloud_instance.redis_handler = None
        cloud_instance._store = InMemoryCloudIpStore()

    if IPInfoManager._instance:
        if IPInfoManager._instance.reader:
            IPInfoManager._instance.reader.close()
        IPInfoManager._instance = None

    with _managers_lock:
        _managers.clear()

    yield
    sus_patterns_handler.patterns = original_patterns.copy()


@pytest.fixture(autouse=True)
async def reset_rate_limiter() -> None:
    config = SecurityConfig(geo_ip_handler=_maybe_geo_ip(), enable_redis=False)
    limiter = rate_limit_handler(config)
    await limiter.reset()


@pytest.fixture
def security_config() -> SecurityConfig:
    return SecurityConfig(
        geo_ip_handler=_maybe_geo_ip(),
        enable_redis=False,
        enable_penetration_detection=False,
        whitelist=["127.0.0.1"],
        blacklist=["192.168.1.1"],
        blocked_user_agents=[r"badbot"],
        auto_ban_threshold=3,
        auto_ban_duration=300,
        custom_error_responses={
            403: "Custom Forbidden",
            429: "Custom Too Many Requests",
        },
    )


@pytest.fixture
async def security_middleware(
    security_config: SecurityConfig,
) -> AsyncGenerator[SecurityMiddleware, None]:
    middleware = SecurityMiddleware(config=security_config)
    await middleware.initialize()
    yield middleware
    await middleware.reset()


@pytest.fixture(autouse=True)
def redis_cleanup() -> None:
    """Delete only the keys under this suite's own prefix before each test"""
    delete_every_key_under_the_suite_prefix()


@pytest.fixture(autouse=True, scope="session")
def redis_cleanup_at_session_end() -> Generator[None, None, None]:
    yield
    delete_every_key_under_the_suite_prefix()


@pytest.fixture(autouse=True)
def _no_outbound_network() -> Iterator[None]:
    network_guard.reset()
    yield
    violations = network_guard.drain()
    assert not violations, "test reached the network:\n" + "\n".join(violations)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    thread_guard.stop_the_shared_regex_pools()
    leaked = thread_guard.leaked_threads()
    if leaked:
        sys.stderr.write(f"\nthreads the tests left running: {leaked}\n")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


# A log helper of guard-core that finds neither a config nor an app scope is an
# engine entry point that runs outside both. With
# GUARD_CORE_STRICT_UNSCOPED_LOG_HELPERS=1 it raises, so such a path is found
# instead of logged by the fallback; a test can turn the switch on or off itself.
_parked_records.raise_on_unscoped_log_helpers(
    os.environ.get("GUARD_CORE_STRICT_UNSCOPED_LOG_HELPERS") == "1"
)


@pytest.fixture
def strict_unscoped_log_helpers() -> Iterator[None]:
    previous = _parked_records.raise_on_unscoped_log_helpers(True)
    yield
    _parked_records.raise_on_unscoped_log_helpers(previous)


@pytest.fixture
def fallbacks_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """The three fallbacks of guard-core's log helpers answer as if no config were
    alive: a line that a config is passed to still follows it, a line that depends
    on a fallback shows the defaults."""
    from guard_core._utils import log_privacy

    monkeypatch.setattr(log_privacy, "_strictest_live_mode", lambda: "full")
    monkeypatch.setattr(
        log_privacy, "_unscoped_privacy", lambda: log_privacy.DEFAULT_LOG_PRIVACY
    )
    monkeypatch.setattr(log_privacy, "_every_live_config_shows", lambda name: False)


@pytest.fixture(params=["fallbacks on", "fallbacks off"])
def both_fallback_states(request: pytest.FixtureRequest) -> str:
    """Runs the test twice: with the fallbacks and with all three disabled."""
    if request.param == "fallbacks off":
        request.getfixturevalue("fallbacks_disabled")
    return str(request.param)
