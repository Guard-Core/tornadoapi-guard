from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest
import tornado.httpserver
import tornado.netutil
import tornado.web
from guard_core.adapter_support import capped_body_fetch_size
from guard_core.models import SecurityConfig
from tornado.web import stream_request_body

from tornadoapi_guard import SecurityHandler, SecurityMiddleware
from tornadoapi_guard._streamed_body import StreamedBodyGuard
from tornadoapi_guard.adapters import TornadoGuardResponse

ATTACK = b"q=' OR 1=1 UNION SELECT password FROM users --"
INSPECT_BYTES = 1024
CLEAN = b"abcdefghijklmnopqrstuvwxyz0123456789 "

Log = list[tuple[str, bytes | None]]


@stream_request_body
class Upload(SecurityHandler):
    def initialize(self, log: Log) -> None:
        self.log = log

    def data_received(self, chunk: bytes) -> None:
        self.log.append(("chunk", chunk))

    async def post(self) -> None:
        self.log.append(("post", None))
        self.write("done")


@stream_request_body
class SlowUpload(SecurityHandler):
    """data_received returns an awaitable: tornado's flow control."""

    def initialize(self, log: Log) -> None:
        self.log = log

    async def data_received(self, chunk: bytes) -> None:
        self.log.append(("start", chunk))
        await asyncio.sleep(0.005)
        self.log.append(("end", chunk))

    async def post(self) -> None:
        self.write("done")


@stream_request_body
class Probe(SecurityHandler):
    def initialize(self, log: Log) -> None:
        self.log = log

    def data_received(self, chunk: bytes) -> None:
        self.log.append(("chunk", chunk))

    async def post(self) -> None:
        guarded = "data_received" in vars(self)
        self.write("guarded" if guarded else "untouched")


@stream_request_body
class SyncVerbUpload(SecurityHandler):
    def initialize(self, log: Log) -> None:
        self.log = log

    def data_received(self, chunk: bytes) -> None:
        self.log.append(("chunk", chunk))

    def post(self) -> None:
        self.write("sync")


Serve = Callable[..., Awaitable[tuple[int, Log]]]


@pytest.fixture
async def serve() -> AsyncGenerator[Serve, None]:
    servers: list[tornado.httpserver.HTTPServer] = []

    async def start(**overrides: Any) -> tuple[int, Log]:
        settings: dict[str, Any] = {
            "enable_redis": False,
            "enable_rate_limiting": False,
            "enable_ip_banning": False,
            "ban_on_hostile_signals": False,
            "detection_max_body_inspect_bytes": INSPECT_BYTES,
        }
        middleware = SecurityMiddleware(
            config=SecurityConfig(**{**settings, **overrides})
        )
        await middleware.initialize()
        log: Log = []
        app = tornado.web.Application(
            [
                (r"/upload", Upload, {"log": log}),
                (r"/slow", SlowUpload, {"log": log}),
                (r"/probe", Probe, {"log": log}),
                (r"/sync", SyncVerbUpload, {"log": log}),
            ],
            security_middleware=middleware,
        )
        sockets = tornado.netutil.bind_sockets(0, "127.0.0.1")
        server = tornado.httpserver.HTTPServer(app)
        server.add_sockets(sockets)
        servers.append(server)
        return int(sockets[0].getsockname()[1]), log

    yield start
    for server in servers:
        server.stop()


async def post(
    port: int,
    pieces: list[bytes],
    *,
    path: str = "/upload",
    chunked: bool = False,
) -> tuple[int, bytes]:
    """POST the pieces as separate writes, with a pause so each is its own chunk."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    head = f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\n"
    head += (
        "Transfer-Encoding: chunked\r\n"
        if chunked
        else f"Content-Length: {sum(len(p) for p in pieces)}\r\n"
    )
    try:
        writer.write(head.encode() + b"Connection: close\r\n\r\n")
        for piece in pieces:
            writer.write(b"%x\r\n%b\r\n" % (len(piece), piece) if chunked else piece)
            await writer.drain()
            await asyncio.sleep(0.01)
        if chunked:
            writer.write(b"0\r\n\r\n")
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    response = await reader.read()
    writer.close()
    status = int(response.split(b" ", 2)[1])
    return status, response.partition(b"\r\n\r\n")[2]


def received(log: Log) -> bytes:
    return b"".join(chunk or b"" for kind, chunk in log if kind == "chunk")


async def test_a_malicious_streamed_body_is_refused_before_the_handler_sees_a_byte(
    serve: Serve,
) -> None:
    port, log = await serve()
    status, _ = await post(port, [ATTACK])
    assert status == 400
    assert log == []


async def test_a_malicious_chunk_after_clean_ones_is_refused_before_any_is_seen(
    serve: Serve,
) -> None:
    port, log = await serve()
    status, _ = await post(port, [b"a" * 100, b"b" * 100, ATTACK])
    assert status == 400
    assert log == []


@pytest.mark.parametrize("size", [1, 7, 100, 700])
async def test_a_clean_streamed_upload_arrives_byte_identical(
    serve: Serve, size: int
) -> None:
    port, log = await serve()
    body = CLEAN * 8
    pieces = [body[i : i + size] for i in range(0, len(body), size)]
    status, answer = await post(port, pieces)
    assert (status, answer) == (200, b"done")
    assert received(log) == body
    assert log[-1] == ("post", None)


async def test_a_clean_upload_past_the_limit_and_one_chunk_larger_arrives_whole(
    serve: Serve,
) -> None:
    port, log = await serve(fail_secure=False)
    limit = await capped_body_fetch_size(INSPECT_BYTES)
    body = CLEAN * 100
    assert len(body) > 2 * limit
    status, _ = await post(port, [body])
    assert status == 200
    assert received(log) == body


async def test_a_clean_upload_in_many_chunks_past_the_limit_arrives_whole(
    serve: Serve,
) -> None:
    port, log = await serve(fail_secure=False)
    body = CLEAN * 100
    status, _ = await post(port, [body[i : i + 500] for i in range(0, len(body), 500)])
    assert status == 200
    assert received(log) == body


@pytest.mark.parametrize("pieces", [[b"x" * 40], [b"x" * 10, b"y" * 10, b"z" * 10]])
async def test_a_clean_chunked_body_shorter_than_the_limit_arrives_before_the_verb(
    serve: Serve, pieces: list[bytes]
) -> None:
    port, log = await serve()
    status, _ = await post(port, pieces, chunked=True)
    assert status == 200
    assert received(log) == b"".join(pieces)
    assert log[-1] == ("post", None)


async def test_a_malicious_chunked_body_is_refused_before_the_verb_runs(
    serve: Serve,
) -> None:
    port, log = await serve()
    status, _ = await post(port, [b"a" * 10, ATTACK], chunked=True)
    assert status == 400
    assert log == []


async def test_a_data_received_that_returns_an_awaitable_is_awaited_in_order(
    serve: Serve,
) -> None:
    port, log = await serve()
    pieces = [bytes([65 + i]) * 30 for i in range(6)]
    status, _ = await post(port, pieces, path="/slow", chunked=True)
    assert status == 200
    expected = [(kind, piece) for piece in pieces for kind in ("start", "end")]
    assert log == expected


async def test_held_bytes_never_exceed_the_limit(
    serve: Serve, monkeypatch: pytest.MonkeyPatch
) -> None:
    sizes: list[int] = []
    original = StreamedBodyGuard.data_received

    async def watch(self: StreamedBodyGuard, chunk: bytes) -> None:
        await original(self, chunk)
        sizes.append(self.held_size)

    monkeypatch.setattr(StreamedBodyGuard, "data_received", watch)
    port, log = await serve(fail_secure=False)
    limit = await capped_body_fetch_size(INSPECT_BYTES)
    body = CLEAN * 100
    status, _ = await post(port, [body[i : i + 300] for i in range(0, len(body), 300)])
    assert status == 200
    assert received(log) == body
    assert max(sizes) <= limit
    assert sizes[0] == 300


async def test_passive_mode_logs_the_attack_and_replays_the_body(
    serve: Serve,
) -> None:
    port, log = await serve(passive_mode=True)
    status, _ = await post(port, [b"a" * 20, ATTACK])
    assert status == 200
    assert received(log) == b"a" * 20 + ATTACK


async def test_detection_off_leaves_the_stream_untouched(serve: Serve) -> None:
    port, log = await serve(enable_penetration_detection=False)
    status, answer = await post(port, [ATTACK], path="/probe")
    assert (status, answer) == (200, b"untouched")
    assert received(log) == ATTACK


async def test_detection_on_guards_the_stream(serve: Serve) -> None:
    port, _ = await serve()
    status, answer = await post(port, [b"x" * 20], path="/probe")
    assert (status, answer) == (200, b"guarded")


async def test_a_body_past_the_limit_is_refused_like_every_adapter_does(
    serve: Serve,
) -> None:
    # The engine never passes a body past the inspect limit unscanned: under
    # fail_secure (the default) a clean prefix gets the body-read failure, 400.
    port, log = await serve()
    status, _ = await post(port, [CLEAN * 100])
    assert status == 400
    assert log == []


class _FakeHandler:
    """Just enough of a RequestHandler for the guard's refusal path."""

    def __init__(self) -> None:
        self.request = SimpleNamespace(connection=object(), headers={})
        self.finished = False

    def clear(self) -> None:
        pass

    def set_status(self, status: int) -> None:
        pass

    def set_header(self, name: str, value: str) -> None:
        pass

    def write(self, chunk: bytes) -> None:
        pass

    def finish(self) -> None:
        self.finished = True


class _RefusingMiddleware:
    async def scan_held_streamed_body(
        self, handler: object, held: bytes
    ) -> TornadoGuardResponse:
        return TornadoGuardResponse(400, {}, b"no")


async def test_a_chunk_that_arrives_after_a_refusal_is_dropped() -> None:
    delivered: list[bytes] = []
    handler = _FakeHandler()
    guard = StreamedBodyGuard(
        cast(Any, handler), cast(Any, _RefusingMiddleware()), 100, delivered.append
    )
    await guard.data_received(b"x" * 100)
    await guard.data_received(b"after")
    assert (guard.refused, handler.finished, delivered) == (True, True, [])
    assert guard.held_size == 0


async def test_a_synchronous_verb_runs_after_the_scan(serve: Serve) -> None:
    port, log = await serve()
    status, answer = await post(port, [b"x" * 20], path="/sync")
    assert (status, answer) == (200, b"sync")
    assert received(log) == b"x" * 20


async def test_a_whitelisted_client_streams_untouched(serve: Serve) -> None:
    port, _ = await serve(whitelist=["127.0.0.1"], whitelist_access_only=False)
    status, answer = await post(port, [ATTACK], path="/probe")
    assert (status, answer) == (200, b"untouched")


async def test_scan_body_off_streams_untouched(serve: Serve) -> None:
    port, _ = await serve(detection_scan_body=False)
    status, answer = await post(port, [ATTACK], path="/probe")
    assert (status, answer) == (200, b"untouched")


async def test_the_body_scan_needs_the_pipeline() -> None:
    middleware = SecurityMiddleware(config=SecurityConfig(enable_redis=False))
    with pytest.raises(RuntimeError):
        await middleware.scan_held_streamed_body(cast(Any, _FakeHandler()), b"")
