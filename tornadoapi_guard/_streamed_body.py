from __future__ import annotations

import contextlib
import inspect
import re
import sys
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING

from guard_core.protocols.response_protocol import GuardResponse
from tornado.http1connection import HTTP1Connection
from tornado.iostream import StreamClosedError

from tornadoapi_guard.adapters import apply_guard_response, get_guard_state

if TYPE_CHECKING:
    from tornado.web import RequestHandler

    from tornadoapi_guard.middleware import SecurityMiddleware

_DataReceived = Callable[[bytes], Awaitable[None] | None]

_INT_MAX_STR_DIGITS = sys.get_int_max_str_digits()
_INT_SAFE_DIGITS = re.compile(
    rf"[0-9]{{1,{_INT_MAX_STR_DIGITS}}}" if _INT_MAX_STR_DIGITS else r"[0-9]+"
)


def streamed_body_is_declared(handler: RequestHandler) -> bool:
    headers = handler.request.headers
    declared = headers.get("Content-Length", "").strip()
    return declared != "0" and bool(declared or "Transfer-Encoding" in headers)


def declared_length_of(handler: RequestHandler) -> int | None:
    declared = handler.request.headers.get("Content-Length", "").strip()
    if _INT_SAFE_DIGITS.fullmatch(declared) is None:
        return None
    return int(declared)


class StreamedBodyGuard:
    """Holds a @stream_request_body upload until the engine has scanned it.

    Tornado runs prepare() (where the pipeline runs) before the first
    data_received(), so the body is scanned here: the chunks are held, never more
    than ``limit`` bytes, until the limit or the declared length is reached, or the
    body ends (the verb dispatch, for a chunked body that declares no length).
    Then the engine's body checks run on the held bytes. A refusal answers and
    closes before user code sees a byte; a pass replays the held chunks, in order and
    byte-identical, to the user's data_received and hands later chunks straight on.
    """

    def __init__(
        self,
        handler: RequestHandler,
        middleware: SecurityMiddleware,
        limit: int,
        data_received: _DataReceived,
    ) -> None:
        self._handler = handler
        self._middleware = middleware
        self._data_received = data_received
        self._limit = limit
        self._scan_at = min(limit, declared_length_of(handler) or limit)
        self._held: list[bytes] = []
        self._held_size = 0
        self._scanned = False
        self.refused = False

    @property
    def held_size(self) -> int:
        return self._held_size

    async def data_received(self, chunk: bytes) -> None:
        if self.refused:
            return
        if self._scanned:
            await self._deliver(chunk)
            return
        room = self._limit - self._held_size
        kept, rest = chunk[:room], chunk[room:]
        self._held.append(kept)
        self._held_size += len(kept)
        if self._held_size >= self._scan_at and await self.scan_and_release():
            if rest:
                await self._deliver(rest)

    async def scan_and_release(self) -> bool:
        """Scan what is held, then refuse or replay it. True when the body passed."""
        if self._scanned:
            return not self.refused
        self._scanned = True
        held = b"".join(self._held)
        response = await self._middleware.scan_held_streamed_body(self._handler, held)
        if response is not None:
            await self._refuse(response)
            return False
        replay, self._held = self._held, []
        self._held_size = 0
        for chunk in replay:
            await self._deliver(chunk)
        return True

    async def _deliver(self, chunk: bytes) -> None:
        pending = self._data_received(chunk)
        if inspect.isawaitable(pending):
            await pending

    async def _refuse(self, response: GuardResponse) -> None:
        self.refused = True
        self._held = []
        self._held_size = 0
        handler = self._handler
        # The refusal is a final answer, not a response to run the response pass on.
        get_guard_state(handler).guard_response_pass = False
        apply_guard_response(handler, response)
        connection = handler.request.connection
        if not isinstance(connection, HTTP1Connection):
            return
        # An empty write completes once the refusal is on the wire; then the rest of
        # the upload is not read. A connection that closes after its response
        # (Connection: close on the request) is already closed here.
        with contextlib.suppress(StreamClosedError):
            await connection.stream.write(b"")
        connection.close()
