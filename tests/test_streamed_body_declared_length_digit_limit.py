from types import SimpleNamespace
from typing import Any, cast

from tornado.httputil import HTTPHeaders

from tornadoapi_guard._streamed_body import declared_length_of


def _declared(value: str) -> int | None:
    handler = SimpleNamespace(
        request=SimpleNamespace(headers=HTTPHeaders({"Content-Length": value}))
    )
    return declared_length_of(cast(Any, handler))


def test_a_declared_length_is_its_integer() -> None:
    assert _declared(" 1234 ") == 1234


def test_a_declared_length_of_4300_digits_is_still_read() -> None:
    assert _declared("9" * 4300) == int("9" * 4300)


def test_a_declared_length_of_4301_digits_reads_as_no_length() -> None:
    assert _declared("9" * 4301) is None


def test_an_all_zero_declared_length_past_the_limit_reads_as_no_length() -> None:
    assert _declared("0" * 4301) is None
