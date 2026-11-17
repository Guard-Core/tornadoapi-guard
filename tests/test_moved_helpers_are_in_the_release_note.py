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
