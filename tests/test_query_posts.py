"""POST from a readonly flow: only to an address a person confirmed, and only to query."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from web_pilot.flow import FlowValidationError, validate_flow_data
from web_pilot.net_guard import LoginPolicy

LIST = "http://demo.example.com:8080/api/orders/list"


def flow(*urls: str, level: str = "readonly") -> dict[str, Any]:
    return {
        "name": "demo",
        "version": 1,
        "level": level,
        "sites": ["demo.example.com"],
        "query_posts": list(urls),
        "steps": [
            {"id": "a", "intent": "x", "action": "goto", "url": "http://demo.example.com:8080/"}
        ],
    }


def test_a_confirmed_address_is_kept() -> None:
    assert validate_flow_data(flow(LIST)).query_posts == (LIST,)


@pytest.mark.parametrize(
    "url",
    [
        "http://demo.example.com:8080/api/orders/delete",
        "http://demo.example.com:8080/api/%64elete",
        "http://demo.example.com:8080/api/../admin",
        "http://demo.example.com:8080/api/list?do=1",
        "http://user:pw@demo.example.com:8080/api/list",
        "http://other.example.com/api/list",
        "/api/list",
        "http://demo.example.com:8080/a b",
    ],
)
def test_an_unsafe_address_is_refused(url: str) -> None:
    with pytest.raises(FlowValidationError):
        validate_flow_data(flow(url))


def test_a_write_flow_has_no_confirmed_queries() -> None:
    with pytest.raises(FlowValidationError, match="readonly"):
        validate_flow_data(flow(LIST, level="write"))


@pytest.mark.parametrize(
    ("change", "passes"),
    [
        ({}, True),
        ({"url": f"{LIST}?page=2"}, True),
        ({"post_data_buffer": b'{"updateTime":"desc","status":1}'}, True),
        ({"url": f"{LIST}/1"}, False),
        ({"url": LIST.replace(":8080", "")}, False),
        ({"method": "PUT"}, False),
        ({"method": "DELETE"}, False),
        ({"headers": {"x-http-method-override": "DELETE"}}, False),
        ({"post_data_buffer": b'{"query":"mutation { x }"}'}, False),
        ({"post_data_buffer": b'{"action":"DELETE","id":1}'}, False),
    ],
)
def test_only_the_query_itself_goes_out(change: dict[str, Any], passes: bool) -> None:
    request = {"method": "POST", "url": LIST, "headers": {}, "post_data_buffer": b"{}"} | change
    policy = LoginPolicy()
    assert policy.allows_query(SimpleNamespace(**request), frozenset({LIST})) is passes
    assert len(policy.allowed) == passes
