"""Which request counts as the one that loaded a list."""

from __future__ import annotations

import pytest

from web_pilot.load_proof import Evidence, describe, is_for, templated

V1, V2 = "DEMO-APP_V01.1_B44", "DEMO-APP_V01.1_B45"
SEEN = f"http://demo.example.com/api/8831/rows?op=list&type=1&v={V1}&page=1&orderId=7&size=20&k=12"


@pytest.mark.parametrize(
    ("change", "same"),
    [
        ({}, True),
        ({"8831": "9", "page=1": "page=3", "orderId=7": "orderId=8", "size=20": "size=50"}, True),
        ({"op=list": "op=dict"}, False),
        ({"type=1": "type=2"}, False),
        ({"k=12": "k=13"}, False),
        ({V2: V1}, False),
        ({"8831": "x"}, False),
        ({"/rows": "/rows/1"}, False),
        ({"&k=12": ""}, False),
        ({"&k=12": "&k=12&z=1"}, False),
        ({"demo.example": "other.example"}, False),
    ],
)
def test_what_may_differ(change: dict[str, str], same: bool) -> None:
    url = SEEN.replace(V1, V2)
    for old, new in change.items():
        url = url.replace(old, new)
    kept = describe(SEEN, "application/json; charset=utf-8", {"version": V1, "batch": "1"})
    assert ("type", "1") in kept.query and kept.type == "application/json"
    (filled,) = Evidence("s", (kept,)).filled({"version": V2, "batch": "2"}).answers
    assert is_for(filled, url) is same


def test_short_inputs_are_only_replaced_when_they_can_mean_nothing_else() -> None:
    assert templated("B44", {"batch": "B44"}) == "{input.batch}"
    assert templated("DEMO_B44", {"batch": "B44"}) == "DEMO_B44"
    assert templated("1", {"batch": "1"}) == "1"
