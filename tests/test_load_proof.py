"""Which request counts as the one that loaded a list."""

from __future__ import annotations

import pytest

from web_pilot.load_proof import Evidence, describe, is_for, left_over, templated, unmatched

V1, V2 = "DEMO-APP_V01.1_B44", "DEMO-APP_V01.1_B45"
SEEN = f"http://demo.example.com/api/8831/rows?op=list&type=1&v={V1}&page=1&orderId=7&size=20&k=12"


@pytest.mark.parametrize(
    ("change", "same"),
    [
        ({}, True),
        ({"8831": "9", "orderId=7": "orderId=8"}, True),
        ({"page=1": "page=3"}, False),
        ({"size=20": "size=50"}, False),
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
    kept = describe("s", SEEN, "application/json; charset=utf-8", {"version": V1, "batch": "1"})
    assert ("type", "1") in kept.query and kept.type == "application/json"
    (filled,) = Evidence((kept,)).filled({"version": V2, "batch": "2"}).answers
    assert is_for(filled, url) is same


@pytest.mark.parametrize(
    ("query", "kept"),
    [
        ("access_token=FAKE-1", "access_token={any}"),
        ("jwt=FAKE", "jwt={any}"),
        ("key=FAKE0a1b2c3d4e5f6a7b8", "key={any}"),
        ("code=LIST", "code=LIST"),  # the name of an operation, not a ticket
        ("code=FAKE0a1b2c3d4e5f6a7b8", "code={any}"),
        ("api=getReleaseListByVersion2", "api=getReleaseListByVersion2"),
        ("_=1766500000000&t=0.123456", "_={number}&t={number}"),
        ("t=2", "t=2"),
    ],
)
def test_secrets_are_not_written_down(query: str, kept: str) -> None:
    address = "http://demo.example.com/api/list"
    answer = describe("s", f"{address}?{query}", "", {})
    assert answer.shown() == f"{address}?{kept}"
    assert is_for(answer, f"{address}?{query}")


def test_two_requests_are_needed_for_two_answers() -> None:
    urls = [f"http://demo.example.com/part?groupId={n}" for n in (2001, 2002)]
    answers = [describe("s", u, "", {}) for u in urls]
    assert answers[0] == answers[1]
    assert not unmatched(answers, 2, lambda a, i: is_for(a, urls[i]))
    assert len(unmatched(answers, 1, lambda a, i: is_for(a, urls[i]))) == 1


def test_a_value_that_cannot_be_replaced_is_noticed() -> None:
    inputs = {"batch": "2", "order": "8831", "version": V1}
    for text in ("2", "/list?batch=2", "8831", "单 8831", V1.lower(), "/%38831"):
        assert left_over(text, inputs), text
    for text in (V1, f"/o/{V1}", "12", "88310", "查询"):
        assert not left_over(text, inputs), text


def test_short_inputs_are_only_replaced_when_they_can_mean_nothing_else() -> None:
    assert templated("B44", {"batch": "B44"}) == "{input.batch}"
    assert templated("DEMO_B44", {"batch": "B44"}) == "DEMO_{input.batch}"
    assert templated("DEMOB44", {"batch": "B44"}) == "DEMOB44"
    assert templated("1", {"batch": "1"}) == "1"
