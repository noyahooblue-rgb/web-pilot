"""WB1 / P1-WP3: a heal patch for the steps AFTER the failed one may change locators and the
expectation, nothing else; and no candidate may point at a danger element unless the original
step already needed a human."""

from __future__ import annotations

from typing import Any, cast

import pytest

from web_pilot.engine import ReasonCode
from web_pilot.flow import validate_flow_data
from web_pilot.healer import _apply_patch_to_raw
from web_pilot.snapshot import PageSnapshot

_NO_SNAPSHOT = cast(PageSnapshot, object())  # never touched: no element_id in these patches


def _raw(level: str = "write", *, confirm_on_submit: str = "human") -> dict[str, Any]:
    return {
        "name": "wb1-patch",
        "version": 1,
        "level": level,
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {},
        "steps": [
            {"id": "s1", "intent": "open", "action": "goto", "url": "{input.base_url}/form"},
            {
                "id": "s2",
                "intent": "fill",
                "action": "fill",
                "target": [{"strategy": "css", "value": "#a"}],
                "value": "x",
            },
            {
                "id": "s3",
                "intent": "submit",
                "action": "click",
                "target": [{"strategy": "text", "value": "继续"}],
                "confirm": confirm_on_submit,
            },
        ],
    }


def _apply(raw: dict[str, Any], patch: dict[str, Any]) -> tuple[Any, ReasonCode, str]:
    flow = validate_flow_data(raw)
    return _apply_patch_to_raw(raw, flow, "s1", patch, _NO_SNAPSHOT)


@pytest.mark.parametrize(
    "field,value",
    [
        ("confirm", "none"),
        ("action", "goto"),
        ("value", "changed"),
        ("url", "http://127.0.0.1/other"),
        ("retries", 9),
        ("intent", "something else"),
    ],
)
def test_following_step_patch_may_not_change_anything_but_target_and_expect(
    field: str, value: Any
) -> None:
    patched, reason, _ = _apply(_raw(), {"updated_following_steps": [{"id": "s3", field: value}]})
    assert patched is None
    assert reason == ReasonCode.INVALID_FLOW


def test_following_step_patch_with_a_brand_new_field_is_rejected() -> None:
    patched, reason, _ = _apply(
        _raw(), {"updated_following_steps": [{"id": "s2", "brand_new_field": 1}]}
    )
    assert patched is None
    assert reason == ReasonCode.INVALID_FLOW


def test_following_step_patch_may_change_target_and_expect() -> None:
    patch = {
        "updated_following_steps": [
            {
                "id": "s2",
                "target": [{"strategy": "css", "value": "#b"}],
                "expect": {"text_contains": "ok"},
            }
        ]
    }
    patched, reason, _ = _apply(_raw(), patch)
    assert reason == ReasonCode.OK, reason
    assert patched is not None
    step = patched["steps"][1]
    assert step["target"][0]["value"] == "#b"
    assert step["value"] == "x"


def test_repeating_an_unchanged_value_is_not_a_change() -> None:
    patched, reason, _ = _apply(
        _raw(),
        {
            "updated_following_steps": [
                {"id": "s3", "confirm": "human", "target": [{"strategy": "text", "value": "继续2"}]}
            ]
        },
    )
    assert reason == ReasonCode.OK, reason
    assert patched is not None


def test_following_click_candidate_with_a_danger_word_is_rejected_without_human_confirm() -> None:
    raw = _raw(confirm_on_submit="none")
    target = [{"strategy": "text", "value": "删除"}]
    patch = {"updated_following_steps": [{"id": "s3", "target": target}]}
    patched, reason, _ = _apply(raw, patch)
    assert patched is None
    assert reason == ReasonCode.DANGER_BLOCKED


def test_following_click_candidate_with_a_danger_word_is_allowed_when_a_human_confirms() -> None:
    target = [{"strategy": "text", "value": "提交"}]
    patch = {"updated_following_steps": [{"id": "s3", "target": target}]}
    patched, reason, _ = _apply(_raw(confirm_on_submit="human"), patch)
    assert reason == ReasonCode.OK, reason
    assert patched is not None


def test_failed_step_candidate_with_a_danger_word_is_rejected_in_a_write_flow_too() -> None:
    raw = _raw(confirm_on_submit="none")
    raw["steps"][0] = {
        "id": "s1",
        "intent": "click",
        "action": "click",
        "target": [{"strategy": "text", "value": "打开"}],
    }
    flow = validate_flow_data(raw)
    patched, reason, _ = _apply_patch_to_raw(
        raw, flow, "s1", {"target": [{"strategy": "text", "value": "发布"}]}, _NO_SNAPSHOT
    )
    assert patched is None
    assert reason == ReasonCode.DANGER_BLOCKED
