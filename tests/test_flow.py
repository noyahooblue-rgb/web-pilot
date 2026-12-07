"""W-02 acceptance tests: flow YAML schema, semantic validation, and flow diff."""

from __future__ import annotations

from typing import Any

import pytest

from web_pilot.flow import FlowValidationError, diff_flows, validate_flow_data


def _base_valid_flow(level: str = "write") -> dict[str, Any]:
    return {
        "name": "demo-flow",
        "version": 1,
        "level": level,
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string", "env_name": "string"},
        "outputs": {"rows": "{steps.s2.out}"},
        "steps": [
            {
                "id": "s1",
                "intent": "打开列表页",
                "action": "goto",
                "url": "{input.base_url}/list?page=1",
            },
            {
                "id": "s2",
                "intent": "读取表格",
                "action": "read_table",
                "target": [{"strategy": "test_id", "value": "items-table"}],
                "max_pages": 3,
            },
        ],
    }


def test_valid_flows_pass() -> None:
    f_ro = validate_flow_data(_base_valid_flow("readonly"))
    assert f_ro.level == "readonly"
    assert len(f_ro.steps) == 2

    f_wr = validate_flow_data(_base_valid_flow("write"))
    assert f_wr.level == "write"


def test_rejects_plaintext_password_in_login_and_fill() -> None:
    d1 = _base_valid_flow("write")
    d1["steps"].insert(
        0,
        {
            "id": "bad_login",
            "intent": "登录",
            "action": "login",
            "username": "demo",
            "password": "literal-not-allowed",
        },
    )
    with pytest.raises(FlowValidationError) as exc1:
        validate_flow_data(d1)
    assert exc1.value.step_id == "bad_login"

    d2 = _base_valid_flow("write")
    d2["steps"].append(
        {
            "id": "bad_fill_pw",
            "intent": "填写口令",
            "action": "fill",
            "target": [{"strategy": "label", "value": "口令"}],
            "value": "literal-secret",
        }
    )
    with pytest.raises(FlowValidationError) as exc2:
        validate_flow_data(d2)
    assert exc2.value.step_id == "bad_fill_pw"


def test_rejects_undefined_input_and_future_step_ref() -> None:
    d1 = _base_valid_flow("readonly")
    d1["steps"][0]["url"] = "{input.missing_var}/list"
    with pytest.raises(FlowValidationError) as exc1:
        validate_flow_data(d1)
    assert exc1.value.step_id == "s1"

    d2 = _base_valid_flow("write")
    d2["steps"].insert(
        0,
        {
            "id": "s0",
            "intent": "引用尚未执行的步骤",
            "action": "fill",
            "target": [{"strategy": "css", "value": "#env_name"}],
            "value": "{steps.s2.out}",
        },
    )
    with pytest.raises(FlowValidationError) as exc2:
        validate_flow_data(d2)
    assert exc2.value.step_id == "s0"


def test_rejects_empty_sites_and_readonly_write_steps() -> None:
    d1 = _base_valid_flow("readonly")
    d1["sites"] = []
    with pytest.raises(FlowValidationError):
        validate_flow_data(d1)

    d2 = _base_valid_flow("readonly")
    d2["steps"].append(
        {
            "id": "ro_confirm",
            "intent": "越权确认",
            "action": "click",
            "target": [{"strategy": "css", "value": "#btn-ok"}],
            "confirm": "human",
        }
    )
    with pytest.raises(FlowValidationError) as exc2:
        validate_flow_data(d2)
    assert exc2.value.step_id == "ro_confirm"

    d3 = _base_valid_flow("readonly")
    d3["steps"].append(
        {
            "id": "ro_danger",
            "intent": "越权点击执行",
            "action": "click",
            "target": [{"strategy": "role", "role": "button", "name": "执行"}],
        }
    )
    with pytest.raises(FlowValidationError) as exc3:
        validate_flow_data(d3)
    assert exc3.value.step_id == "ro_danger"


def test_diff_flows_detects_add_remove_modify() -> None:
    old_data = _base_valid_flow("write")
    old_flow = validate_flow_data(old_data)

    new_data = _base_valid_flow("write")
    new_data["version"] = 2
    # Remove s2, modify s1 intent, add s3
    new_data["outputs"] = {}
    new_data["steps"] = [
        {
            "id": "s1",
            "intent": "打开首页清单",
            "action": "goto",
            "url": "{input.base_url}/list?page=1",
        },
        {
            "id": "s3",
            "intent": "打开表单页",
            "action": "goto",
            "url": "{input.base_url}/form",
        },
    ]
    new_flow = validate_flow_data(new_data)

    diff = diff_flows(old_flow, new_flow)
    assert [c.step_id for c in diff.added] == ["s3"]
    assert [c.step_id for c in diff.removed] == ["s2"]
    assert [c.step_id for c in diff.modified] == ["s1"]
    assert "intent" in diff.modified[0].changed_fields
