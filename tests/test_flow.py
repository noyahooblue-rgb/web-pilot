"""W-02 acceptance tests: flow schema, per-category invalid flow errors, danger guard, and diff."""

from __future__ import annotations

from typing import Any

import pytest

from web_pilot.flow import (
    DEFAULT_DANGER_KEYWORDS,
    FlowValidationError,
    diff_flows,
    load_flow,
    validate_flow_data,
)


def _valid_readonly_flow() -> dict[str, Any]:
    return {
        "name": "demo-read-list",
        "version": 1,
        "level": "readonly",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "steps": [
            {
                "id": "open_list",
                "intent": "打开虚构列表页",
                "action": "goto",
                "url": "{input.base_url}/list",
            },
            {
                "id": "read_rows",
                "intent": "读取表格",
                "action": "read_table",
                "target": [{"strategy": "css", "value": "#items-table"}],
                "output_key": "rows",
            },
        ],
    }


def _valid_write_flow() -> dict[str, Any]:
    return {
        "name": "demo-submit-form",
        "version": 1,
        "level": "write",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string", "env_name": "string"},
        "steps": [
            {
                "id": "do_login",
                "intent": "账号口令登录",
                "action": "login",
                "url": "{input.base_url}/login",
                "username": "{cred:demo.user}",
                "password": "{cred:demo.password}",
                "username_target": [{"strategy": "label", "value": "账号"}],
                "password_target": [{"strategy": "label", "value": "口令"}],
                "submit_target": [{"strategy": "role", "role": "button", "name": "登录"}],
            },
            {
                "id": "fill_env",
                "intent": "填写环境名",
                "action": "fill",
                "target": [{"strategy": "label", "value": "环境名"}],
                "value": "{input.env_name}",
            },
            {
                "id": "click_exec",
                "intent": "点击执行按钮",
                "action": "click",
                "target": [{"strategy": "role", "role": "button", "name": "执行"}],
                "confirm": "human",
            },
        ],
    }


def test_valid_readonly_and_write_flows_pass() -> None:
    ro = validate_flow_data(_valid_readonly_flow())
    wr = validate_flow_data(_valid_write_flow())
    assert ro.level == "readonly"
    assert wr.level == "write"
    assert wr.name == "demo-submit-form"
    assert callable(load_flow)
    assert len(wr.steps) == 3


def test_invalid_flow_plaintext_password_in_login_reports_step_id() -> None:
    bad_login = _valid_write_flow()
    bad_login["steps"][0]["password"] = "not-a-cred-ref"
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(bad_login)
    assert exc.value.step_id == "do_login"


def test_invalid_flow_plaintext_secret_in_fill_reports_step_id() -> None:
    bad_fill = _valid_write_flow()
    bad_fill["steps"][1] = {
        "id": "fill_secret",
        "intent": "填写口令字段",
        "action": "fill",
        "target": [{"strategy": "label", "value": "口令"}],
        "value": "raw-secret-123",
    }
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(bad_fill)
    assert exc.value.step_id == "fill_secret"


def test_invalid_flow_undefined_input_variable_reports_step_id() -> None:
    bad_input = _valid_readonly_flow()
    bad_input["steps"][0]["url"] = "{input.missing_var}/list"
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(bad_input)
    assert exc.value.step_id == "open_list"


def test_invalid_flow_future_step_output_reference_reports_step_id() -> None:
    bad_step_ref = _valid_readonly_flow()
    bad_step_ref["steps"][0]["url"] = "{step.rows}/list"
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(bad_step_ref)
    assert exc.value.step_id == "open_list"


def test_invalid_flow_empty_sites_allowlist_rejected() -> None:
    empty_sites = _valid_readonly_flow()
    empty_sites["sites"] = []
    with pytest.raises(FlowValidationError):
        validate_flow_data(empty_sites)


def test_invalid_flow_readonly_with_confirm_human_write_step_reports_step_id() -> None:
    ro_confirm = _valid_readonly_flow()
    ro_confirm["steps"].append(
        {
            "id": "bad_write",
            "intent": "尝试带确认的写操作",
            "action": "click",
            "target": [{"strategy": "css", "value": "#next-page"}],
            "confirm": "human",
        }
    )
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(ro_confirm)
    assert exc.value.step_id == "bad_write"


def test_invalid_flow_readonly_with_danger_keyword_click_reports_step_id() -> None:
    ro_danger = _valid_readonly_flow()
    ro_danger["steps"].append(
        {
            "id": "bad_click",
            "intent": "点击执行",
            "action": "click",
            "target": [{"strategy": "role", "role": "button", "name": "执行"}],
        }
    )
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(ro_danger)
    assert exc.value.step_id == "bad_click"


def test_danger_keywords_cannot_remove_defaults() -> None:
    # Even if a flow adds custom danger words or tries to override, defaults stay enforced.
    raw = _valid_readonly_flow()
    raw["extra_danger_keywords"] = ["销毁"]
    flow = validate_flow_data(raw)
    for default_kw in DEFAULT_DANGER_KEYWORDS:
        assert default_kw in flow.danger_keywords
    assert "销毁" in flow.danger_keywords

    # Passing a reduced danger_keywords list is rejected by schema (additionalProperties=False)
    tampered = _valid_readonly_flow()
    tampered["danger_keywords"] = ["仅保留这一条"]
    with pytest.raises(FlowValidationError):
        validate_flow_data(tampered)

    # Confirm default keyword "Delete" still blocks in readonly flow even with extra_danger_keywords
    ro_with_extra = _valid_readonly_flow()
    ro_with_extra["extra_danger_keywords"] = ["销毁"]
    ro_with_extra["steps"].append(
        {
            "id": "try_delete",
            "intent": "尝试删除",
            "action": "click",
            "target": [{"strategy": "role", "role": "button", "name": "Delete"}],
        }
    )
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(ro_with_extra)
    assert exc.value.step_id == "try_delete"


def test_diff_flows_detects_added_step() -> None:
    f1 = validate_flow_data(_valid_readonly_flow())
    raw2 = _valid_readonly_flow()
    raw2["steps"].append(
        {
            "id": "extra_wait",
            "intent": "等待详情加载",
            "action": "wait_for",
            "target": [{"strategy": "css", "value": "#items-table"}],
        }
    )
    f2 = validate_flow_data(raw2)
    diffs = {d.step_id: d.kind for d in diff_flows(f1, f2).changes}
    assert diffs == {"extra_wait": "added"}


def test_diff_flows_detects_removed_step() -> None:
    f1 = validate_flow_data(_valid_readonly_flow())
    raw2 = _valid_readonly_flow()
    raw2["steps"] = [raw2["steps"][0]]
    f2 = validate_flow_data(raw2)
    diffs = {d.step_id: d.kind for d in diff_flows(f1, f2).changes}
    assert diffs == {"read_rows": "removed"}


def test_diff_flows_detects_modified_step() -> None:
    f1 = validate_flow_data(_valid_readonly_flow())
    raw2 = _valid_readonly_flow()
    raw2["steps"][0]["url"] = "{input.base_url}/list?page=2"
    f2 = validate_flow_data(raw2)
    diffs = {d.step_id: d.kind for d in diff_flows(f1, f2).changes}
    assert diffs == {"open_list": "modified"}


def test_m3_write_flow_danger_click_without_confirm_human_reports_step_id() -> None:
    bad_write = _valid_write_flow()
    bad_write["steps"][2].pop("confirm", None)
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(bad_write)
    assert exc.value.step_id == "click_exec"
    assert "confirm: human" in str(exc.value)


def test_m4_readonly_read_table_next_danger_keyword_reports_step_id() -> None:
    bad_next = _valid_readonly_flow()
    bad_next["steps"][1]["next"] = [{"strategy": "role", "role": "button", "name": "执行"}]
    bad_next["steps"][1]["max_pages"] = 3
    with pytest.raises(FlowValidationError) as exc:
        validate_flow_data(bad_next)
    assert exc.value.step_id == "read_rows"
