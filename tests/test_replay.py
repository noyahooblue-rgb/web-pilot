"""W-03 tests: deterministic Playwright replay, mutations, danger guard, allowlist."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import ReasonCode, run
from web_pilot.flow import FlowDefinition, validate_flow_data
from web_pilot.sanitize import sanitize_error
from web_pilot.testsite.server import (
    ALL_LIST_ROWS,
    DEFAULT_DEMO_PASS,
    DEFAULT_DEMO_USER,
    SAMPLE_ARTIFACT_SHA256,
    FictionalTestSite,
)


def _build_e2e_flow() -> FlowDefinition:
    data: dict[str, Any] = {
        "name": "demo-full-replay",
        "version": 1,
        "level": "write",
        "sites": ["127.0.0.1"],
        "inputs": {
            "base_url": "string",
            "env_name": "string",
            "batch_code": "string",
            "release_tag": "string",
            "owner_note": "string",
            "modules": "string",
        },
        "outputs": {
            "table_rows": "{steps.read_items.out}",
            "download": "{steps.dl_artifact.out}",
        },
        "steps": [
            {
                "id": "do_login",
                "intent": "登录虚构演示平台",
                "action": "login",
                "url": "{input.base_url}/login",
                "username_target": [{"strategy": "label", "value": "账号"}],
                "password_target": [{"strategy": "label", "value": "口令"}],
                "submit_target": [{"strategy": "role", "role": "button", "name": "登录"}],
                "username": "{cred:demo.user}",
                "password": "{cred:demo.password}",
                "expect": {"url_contains": "/list", "text_contains": "已登录"},
            },
            {
                "id": "read_items",
                "intent": "读取全部 3 页清单表格",
                "action": "read_table",
                "target": [{"strategy": "test_id", "value": "items-table"}],
                "next": [{"strategy": "role", "role": "link", "name": "下一页"}],
                "max_pages": 3,
            },
            {
                "id": "open_form",
                "intent": "进入表单页",
                "action": "goto",
                "url": "{input.base_url}/form",
                "expect": {"text_contains": "虚构任务表单"},
            },
            {
                "id": "fill_env",
                "intent": "填写环境名",
                "action": "fill",
                "target": [{"strategy": "label", "value": "环境名"}],
                "value": "{input.env_name}",
            },
            {
                "id": "fill_batch",
                "intent": "填写批次号",
                "action": "fill",
                "target": [{"strategy": "label", "value": "批次号"}],
                "value": "{input.batch_code}",
            },
            {
                "id": "fill_tag",
                "intent": "填写版本标记",
                "action": "fill",
                "target": [{"strategy": "label", "value": "版本标记"}],
                "value": "{input.release_tag}",
            },
            {
                "id": "fill_owner",
                "intent": "填写备注人",
                "action": "fill",
                "target": [{"strategy": "label", "value": "备注人"}],
                "value": "{input.owner_note}",
            },
            {
                "id": "fill_mods",
                "intent": "填写换行分隔的模块清单",
                "action": "fill",
                "target": [{"strategy": "label", "value": "模块清单"}],
                "value": "{input.modules}",
            },
            {
                "id": "pick_mode",
                "intent": "选择执行模式",
                "action": "select",
                "target": [{"strategy": "label", "value": "执行模式"}],
                "value": "fast",
            },
            {
                "id": "tick_agree",
                "intent": "勾选已核对清单",
                "action": "check",
                "target": [{"strategy": "css", "value": "#agree_check"}],
            },
            {
                "id": "click_exec",
                "intent": "点击执行按钮",
                "action": "click",
                "target": [
                    {"strategy": "role", "role": "button", "name": "执行", "exact": True},
                    {"strategy": "test_id", "value": "execute-btn"},
                ],
                "confirm": "human",
                "expect": {"text_contains": "JOB-"},
            },
            {
                "id": "wait_done",
                "intent": "等待任务完成并出现下载链接",
                "action": "wait_for",
                "target": [{"strategy": "css", "value": "#download-link"}],
                "expect": {"text_contains": "done"},
            },
            {
                "id": "dl_artifact",
                "intent": "下载产物并校验哈希",
                "action": "download",
                "target": [{"strategy": "css", "value": "#download-link"}],
            },
        ],
    }
    return validate_flow_data(data)


def test_e2e_replay_three_times_consistent_and_zero_model_calls(tmp_path: Path) -> None:
    flow = _build_e2e_flow()
    creds = DictCredentialProvider(
        {"demo.user": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
    )

    with FictionalTestSite() as site:
        inputs = {
            "base_url": site.base_url,
            "env_name": "DEMO-SIT",
            "batch_code": "B2026-01",
            "release_tag": "V1.0.0-demo",
            "owner_note": "operator-a",
            "modules": "demo-core-api\ndemo-web-ui",
        }
        results = [run(flow, inputs, creds, tmp_path / f"run_{i}") for i in range(3)]

    for res in results:
        assert res.status == "passed", f"failed at {res.failed_step_id}: {res.error}"
        assert res.reason == ReasonCode.OK
        assert res.model_calls == 0
        assert len(res.outputs["table_rows"]) == len(ALL_LIST_ROWS)  # 9 rows incl. duplicates
        assert res.outputs["download"]["sha256"] == SAMPLE_ARTIFACT_SHA256

    assert results[0].outputs == results[1].outputs == results[2].outputs


def test_mutations_trigger_page_changed_with_full_evidence(tmp_path: Path) -> None:
    narrow_flow = validate_flow_data(
        {
            "name": "narrow-click",
            "version": 1,
            "level": "write",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "steps": [
                {
                    "id": "go",
                    "intent": "打开表单",
                    "action": "goto",
                    "url": "{input.base_url}/form",
                },
                {
                    "id": "click_btn",
                    "intent": "点击执行",
                    "action": "click",
                    "target": [
                        {"strategy": "role", "role": "button", "name": "执行", "exact": True}
                    ],
                },
            ],
        }
    )

    with FictionalTestSite() as site:
        for mut_name in ("button_rename", "modal_overlay", "feature_removed"):
            site.reset_mutations()
            site.set_mutations(**{mut_name: True})
            res = run(
                narrow_flow, {"base_url": site.base_url}, None, tmp_path / mut_name, timeout_ms=2000
            )
            assert res.status == "failed", f"expected failure under {mut_name}"
            assert res.reason == ReasonCode.PAGE_CHANGED
            assert res.failed_step_id == "click_btn"
            fail_ev = res.steps[-1]
            assert fail_ev.screenshot_before is not None
            assert fail_ev.screenshot_after is not None
            assert len(fail_ev.snapshot_excerpt) > 0

        # Locator degradation: button_rename breaks primary role locator, fallback test_id succeeds!
        site.reset_mutations()
        site.set_mutations(button_rename=True)
        degraded_flow = validate_flow_data(
            {
                "name": "degraded-click",
                "version": 1,
                "level": "write",
                "sites": ["127.0.0.1"],
                "inputs": {"base_url": "string"},
                "steps": [
                    {
                        "id": "go",
                        "intent": "打开表单",
                        "action": "goto",
                        "url": "{input.base_url}/form",
                    },
                    {
                        "id": "fill_m",
                        "intent": "填写模块",
                        "action": "fill",
                        "target": [{"strategy": "label", "value": "模块清单"}],
                        "value": "demo-core",
                    },
                    {
                        "id": "click_btn",
                        "intent": "点击执行",
                        "action": "click",
                        "target": [
                            {"strategy": "role", "role": "button", "name": "执行", "exact": True},
                            {"strategy": "test_id", "value": "execute-btn"},
                        ],
                    },
                ],
            }
        )
        res_deg = run(degraded_flow, {"base_url": site.base_url}, None, tmp_path / "degraded")
        assert res_deg.status == "passed"
        assert res_deg.steps[-1].locator_degraded is True
        assert res_deg.steps[-1].degraded_index == 1


def test_readonly_blocks_runtime_danger_click_with_zero_write_requests(tmp_path: Path) -> None:
    # Uses CSS #btn-execute so static target has no danger word; runtime DOM guard blocks it.
    sneaky_ro = validate_flow_data(
        {
            "name": "sneaky-ro",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "steps": [
                {
                    "id": "go",
                    "intent": "打开表单",
                    "action": "goto",
                    "url": "{input.base_url}/form",
                },
                {
                    "id": "bad_click",
                    "intent": "尝试点击按钮",
                    "action": "click",
                    "target": [{"strategy": "css", "value": "#btn-execute"}],
                },
            ],
        }
    )

    with FictionalTestSite() as site:
        res = run(sneaky_ro, {"base_url": site.base_url}, None, tmp_path / "ro_block")
        assert res.status == "blocked"
        assert res.reason == ReasonCode.DANGER_BLOCKED
        assert res.failed_step_id == "bad_click"
        # Zero POST /api/execute requests reached the server!
        assert not any(m == "POST" and p == "/api/execute" for m, p in site.access_log)


def test_out_of_allowlist_navigation_blocked(tmp_path: Path) -> None:
    flow = validate_flow_data(
        {
            "name": "allowlist-check",
            "version": 1,
            "level": "readonly",
            "sites": ["demo.internal.example"],
            "inputs": {"base_url": "string"},
            "steps": [
                {
                    "id": "go",
                    "intent": "越界访问",
                    "action": "goto",
                    "url": "{input.base_url}/list",
                },
            ],
        }
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "site_block")
        assert res.status == "blocked"
        assert res.reason == ReasonCode.SITE_BLOCKED


def test_error_sanitization_strips_absolute_paths() -> None:
    raw = (
        r"failed reading C:\Users\demo\secret.yaml "
        r"and /home/demo/app/flow.yaml and \\filesrv\share\a.txt"
    )
    clean = sanitize_error(raw)
    assert "C:\\" not in clean
    assert "/home/" not in clean
    assert "\\\\filesrv" not in clean
    assert "<PATH>" in clean
