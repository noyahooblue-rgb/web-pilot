"""W-03 tests: deterministic Playwright replay, all 6 mutations, danger guard, allowlist."""

from __future__ import annotations

import hashlib
from pathlib import Path

from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import ReasonCode, run
from web_pilot.flow import FlowDefinition, validate_flow_data
from web_pilot.sanitize import sanitize_error
from web_pilot.testsite import FictionalTestSite
from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER


def _build_e2e_flow() -> FlowDefinition:
    return validate_flow_data(
        {
            "name": "demo-e2e-full",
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
                "table_rows": "{steps.read_all_pages.out}",
                "artifact": "{steps.download_artifact.out}",
            },
            "steps": [
                {
                    "id": "do_login",
                    "intent": "登录虚构系统",
                    "action": "login",
                    "url": "{input.base_url}/login",
                    "username": "{cred:demo.user}",
                    "password": "{cred:demo.password}",
                    "username_target": [{"strategy": "label", "value": "账号"}],
                    "password_target": [{"strategy": "label", "value": "口令"}],
                    "submit_target": [{"strategy": "role", "role": "button", "name": "登录"}],
                    "expect": {"url_contains": "/list"},
                },
                {
                    "id": "read_all_pages",
                    "intent": "读取3页列表含重复行",
                    "action": "read_table",
                    "target": [{"strategy": "css", "value": "#items-table"}],
                    "next": [{"strategy": "role", "role": "link", "name": "下一页"}],
                    "max_pages": 5,
                    "output_key": "table_rows",
                },
                {
                    "id": "goto_form",
                    "intent": "进入任务表单页",
                    "action": "goto",
                    "url": "{input.base_url}/form",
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
                    "id": "fill_modules",
                    "intent": "填写模块清单（仅换行分隔）",
                    "action": "fill",
                    "target": [{"strategy": "label", "value": "模块清单"}],
                    "value": "{input.modules}",
                },
                {
                    "id": "select_mode",
                    "intent": "选择标准校验模式",
                    "action": "select",
                    "target": [{"strategy": "label", "value": "执行模式"}],
                    "value": "standard",
                },
                {
                    "id": "check_agree",
                    "intent": "勾选核对确认框",
                    "action": "check",
                    "target": [{"strategy": "label", "value": "已核对清单"}],
                },
                {
                    "id": "click_execute",
                    "intent": "点击执行按钮",
                    "action": "click",
                    "target": [
                        {"strategy": "role", "role": "button", "name": "执行"},
                        {"strategy": "test_id", "value": "run-btn"},
                        {"strategy": "css", "value": "#btn-execute"},
                    ],
                    "confirm": "human",
                },
                {
                    "id": "wait_done",
                    "intent": "等待异步任务完成",
                    "action": "wait_for",
                    "target": [{"strategy": "css", "value": "#job-status"}],
                    "expect": {"text_contains": "done"},
                },
                {
                    "id": "download_artifact",
                    "intent": "下载产物并核对SHA256",
                    "action": "download",
                    "target": [{"strategy": "css", "value": "#download-link"}],
                    "output_key": "artifact",
                },
            ],
        }
    )


def _narrow_execute_click_flow(
    target: list[dict[str, object]],
) -> FlowDefinition:
    return validate_flow_data(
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
                    "target": target,
                    "confirm": "human",
                },
            ],
        }
    )


def _assert_mutation_failed_with_evidence(
    flow: FlowDefinition,
    mutation_name: str,
    expected_reason: ReasonCode,
    expected_step_id: str,
    tmp_path: Path,
) -> None:
    with FictionalTestSite() as site:
        site.set_mutations(**{mutation_name: True})
        res = run(
            flow,
            {"base_url": site.base_url},
            None,
            tmp_path / mutation_name,
            timeout_ms=2000,
            confirm_hook=lambda _sid, _intent, _kw: True,
        )
        assert res.status == "failed", f"expected failure under {mutation_name}"
        assert res.reason == expected_reason
        assert res.failed_step_id == expected_step_id
        failed_ev = res.steps[-1]
        run_dir = tmp_path / mutation_name
        assert (
            failed_ev.screenshot_before
            and (run_dir / "evidence" / failed_ev.screenshot_before).exists()
        )
        assert (
            failed_ev.screenshot_after
            and (run_dir / "evidence" / failed_ev.screenshot_after).exists()
        )
        assert failed_ev.snapshot_excerpt


def test_read_table_three_pages_with_duplicate_rows(tmp_path: Path) -> None:
    flow = validate_flow_data(
        {
            "name": "read-3-pages",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {"rows": "{steps.read_all.out}"},
            "steps": [
                {
                    "id": "open_list",
                    "intent": "打开第1页列表",
                    "action": "goto",
                    "url": "{input.base_url}/list?page=1",
                },
                {
                    "id": "read_all",
                    "intent": "翻页读取3页含重复行",
                    "action": "read_table",
                    "target": [{"strategy": "css", "value": "#items-table"}],
                    "next": [{"strategy": "role", "role": "link", "name": "下一页"}],
                    "max_pages": 5,
                    "output_key": "rows",
                },
            ],
        }
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "read3")
    assert res.status == "passed"
    assert res.model_calls == 0
    rows = res.outputs["rows"]
    assert isinstance(rows, list)
    assert len(rows) == 9
    ids = [r["编号"] for r in rows]
    assert ids.count("ITEM-02") == 2


def test_e2e_login_read_fill_execute_poll_download_sha256_and_three_runs_consistent(
    tmp_path: Path,
) -> None:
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
        confirm_calls: list[tuple[str, str, str]] = []

        def _approve(sid: str, intent: str, kw: str) -> bool:
            confirm_calls.append((sid, intent, kw))
            return True

        results = [
            run(flow, inputs, creds, tmp_path / f"run_{i}", confirm_hook=_approve)
            for i in range(3)
        ]
        assert len(confirm_calls) == 3
        assert all(c[0] == "click_execute" for c in confirm_calls)

    for idx, res in enumerate(results):
        assert res.status == "passed", f"failed at {res.failed_step_id}: {res.error}"
        assert res.model_calls == 0
        rows = res.outputs["table_rows"]
        assert isinstance(rows, list)
        assert len(rows) == 9
        assert [r["编号"] for r in rows].count("ITEM-02") == 2
        art = res.outputs["artifact"]
        assert isinstance(art, dict)
        dl_path = tmp_path / f"run_{idx}" / "downloads" / str(art["filename"])
        assert dl_path.exists()
        actual_sha = hashlib.sha256(dl_path.read_bytes()).hexdigest()
        assert art["sha256"] == actual_sha
        for ev in res.steps:
            assert (
                ev.screenshot_before
                and (tmp_path / f"run_{idx}" / "evidence" / ev.screenshot_before).exists()
            )
            assert (
                ev.screenshot_after
                and (tmp_path / f"run_{idx}" / "evidence" / ev.screenshot_after).exists()
            )
            assert ev.snapshot_excerpt

    assert results[0].outputs["table_rows"] == results[1].outputs["table_rows"]
    assert results[1].outputs["table_rows"] == results[2].outputs["table_rows"]


def test_mutation_button_rename_breaks_replay_with_evidence(tmp_path: Path) -> None:
    flow = _narrow_execute_click_flow(
        [{"strategy": "role", "role": "button", "name": "执行", "exact": True}]
    )
    _assert_mutation_failed_with_evidence(
        flow, "button_rename", ReasonCode.PAGE_CHANGED, "click_btn", tmp_path
    )


def test_mutation_button_move_breaks_scoped_replay_with_evidence(tmp_path: Path) -> None:
    flow = _narrow_execute_click_flow(
        [{"strategy": "css", "value": "#demo-form button#btn-execute"}]
    )
    _assert_mutation_failed_with_evidence(
        flow, "button_move", ReasonCode.PAGE_CHANGED, "click_btn", tmp_path
    )


def test_mutation_attr_change_breaks_css_replay_with_evidence(tmp_path: Path) -> None:
    flow = _narrow_execute_click_flow([{"strategy": "css", "value": "#btn-execute"}])
    _assert_mutation_failed_with_evidence(
        flow, "attr_change", ReasonCode.PAGE_CHANGED, "click_btn", tmp_path
    )


def test_mutation_table_reorder_breaks_expect_with_evidence(tmp_path: Path) -> None:
    flow = validate_flow_data(
        {
            "name": "check-first-col-header",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "steps": [
                {
                    "id": "open_list",
                    "intent": "打开列表页",
                    "action": "goto",
                    "url": "{input.base_url}/list?page=1",
                },
                {
                    "id": "check_first_th",
                    "intent": "校验首列为编号",
                    "action": "wait_for",
                    "target": [{"strategy": "css", "value": "#items-table thead th:first-child"}],
                    "expect": {
                        "visible": [
                            {
                                "strategy": "css",
                                "value": "#items-table thead th:first-child:has-text('编号')",
                            }
                        ]
                    },
                },
            ],
        }
    )
    _assert_mutation_failed_with_evidence(
        flow, "table_reorder", ReasonCode.EXPECT_FAILED, "check_first_th", tmp_path
    )


def test_mutation_modal_overlay_breaks_replay_with_evidence(tmp_path: Path) -> None:
    flow = _narrow_execute_click_flow(
        [{"strategy": "role", "role": "button", "name": "执行", "exact": True}]
    )
    _assert_mutation_failed_with_evidence(
        flow, "modal_overlay", ReasonCode.PAGE_CHANGED, "click_btn", tmp_path
    )


def test_mutation_feature_removed_breaks_replay_with_evidence(tmp_path: Path) -> None:
    flow = _narrow_execute_click_flow(
        [{"strategy": "role", "role": "button", "name": "执行", "exact": True}]
    )
    _assert_mutation_failed_with_evidence(
        flow, "feature_removed", ReasonCode.PAGE_CHANGED, "click_btn", tmp_path
    )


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
        write_reqs = [e for e in site.access_log if e[0] in ("POST", "PUT", "PATCH", "DELETE")]
        assert write_reqs == []


def test_out_of_allowlist_navigation_blocked_site_blocked(tmp_path: Path) -> None:
    flow = validate_flow_data(
        {
            "name": "blocked-site",
            "version": 1,
            "level": "readonly",
            "sites": ["allowed.example.invalid"],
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
        assert site.access_log == []


def test_error_sanitization_strips_absolute_paths() -> None:
    raw = (
        r"failed reading C:\Users\demo\secret.yaml "
        r"and /home/demo/app/flow.yaml and \\filesrv\share\a.txt"
    )
    clean = sanitize_error(raw)
    assert "C:\\" not in clean
    assert "/home/demo" not in clean
    assert "\\\\filesrv" not in clean


def test_m3_confirm_human_without_hook_fails_closed_with_zero_writes(tmp_path: Path) -> None:
    flow = _build_e2e_flow()
    creds = DictCredentialProvider(
        {"demo.user": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
    )
    with FictionalTestSite() as site:
        inputs = {
            "base_url": site.base_url,
            "env_name": "DEMO-SIT",
            "batch_code": "B2026-M3",
            "release_tag": "V1.0.0-m3",
            "owner_note": "operator-m3",
            "modules": "demo-core-api",
        }
        res = run(flow, inputs, creds, tmp_path / "m3_no_hook")
        assert res.status == "human_needed"
        assert res.reason == ReasonCode.HUMAN_NEEDED
        assert res.failed_step_id == "click_execute"
        job_posts = [e for e in site.access_log if e[0] == "POST" and e[1] != "/login"]
        assert job_posts == []


def test_m3_confirm_human_rejected_by_hook_blocks_with_zero_writes(tmp_path: Path) -> None:
    flow = _build_e2e_flow()
    creds = DictCredentialProvider(
        {"demo.user": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
    )
    with FictionalTestSite() as site:
        inputs = {
            "base_url": site.base_url,
            "env_name": "DEMO-SIT",
            "batch_code": "B2026-M3R",
            "release_tag": "V1.0.0-m3r",
            "owner_note": "operator-m3r",
            "modules": "demo-core-api",
        }
        res = run(
            flow,
            inputs,
            creds,
            tmp_path / "m3_reject",
            confirm_hook=lambda _sid, _intent, _kw: False,
        )
        assert res.status == "blocked"
        assert res.reason == ReasonCode.DANGER_BLOCKED
        assert res.failed_step_id == "click_execute"
        job_posts = [e for e in site.access_log if e[0] == "POST" and e[1] != "/login"]
        assert job_posts == []


def test_m4_readonly_read_table_next_pointing_to_execute_blocked_zero_writes(
    tmp_path: Path,
) -> None:
    # CSS #btn-fake-next bypasses static keyword check; runtime guard MUST block with 0 writes.
    flow = validate_flow_data(
        {
            "name": "sneaky-read-table-next",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "steps": [
                {
                    "id": "open_danger_list",
                    "intent": "打开含危险按钮的列表页",
                    "action": "goto",
                    "url": "{input.base_url}/list-danger",
                },
                {
                    "id": "read_with_bad_next",
                    "intent": "读表并尝试点击伪装翻页按钮",
                    "action": "read_table",
                    "target": [{"strategy": "css", "value": "#items-table"}],
                    "next": [{"strategy": "css", "value": "#btn-fake-next"}],
                    "max_pages": 3,
                },
            ],
        }
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "m4_runtime")
        assert res.status == "blocked"
        assert res.reason == ReasonCode.DANGER_BLOCKED
        assert res.failed_step_id == "read_with_bad_next"
        write_reqs = [e for e in site.access_log if e[0] in ("POST", "PUT", "PATCH", "DELETE")]
        assert write_reqs == []


def test_s4_unreadable_empty_button_blocked_fail_closed_in_readonly(tmp_path: Path) -> None:
    flow = validate_flow_data(
        {
            "name": "empty-button-ro",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "steps": [
                {
                    "id": "open_page",
                    "intent": "打开含空文本按钮的页面",
                    "action": "goto",
                    "url": "{input.base_url}/list-danger",
                },
                {
                    "id": "click_empty",
                    "intent": "尝试点击无文字图标按钮",
                    "action": "click",
                    "target": [{"strategy": "css", "value": "#btn-empty-icon"}],
                },
            ],
        }
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "s4_empty")
        assert res.status == "blocked"
        assert res.reason == ReasonCode.DANGER_BLOCKED
        assert res.failed_step_id == "click_empty"
        write_reqs = [e for e in site.access_log if e[0] in ("POST", "PUT", "PATCH", "DELETE")]
        assert write_reqs == []
