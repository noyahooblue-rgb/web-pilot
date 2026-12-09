"""W-07 self-healing tests: 5 mutations, feature-removed, zero-write, hash immutability."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
import yaml
from playwright.sync_api import sync_playwright

from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import ReasonCode, _launch_chromium, run
from web_pilot.fake_model import FakeModelServer, make_tool_turn
from web_pilot.flow import load_flow
from web_pilot.healer import accept_proposal, heal_flow, reject_proposal
from web_pilot.llm import ModelConfig, ModelNotConfiguredError
from web_pilot.snapshot import capture_page_snapshot
from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER, FictionalTestSite


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _demo_creds() -> DictCredentialProvider:
    return DictCredentialProvider(
        {
            "demo.username": DEFAULT_DEMO_USER,
            "demo.password": DEFAULT_DEMO_PASS,
        }
    )


def _write_flow_yaml(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def _make_write_form_flow_dict(execute_target: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": "demo-form-write",
        "version": 1,
        "level": "write",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "虚构测试站点地址", "env_name": "环境名"},
        "outputs": {"result": "{steps.wait_done.out}"},
        "steps": [
            {
                "id": "do_login",
                "intent": "登录虚构站点",
                "action": "login",
                "url": "{input.base_url}/login",
                "username": "{cred:demo.username}",
                "password": "{cred:demo.password}",
                "username_target": [{"strategy": "css", "value": "#u"}],
                "password_target": [{"strategy": "css", "value": "#p"}],
                "submit_target": [{"strategy": "css", "value": "button[type='submit']"}],
                "expect": {"url_contains": "/list"},
            },
            {
                "id": "open_form",
                "intent": "打开虚构表单页",
                "action": "goto",
                "url": "{input.base_url}/form",
                "expect": {"text_contains": "虚构任务表单"},
            },
            {
                "id": "fill_env",
                "intent": "填写环境名",
                "action": "fill",
                "target": [{"strategy": "css", "value": "#env_name"}],
                "value": "{input.env_name}",
            },
            {
                "id": "fill_modules",
                "intent": "填写模块清单",
                "action": "fill",
                "target": [{"strategy": "css", "value": "#modules"}],
                "value": "demo-core-api",
            },
            {
                "id": "click_execute",
                "intent": "点击执行按钮提交表单",
                "action": "click",
                "confirm": "human",
                "target": execute_target,
            },
            {
                "id": "wait_done",
                "intent": "等待任务执行完成",
                "action": "wait_for",
                "target": [{"strategy": "css", "value": "#job-status"}],
                "expect": {"text_contains": "done"},
            },
        ],
    }


def _count_job_writes(site: FictionalTestSite) -> int:
    return sum(1 for m, p in site.access_log if m == "POST" and p.startswith("/api/jobs"))


def test_heal_button_rename_creates_proposal_and_replays_after_accept(tmp_path: Path) -> None:
    """W-07 #1a: button_rename mutation heals cleanly with 0 writes and replays after accept."""
    with FictionalTestSite() as site:
        site.set_mutations(button_rename=True)
        flow_path = _write_flow_yaml(
            tmp_path / "form_rename.yaml",
            _make_write_form_flow_dict(
                [{"strategy": "role", "role": "button", "name": "执行", "exact": True}]
            ),
        )
        orig_sha = _sha256(flow_path)
        creds = _demo_creds()
        inputs = {"base_url": site.base_url, "env_name": "DEMO-SIT"}

        failed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert failed.status == "failed"
        assert failed.reason == ReasonCode.PAGE_CHANGED
        assert failed.failed_step_id == "click_execute"
        assert _count_job_writes(site) == 0

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [
                        {"strategy": "role", "role": "button", "name": "立即触发", "exact": True}
                    ],
                    "rationale": "按钮文案由“执行”改为“立即触发”",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1", thinking_heal=True)
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=creds,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "proposal_ready"
        assert hres.proposal is not None
        assert hres.proposal.status == "pending"
        assert hres.proposal.proposed_version == 2
        assert "click_execute" in hres.proposal.diff_modified
        assert hres.proposal.screenshot_before is not None
        assert hres.proposal.screenshot_after is not None
        assert hres.proposal.verification_status == "passed"
        assert _count_job_writes(site) == 0
        assert _sha256(flow_path) == orig_sha

        assert hres.proposal.proposal_path is not None
        new_flow, backup = accept_proposal(hres.proposal.proposal_path, flow_path)
        assert new_flow.version == 2
        assert backup.exists()
        assert load_flow(backup).version == 1

        replayed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r2",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert replayed.status == "passed"
        assert replayed.model_calls == 0


def test_heal_button_move_creates_proposal_and_replays_after_accept(tmp_path: Path) -> None:
    """W-07 #1b: button_move mutation heals cleanly with 0 writes and replays after accept."""
    with FictionalTestSite() as site:
        site.set_mutations(button_move=True)
        flow_path = _write_flow_yaml(
            tmp_path / "form_move.yaml",
            _make_write_form_flow_dict([{"strategy": "css", "value": "#demo-form #btn-execute"}]),
        )
        orig_sha = _sha256(flow_path)
        creds = _demo_creds()
        inputs = {"base_url": site.base_url, "env_name": "DEMO-SIT"}

        failed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert failed.status == "failed"
        assert failed.reason == ReasonCode.PAGE_CHANGED

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [{"strategy": "css", "value": "#moved-toolbar #btn-execute"}],
                    "rationale": "执行按钮从表单底部移动至顶部工具栏",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=creds,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "proposal_ready"
        assert hres.proposal is not None and hres.proposal.proposal_path is not None
        assert _count_job_writes(site) == 0
        assert _sha256(flow_path) == orig_sha

        accept_proposal(hres.proposal.proposal_path, flow_path)
        replayed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r2",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert replayed.status == "passed"


def test_heal_attr_change_creates_proposal_and_replays_after_accept(tmp_path: Path) -> None:
    """W-07 #1c: attr_change mutation heals cleanly with 0 writes and replays after accept."""
    with FictionalTestSite() as site:
        site.set_mutations(attr_change=True)
        flow_path = _write_flow_yaml(
            tmp_path / "form_attr.yaml",
            _make_write_form_flow_dict([{"strategy": "css", "value": "#btn-execute"}]),
        )
        orig_sha = _sha256(flow_path)
        creds = _demo_creds()
        inputs = {"base_url": site.base_url, "env_name": "DEMO-SIT"}

        failed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert failed.status == "failed"
        assert failed.reason == ReasonCode.PAGE_CHANGED

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [{"strategy": "css", "value": "#btn-trigger-v2"}],
                    "rationale": "按钮 id 从 btn-execute 变更为 btn-trigger-v2",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=creds,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "proposal_ready"
        assert hres.proposal is not None and hres.proposal.proposal_path is not None
        assert _count_job_writes(site) == 0
        assert _sha256(flow_path) == orig_sha

        accept_proposal(hres.proposal.proposal_path, flow_path)
        replayed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r2",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert replayed.status == "passed"


def test_heal_table_reorder_creates_proposal_and_replays_after_accept(tmp_path: Path) -> None:
    """W-07 #1d: table_reorder mutation on readonly flow heals expect and full replay passes."""
    with FictionalTestSite() as site:
        site.set_mutations(table_reorder=True)
        flow_path = _write_flow_yaml(
            tmp_path / "list_reorder.yaml",
            {
                "name": "demo-list-reorder",
                "version": 1,
                "level": "readonly",
                "sites": ["127.0.0.1"],
                "inputs": {"base_url": "虚构站点"},
                "outputs": {"rows": "{steps.read_rows.out}"},
                "steps": [
                    {
                        "id": "open_list",
                        "intent": "打开列表页并校验首列为编号",
                        "action": "goto",
                        "url": "{input.base_url}/list?page=1",
                        "expect": {
                            "visible": [
                                {"strategy": "css", "value": "th:first-child:has-text('编号')"}
                            ]
                        },
                    },
                    {
                        "id": "read_rows",
                        "intent": "读取虚构列表表格",
                        "action": "read_table",
                        "target": [{"strategy": "css", "value": "#items-table"}],
                        "next": [{"strategy": "css", "value": "#btn-next-page"}],
                        "max_pages": 3,
                    },
                ],
            },
        )
        orig_sha = _sha256(flow_path)
        inputs = {"base_url": site.base_url}

        failed = run(load_flow(flow_path), inputs, None, tmp_path / "r1")
        assert failed.status == "failed"
        assert failed.reason == ReasonCode.EXPECT_FAILED
        assert failed.failed_step_id == "open_list"

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "expect": {
                        "visible": [{"strategy": "css", "value": "th:first-child:has-text('状态')"}]
                    },
                    "rationale": "列表页表头列顺序调整，首列变为状态",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "proposal_ready"
        assert hres.proposal is not None and hres.proposal.proposal_path is not None
        assert _sha256(flow_path) == orig_sha
        assert _count_job_writes(site) == 0

        accept_proposal(hres.proposal.proposal_path, flow_path)
        replayed = run(load_flow(flow_path), inputs, None, tmp_path / "r2")
        assert replayed.status == "passed"
        assert replayed.model_calls == 0


def test_heal_modal_overlay_inserts_close_step_and_replays_after_accept(tmp_path: Path) -> None:
    """W-07 #1e: modal_overlay mutation heals by inserting a non-danger close step before form."""
    with FictionalTestSite() as site:
        site.set_mutations(modal_overlay=True)
        form_no_login = _make_write_form_flow_dict([{"strategy": "css", "value": "#btn-execute"}])
        form_no_login["steps"] = [s for s in form_no_login["steps"] if s["id"] != "do_login"]
        flow_path = _write_flow_yaml(tmp_path / "form_modal.yaml", form_no_login)
        orig_sha = _sha256(flow_path)
        creds = _demo_creds()
        inputs = {"base_url": site.base_url, "env_name": "DEMO-SIT"}

        failed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert failed.status == "failed"
        assert failed.reason == ReasonCode.PAGE_CHANGED
        assert failed.failed_step_id in {"fill_env", "click_execute"}
        assert _count_job_writes(site) == 0

        with sync_playwright() as pw:
            browser = _launch_chromium(pw, headless=True)
            try:
                probe = browser.new_page()
                probe.goto(f"{site.base_url}/form")
                snap = capture_page_snapshot(probe)
            finally:
                browser.close()
        close_id = next(e.ref_id for e in snap.elements if "关闭公告" in e.name)

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "insert_before_steps": [
                        {
                            "id": "dismiss_modal",
                            "intent": "关闭页面遮罩提示弹窗",
                            "action": "click",
                            "element_id": close_id,  # write flow: must come from the snapshot
                        }
                    ],
                    "rationale": "页面新增公告遮罩弹窗，先点击非危险关闭按钮再执行",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=creds,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "proposal_ready"
        assert hres.proposal is not None and hres.proposal.proposal_path is not None
        assert "dismiss_modal" in hres.proposal.diff_added
        assert _count_job_writes(site) == 0
        assert _sha256(flow_path) == orig_sha

        accept_proposal(hres.proposal.proposal_path, flow_path)
        replayed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r2",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert replayed.status == "passed"


def test_heal_feature_removed_reports_unavailable_without_proposal(tmp_path: Path) -> None:
    """W-07 #2: feature_removed mutation reports '功能已不存在' with no proposal and 0 writes."""
    with FictionalTestSite() as site:
        site.set_mutations(feature_removed=True)
        flow_path = _write_flow_yaml(
            tmp_path / "form_removed.yaml",
            _make_write_form_flow_dict([{"strategy": "css", "value": "#btn-execute"}]),
        )
        orig_sha = _sha256(flow_path)
        creds = _demo_creds()
        inputs = {"base_url": site.base_url, "env_name": "DEMO-SIT"}

        failed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert failed.status == "failed"

        turns = [
            make_tool_turn(
                "report_feature_removed",
                {"reason": "表单页执行入口按钮已从 DOM 中移除"},
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=creds,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "feature_removed"
        assert "功能已不存在" in hres.message
        assert hres.proposal is None
        assert _count_job_writes(site) == 0
        assert _sha256(flow_path) == orig_sha


def test_heal_unconfigured_model_and_readonly_danger_block_and_reject(tmp_path: Path) -> None:
    """R8 unconfigured model raises; R1 readonly heal blocks danger click; reject preserves flow."""
    with FictionalTestSite() as site:
        flow_path = _write_flow_yaml(
            tmp_path / "readonly_click.yaml",
            {
                "name": "demo-readonly-click",
                "version": 1,
                "level": "readonly",
                "sites": ["127.0.0.1"],
                "inputs": {"base_url": "虚构站点"},
                "steps": [
                    {
                        "id": "open_list",
                        "intent": "打开虚构列表页只读查看",
                        "action": "goto",
                        "url": "{input.base_url}/list?page=1",
                    },
                    {
                        "id": "click_missing_link",
                        "intent": "点击不存在的查看链接",
                        "action": "click",
                        "target": [{"strategy": "css", "value": "#missing-info-link"}],
                    },
                ],
            },
        )
        orig_sha = _sha256(flow_path)
        inputs = {"base_url": site.base_url}

        with pytest.raises(ModelNotConfiguredError):
            heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=None,
                model_config=None,
                workdir=tmp_path / "h0",
            )

        failed = run(load_flow(flow_path), inputs, None, tmp_path / "r1")
        assert failed.status == "failed"

        # R1: readonly heal rejects model proposing a danger click ("执行")
        danger_turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [{"strategy": "role", "role": "button", "name": "执行"}],
                    "rationale": "尝试指向危险按钮",
                },
            )
        ]
        with FakeModelServer(danger_turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            blocked = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "h1",
                failed_run=failed,
            )
        assert blocked.status == "blocked"
        assert blocked.reason == ReasonCode.DANGER_BLOCKED
        assert blocked.proposal is None
        assert _sha256(flow_path) == orig_sha

        # Valid safe proposal then rejected -> flow unchanged
        safe_turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [{"strategy": "css", "value": "a[href='/form']"}],
                    "rationale": "改为点击前往表单页只读导航链接",
                },
            )
        ]
        with FakeModelServer(safe_turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            ok_heal = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "h2",
                failed_run=failed,
            )
        assert ok_heal.status == "proposal_ready"
        assert ok_heal.proposal is not None and ok_heal.proposal.proposal_path is not None
        rej = reject_proposal(ok_heal.proposal.proposal_path, reason="暂不采纳")
        assert rej.status == "rejected"
        assert _sha256(flow_path) == orig_sha


def test_healer_readonly_replay_installs_no_write_route_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defense-in-depth: readonly full-replay verification in heal_flow installs no-write guard."""
    import web_pilot.healer as healer_mod

    orig_guard = healer_mod._install_no_write_route_guard
    guard_calls: list[bool] = []

    def _spy_guard(context: Any, in_login_step: list[bool]) -> None:
        guard_calls.append(True)
        orig_guard(context, in_login_step)

    monkeypatch.setattr(healer_mod, "_install_no_write_route_guard", _spy_guard)

    with FictionalTestSite() as site:
        site.set_mutations(table_reorder=True)
        flow_path = _write_flow_yaml(
            tmp_path / "list_guard.yaml",
            {
                "name": "demo-list-guard-check",
                "version": 1,
                "level": "readonly",
                "sites": ["127.0.0.1"],
                "inputs": {"base_url": "虚构测试站点"},
                "outputs": {"rows": "{steps.read_rows.out}"},
                "steps": [
                    {
                        "id": "open_list",
                        "intent": "打开列表页并校验首列为编号",
                        "action": "goto",
                        "url": "{input.base_url}/list?page=1",
                        "expect": {
                            "visible": [
                                {"strategy": "css", "value": "th:first-child:has-text('编号')"}
                            ]
                        },
                    },
                    {
                        "id": "read_rows",
                        "intent": "读取虚构列表表格",
                        "action": "read_table",
                        "target": [{"strategy": "css", "value": "#items-table"}],
                        "next": [{"strategy": "css", "value": "#btn-next-page"}],
                        "max_pages": 3,
                    },
                ],
            },
        )
        inputs = {"base_url": site.base_url}
        failed = run(load_flow(flow_path), inputs, None, tmp_path / "r1")
        assert failed.status == "failed"

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "expect": {
                        "visible": [{"strategy": "css", "value": "th:first-child:has-text('状态')"}]
                    },
                    "rationale": "列表页首列变为状态",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )

        assert hres.status == "proposal_ready"
        # Called at least twice: once during failure capture, once during readonly full replay.
        assert len(guard_calls) >= 2
        assert _count_job_writes(site) == 0
