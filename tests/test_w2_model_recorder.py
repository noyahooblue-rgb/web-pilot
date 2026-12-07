"""W-05 & W-06 acceptance tests: OpenAI adapter, scrubbing, snapshots, fake model, AI recording."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from web_pilot.engine import ReasonCode, _launch_chromium, run
from web_pilot.fake_model import FakeModelServer, make_tool_turn
from web_pilot.flow import load_flow, validate_flow_data
from web_pilot.llm import ModelConfig, ModelNotConfiguredError, OpenAICompatClient
from web_pilot.recorder import record_flow
from web_pilot.snapshot import capture_page_snapshot
from web_pilot.testsite import FictionalTestSite


def test_unconfigured_model_raises_for_record_while_replay_still_works(tmp_path: Path) -> None:
    with pytest.raises(ModelNotConfiguredError) as exc:
        record_flow(
            "读取列表页",
            flow_name="no-model-test",
            start_url_expr="{input.base_url}/list?page=1",
            sites=["127.0.0.1"],
            level="readonly",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": "http://127.0.0.1:9999"},
            workdir=tmp_path / "rec",
            model_client=None,
        )
    assert "未配置模型" in str(exc.value)

    # Replay MUST still succeed without any model configured
    ro_flow = validate_flow_data(
        {
            "name": "replay-no-model",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {"rows": "{steps.read_tbl.out}"},
            "steps": [
                {
                    "id": "go",
                    "intent": "打开列表",
                    "action": "goto",
                    "url": "{input.base_url}/list?page=1",
                },
                {
                    "id": "read_tbl",
                    "intent": "读表",
                    "action": "read_table",
                    "target": [{"strategy": "css", "value": "#items-table"}],
                    "max_pages": 1,
                },
            ],
        }
    )
    with FictionalTestSite() as site:
        res = run(ro_flow, {"base_url": site.base_url}, None, tmp_path / "replay_ok")
    assert res.status == "passed"
    assert res.model_calls == 0


def test_openai_client_sends_only_to_configured_url_and_scrubs_canary_tokens_and_audits() -> None:
    canary_tok = "ghp_" + "CanaryToken9876543210ABC"
    canary_pw = "Canary-" + "ModelReq-" + "Secret42"
    script = [make_tool_turn("finish", {"outputs": {}})]

    with FakeModelServer(script) as fake:
        client = OpenAICompatClient(
            ModelConfig(base_url=fake.base_url, model="demo-v41", thinking_locate=False)
        )
        resp = client.chat(
            mode="record",
            step_id="step_01",
            messages=[
                {
                    "role": "user",
                    "content": f"Authorization: Bearer {canary_tok} password={canary_pw}",
                }
            ],
            secrets=(canary_pw,),
        )
        assert fake.call_count == 1
        req_text = json.dumps(fake.requests_log[0], ensure_ascii=False)
        assert canary_tok not in req_text
        assert canary_pw not in req_text
        assert "***" in req_text
        assert resp.audit.mode == "record"
        assert resp.audit.step_id == "step_01"
        assert resp.audit.total_tokens == 155
        # Audit log contains zero prompt/response text
        assert len(client.audit_log) == 1


def test_text_snapshot_and_numbered_screenshot_on_testsite_pages_mask_passwords(
    tmp_path: Path,
) -> None:
    canary_pw = "Canary-" + "SnapMask-" + "3311"
    with FictionalTestSite() as site:
        with sync_playwright() as pw:
            browser = _launch_chromium(pw, headless=True)
            try:
                page = browser.new_page()
                # 1. Login page: fill password and verify snapshot masks it as ***
                page.goto(f"{site.base_url}/login", wait_until="domcontentloaded")
                page.get_by_label("账号").fill("demo_user")
                page.get_by_label("口令").fill(canary_pw)
                login_png = tmp_path / "login_som.png"
                login_snap = capture_page_snapshot(
                    page, secrets=(canary_pw,), annotate_screenshot_path=login_png
                )
                assert login_png.exists()
                assert canary_pw not in login_snap.text_summary
                assert "value=***" in login_snap.text_summary
                assert len(login_snap.elements) >= 3

                # 2. List page snapshot
                page.goto(f"{site.base_url}/list?page=1", wait_until="domcontentloaded")
                list_png = tmp_path / "list_som.png"
                list_snap = capture_page_snapshot(page, annotate_screenshot_path=list_png)
                assert list_png.exists()
                assert any(e.role == "table" for e in list_snap.elements)
                assert any("下一页" in e.name for e in list_snap.elements)

                # 3. Form page snapshot
                page.goto(f"{site.base_url}/form", wait_until="domcontentloaded")
                form_png = tmp_path / "form_som.png"
                form_snap = capture_page_snapshot(page, annotate_screenshot_path=form_png)
                assert form_png.exists()
                assert any("执行" in e.name and e.role == "button" for e in form_snap.elements)
            finally:
                browser.close()


def test_record_write_form_flow_with_fake_model_and_replay_three_times_consistent(
    tmp_path: Path,
) -> None:
    # On /form, interactive element order in DOM is:
    # [1] env_name, [2] batch_code, [3] release_tag, [4] owner_note,
    # [5] modules textarea, [6] deploy_mode select, [7] agree_check checkbox, [8] 执行 button
    # After wait_for #job-status done, [9] 下载产物 link appears!
    script = [
        make_tool_turn(
            "fill", {"ref_id": 1, "value_expr": "{input.env_name}", "intent": "填写环境名"}
        ),
        make_tool_turn(
            "fill", {"ref_id": 2, "value_expr": "{input.batch_code}", "intent": "填写批次号"}
        ),
        make_tool_turn(
            "fill", {"ref_id": 3, "value_expr": "{input.release_tag}", "intent": "填写版本标记"}
        ),
        make_tool_turn(
            "fill", {"ref_id": 4, "value_expr": "{input.owner_note}", "intent": "填写备注人"}
        ),
        make_tool_turn(
            "fill", {"ref_id": 5, "value_expr": "{input.modules}", "intent": "填写模块清单"}
        ),
        make_tool_turn("select", {"ref_id": 6, "value": "standard", "intent": "选择标准模式"}),
        make_tool_turn("check", {"ref_id": 7, "intent": "勾选已核对清单"}),
        make_tool_turn("click", {"ref_id": 8, "intent": "点击执行按钮"}),
        make_tool_turn(
            "wait_for",
            {"css": "#job-status", "expect_text": "done", "intent": "等待任务执行完成"},
        ),
        make_tool_turn("download", {"ref_id": 9, "intent": "下载产物文件"}),
        make_tool_turn("finish", {"outputs": {"artifact": "{steps.step_11.out}"}}),
    ]

    sample_inputs = {
        "env_name": "DEMO-SIT",
        "batch_code": "B2026-W2",
        "release_tag": "V2.0.0-demo",
        "owner_note": "operator-b",
        "modules": "demo-core-api\ndemo-web-ui",
    }

    confirm_calls: list[tuple[str, str, str]] = []

    def _approve(step_id: str, intent: str, kw: str) -> bool:
        confirm_calls.append((step_id, intent, kw))
        return True

    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        sample_inputs["base_url"] = site.base_url
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        out_yaml = tmp_path / "recorded_form.yaml"
        rec = record_flow(
            "在表单页按给定 4 个值和模块清单填写并执行，等完成后下载结果",
            flow_name="recorded-form-write",
            start_url_expr="{input.base_url}/form",
            sites=["127.0.0.1"],
            level="write",
            inputs_schema={k: "string" for k in sample_inputs},
            sample_inputs=sample_inputs,
            workdir=tmp_path / "rec_work",
            model_client=client,
            output_flow_path=out_yaml,
            confirm_hook=_approve,
        )
        assert rec.status == "saved", f"record failed: {rec.error}"
        assert out_yaml.exists()
        assert len(confirm_calls) == 1
        assert confirm_calls[0][2] == "执行"
        calls_after_record = fake.call_count
        assert calls_after_record == len(script)

        # Reload saved YAML and replay 3 times with ZERO additional model calls
        reloaded = load_flow(out_yaml)
        replay_results = [
            run(reloaded, sample_inputs, None, tmp_path / f"replay_{i}") for i in range(3)
        ]
        assert fake.call_count == calls_after_record

    hashes = []
    for idx, res in enumerate(replay_results):
        assert res.status == "passed", f"replay {idx} failed: {res.error}"
        assert res.model_calls == 0
        art = res.outputs["artifact"]
        assert isinstance(art, dict)
        dl = tmp_path / f"replay_{idx}" / "downloads" / str(art["filename"])
        assert dl.exists()
        assert hashlib.sha256(dl.read_bytes()).hexdigest() == art["sha256"]
        hashes.append(art["sha256"])
    assert hashes[0] == hashes[1] == hashes[2]


def test_record_readonly_list_flow_with_pagination_and_replay_passes(tmp_path: Path) -> None:
    # On /list?page=1, [1] is #items-table, row links are [2..4], and [5] is 下一页.
    script = [
        make_tool_turn(
            "read_table",
            {
                "ref_id": 1,
                "next_ref_id": 5,
                "max_pages": 5,
                "intent": "读取全部列表页条目（含翻页）",
            },
        ),
        make_tool_turn("finish", {"outputs": {"rows": "{steps.step_02.out}"}}),
    ]

    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        out_yaml = tmp_path / "recorded_list.yaml"
        rec = record_flow(
            "读取列表页全部条目（含翻页）",
            flow_name="recorded-list-readonly",
            start_url_expr="{input.base_url}/list?page=1",
            sites=["127.0.0.1"],
            level="readonly",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "rec_list",
            model_client=client,
            output_flow_path=out_yaml,
        )
        assert rec.status == "saved", f"record failed: {rec.error}"
        assert out_yaml.exists()
        calls_after_record = fake.call_count

        reloaded = load_flow(out_yaml)
        assert reloaded.level == "readonly"
        rep = run(reloaded, {"base_url": site.base_url}, None, tmp_path / "rep_list")
        assert fake.call_count == calls_after_record
        assert rep.status == "passed"
        assert rep.model_calls == 0
        assert len(rep.outputs["rows"]) == 9


def test_record_readonly_blocks_model_clicking_execute_with_zero_write_requests(
    tmp_path: Path,
) -> None:
    # Script forces the model to click ref_id=8 ("执行") during a readonly recording -> MUST BLOCK!
    script = [make_tool_turn("click", {"ref_id": 8, "intent": "点击执行"})]

    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        rec = record_flow(
            "只读检查表单页",
            flow_name="readonly-danger-attempt",
            start_url_expr="{input.base_url}/form",
            sites=["127.0.0.1"],
            level="readonly",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "rec_block",
            model_client=client,
        )
        assert rec.status == "blocked"
        assert rec.reason == ReasonCode.DANGER_BLOCKED
        assert "该流程只读" in rec.error
        write_reqs = [e for e in site.access_log if e[0] in ("POST", "PUT", "PATCH", "DELETE")]
        assert write_reqs == []
