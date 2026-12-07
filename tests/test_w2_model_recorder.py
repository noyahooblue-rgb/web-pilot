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


def test_openai_client_sends_only_to_configured_url_and_scrubs_canary_tokens_and_audits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canary_tok = "ghp_" + "CanaryToken9876543210ABC"
    canary_pw = "Canary-" + "ModelReq-" + "Secret42"
    canary_key = "Key-" + "ReprHidden-" + "9012"
    script = [make_tool_turn("finish", {"outputs": {}})]

    # S7: even with unreachable HTTP(S)_PROXY set, client connects directly to configured URL
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")

    with FakeModelServer(script) as fake:
        cfg = ModelConfig(
            base_url=fake.base_url,
            model="demo-v41",
            api_key=canary_key,
            thinking_locate=False,
        )
        # S3: api_key must not appear in repr(ModelConfig)
        assert canary_key not in repr(cfg)
        client = OpenAICompatClient(cfg)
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
        # M6: verify_replay must NOT double-execute the write POST without human confirmation
        posts_after_record = [
            e for e in site.access_log if e[0] == "POST" and e[1] == "/api/execute"
        ]
        assert len(posts_after_record) == 1

        # Reload saved YAML and replay 3 times with explicit human confirmation & ZERO model calls
        reloaded = load_flow(out_yaml)
        replay_results = [
            run(reloaded, sample_inputs, None, tmp_path / f"replay_{i}", confirm_hook=_approve)
            for i in range(3)
        ]
        assert fake.call_count == calls_after_record
        assert len(confirm_calls) == 4
        posts_after_replays = [
            e for e in site.access_log if e[0] == "POST" and e[1] == "/api/execute"
        ]
        assert len(posts_after_replays) == 4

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


def test_m4_recorder_readonly_read_table_next_danger_blocked_zero_writes(tmp_path: Path) -> None:
    # On /list-danger: [1] is #items-table, [2] is #btn-fake-next ("执行").
    script = [
        make_tool_turn(
            "read_table",
            {
                "ref_id": 1,
                "next_ref_id": 2,
                "max_pages": 3,
                "intent": "读取表格并翻页",
            },
        ),
        make_tool_turn("finish", {"outputs": {}}),
    ]
    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        rec = record_flow(
            "只读列表页",
            flow_name="ro-danger-next",
            start_url_expr="{input.base_url}/list-danger",
            sites=["127.0.0.1"],
            level="readonly",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "m4_rec",
            model_client=client,
        )
        assert rec.status == "blocked"
        assert rec.reason == ReasonCode.DANGER_BLOCKED
        write_reqs = [e for e in site.access_log if e[0] in ("POST", "PUT", "PATCH", "DELETE")]
        assert write_reqs == []


def test_m5_recorder_write_danger_click_without_confirm_hook_stops_zero_writes(
    tmp_path: Path,
) -> None:
    # Write mode with confirm_hook=None MUST stop (fail-closed) before clicking "执行" (ref_id=8)
    script = [make_tool_turn("click", {"ref_id": 8, "intent": "点击执行"})]
    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        rec = record_flow(
            "写模式表单执行",
            flow_name="write-no-hook",
            start_url_expr="{input.base_url}/form",
            sites=["127.0.0.1"],
            level="write",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "m5_rec",
            model_client=client,
            confirm_hook=None,
        )
        assert rec.status == "human_needed"
        assert rec.reason == ReasonCode.HUMAN_NEEDED
        write_reqs = [e for e in site.access_log if e[0] in ("POST", "PUT", "PATCH", "DELETE")]
        assert write_reqs == []


def test_m7_recorder_blocks_out_of_allowlist_navigation_after_click(tmp_path: Path) -> None:
    # Start on allowed site (127.0.0.1), click link navigating to localhost (outside allowlist).
    script = [
        make_tool_turn("click", {"ref_id": 1, "intent": "点击站外链接"}),
        make_tool_turn("finish", {"outputs": {}}),
    ]
    with FictionalTestSite() as allowed_site, FictionalTestSite() as outside_site:
        outside_url = outside_site.base_url.replace("127.0.0.1", "localhost") + "/list?page=1"
        with FakeModelServer(script) as fake:
            client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
            rec = record_flow(
                "检查站内链接",
                flow_name="m7-allowlist",
                start_url_expr="{input.base_url}/external-link?to={input.ext_url}",
                sites=["127.0.0.1"],
                level="readonly",
                inputs_schema={"base_url": "string", "ext_url": "string"},
                sample_inputs={"base_url": allowed_site.base_url, "ext_url": outside_url},
                workdir=tmp_path / "m7_rec",
                model_client=client,
            )
            assert rec.status == "blocked"
            assert rec.reason == ReasonCode.SITE_BLOCKED
            # Model must NOT be called a second time with the out-of-allowlist page snapshot
            assert fake.call_count == 1


def test_m8_screenshot_disabled_by_default_and_s5_thinking_omitted_when_unset(
    tmp_path: Path,
) -> None:
    png = tmp_path / "sample.png"
    png.write_bytes(bytes.fromhex("89504e470d0a1a0a") + b"0" * 32)
    script = [
        make_tool_turn("finish", {"outputs": {}}),
        make_tool_turn("finish", {"outputs": {}}),
    ]
    with FakeModelServer(script) as fake:
        # Default config: send_screenshot=False, thinking_locate=None
        default_client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="demo-v41"))
        default_client.chat(
            mode="record",
            step_id="s1",
            messages=[{"role": "user", "content": "hello"}],
            image_path=png,
        )
        req0 = fake.requests_log[0]
        assert "image_url" not in json.dumps(req0)
        assert "thinking" not in req0

        # Opt-in send_screenshot=True + explicit thinking_locate=True
        img_client = OpenAICompatClient(
            ModelConfig(
                base_url=fake.base_url,
                model="demo-v41",
                send_screenshot=True,
                thinking_locate=True,
            )
        )
        img_client.chat(
            mode="record",
            step_id="s2",
            messages=[{"role": "user", "content": "hello"}],
            image_path=png,
        )
        req1 = fake.requests_log[1]
        assert "image_url" in json.dumps(req1)
        assert req1.get("thinking") == {"type": "enabled"}


def test_s6_recorder_malformed_args_returns_failed_and_blocks_cred_in_non_login_field(
    tmp_path: Path,
) -> None:
    # 1. Missing ref_id should return status='failed' instead of raising KeyError
    bad_arg_script = [make_tool_turn("click", {"intent": "缺少ref_id"})]
    with FictionalTestSite() as site, FakeModelServer(bad_arg_script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        rec = record_flow(
            "坏参数测试",
            flow_name="s6-bad-args",
            start_url_expr="{input.base_url}/form",
            sites=["127.0.0.1"],
            level="readonly",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "s6_args",
            model_client=client,
        )
        assert rec.status == "failed"
        assert rec.reason == ReasonCode.INVALID_FLOW

    # 2. Filling {cred:...} into a non-login field (#env_name, ref_id=1) MUST be blocked
    cred_script = [
        make_tool_turn(
            "fill",
            {"ref_id": 1, "value_expr": "{cred:demo.password}", "intent": "把口令填入环境名"},
        )
    ]
    with FictionalTestSite() as site, FakeModelServer(cred_script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        rec2 = record_flow(
            "凭据误填测试",
            flow_name="s6-cred-field",
            start_url_expr="{input.base_url}/form",
            sites=["127.0.0.1"],
            level="write",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "s6_cred",
            model_client=client,
        )
        assert rec2.status == "blocked"
        assert rec2.reason == ReasonCode.CREDENTIAL_ERROR
