"""W-08 acceptance tests: 6 CLI subcommands E2E, sequential flow chain, and SSR workbench."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from web_pilot.cli import main as cli_main
from web_pilot.credentials import LocalEncryptedCredentialStore
from web_pilot.engine import ReasonCode, RunResult, StepEvidence, run
from web_pilot.fake_model import FakeModelServer, make_tool_turn
from web_pilot.flow import load_flow
from web_pilot.healer import heal_flow
from web_pilot.llm import ModelConfig
from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER, FictionalTestSite
from web_pilot.workbench import create_workbench_app, save_run_record


def _dump_yaml(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def _make_creds_store(path: Path) -> Path:
    store = LocalEncryptedCredentialStore(path, force_fernet=True)
    store.set("demo.username", DEFAULT_DEMO_USER)
    store.set("demo.password", DEFAULT_DEMO_PASS)
    return path


def _list_flow_dict() -> dict[str, Any]:
    return {
        "name": "demo-list-readonly",
        "version": 1,
        "level": "readonly",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "虚构测试站点"},
        "outputs": {"rows": "{steps.read_rows.out}"},
        "steps": [
            {
                "id": "open_list",
                "intent": "打开虚构任务列表页",
                "action": "goto",
                "url": "{input.base_url}/list?page=1",
                "expect": {"visible": [{"strategy": "css", "value": "#items-table"}]},
            },
            {
                "id": "read_rows",
                "intent": "翻页读取表格全部条目",
                "action": "read_table",
                "target": [{"strategy": "css", "value": "#items-table"}],
                "next": [{"strategy": "css", "value": "#btn-next-page"}],
                "max_pages": 3,
            },
        ],
    }


def _form_flow_dict() -> dict[str, Any]:
    return {
        "name": "demo-form-write",
        "version": 1,
        "level": "write",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "虚构测试站点", "module_name": "模块名"},
        "outputs": {"status": "{steps.wait_done.out}"},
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
            },
            {
                "id": "fill_modules",
                "intent": "填写来自列表页的模块名",
                "action": "fill",
                "target": [{"strategy": "css", "value": "#modules"}],
                "value": "{input.module_name}",
            },
            {
                "id": "click_execute",
                "intent": "点击执行按钮提交表单",
                "action": "click",
                "confirm": "human",
                "target": [{"strategy": "css", "value": "#btn-execute"}],
            },
            {
                "id": "wait_done",
                "intent": "等待任务完成",
                "action": "wait_for",
                "target": [{"strategy": "css", "value": "#job-status"}],
                "expect": {"text_contains": "done"},
            },
        ],
    }


def test_cli_record_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """W-08 #1a: CLI `record` subcommand records a readonly flow and verifies replay."""
    with FictionalTestSite() as site:
        turns = [
            make_tool_turn(
                "read_table",
                {"ref_id": 1, "next_ref_id": 5, "max_pages": 3, "intent": "翻页读取表格"},
            ),
            make_tool_turn("finish", {"outputs": {"rows": "{steps.step_02.out}"}}),
        ]
        out_flow = tmp_path / "recorded.yaml"
        with FakeModelServer(turns) as model:
            rc = cli_main(
                [
                    "record",
                    "--goal",
                    "读取虚构列表页",
                    "--start-url",
                    "{input.base_url}/list?page=1",
                    "--site",
                    "127.0.0.1",
                    "--flow-name",
                    "cli-recorded-list",
                    "--level",
                    "readonly",
                    "--output",
                    str(out_flow),
                    "--workdir",
                    str(tmp_path / "rec_wd"),
                    "--model-url",
                    model.base_url,
                    "--model-name",
                    "fake-v1",
                    "--input",
                    f"base_url={site.base_url}",
                ]
            )
        captured = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert captured["status"] in {"saved", "passed"}
        assert out_flow.exists()
        assert load_flow(out_flow).name == "cli-recorded-list"


def test_cli_run_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """W-08 #1b: CLI `run` subcommand replays flow deterministically and saves run record."""
    with FictionalTestSite() as site:
        flow_path = _dump_yaml(tmp_path / "list.yaml", _list_flow_dict())
        runs_dir = tmp_path / "runs"
        rc = cli_main(
            [
                "run",
                "--flow",
                str(flow_path),
                "--workdir",
                str(tmp_path / "run_wd"),
                "--input",
                f"base_url={site.base_url}",
                "--save-run-dir",
                str(runs_dir),
                "--run-id",
                "run-cli-001",
            ]
        )
        captured = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert captured["status"] == "passed"
        assert captured["model_calls"] == 0
        assert len(captured["outputs"]["rows"]) == 9
        assert (runs_dir / "run-cli-001.json").exists()


def test_cli_diff_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """W-08 #1c: CLI `diff` subcommand reports added/modified steps between two flows."""
    old_data = _list_flow_dict()
    new_data = _list_flow_dict()
    new_data["version"] = 2
    new_data["steps"][0]["expect"] = {"text_contains": "虚构"}
    new_data["steps"].append(
        {
            "id": "extra_wait",
            "intent": "确认列表标题可见",
            "action": "wait_for",
            "target": [{"strategy": "css", "value": "h1"}],
        }
    )
    f_old = _dump_yaml(tmp_path / "old.yaml", old_data)
    f_new = _dump_yaml(tmp_path / "new.yaml", new_data)

    rc = cli_main(["diff", str(f_old), str(f_new)])
    captured = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert "open_list" in captured["modified"]
    assert "extra_wait" in captured["added"]


def test_cli_heal_and_accept_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """W-08 #1d & #1e: CLI `heal` creates pending proposal, CLI `accept` bumps version +1."""
    with FictionalTestSite() as site:
        site.set_mutations(table_reorder=True)
        flow_data = _list_flow_dict()
        flow_data["steps"][0]["expect"] = {
            "visible": [{"strategy": "css", "value": "th:first-child:has-text('编号')"}]
        }
        flow_path = _dump_yaml(tmp_path / "list_heal.yaml", flow_data)
        proposals_dir = tmp_path / "proposals"

        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "expect": {
                        "visible": [{"strategy": "css", "value": "th:first-child:has-text('状态')"}]
                    },
                    "rationale": "列顺序已变更",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            rc_heal = cli_main(
                [
                    "heal",
                    "--flow",
                    str(flow_path),
                    "--workdir",
                    str(tmp_path / "heal_wd"),
                    "--proposals-dir",
                    str(proposals_dir),
                    "--model-url",
                    model.base_url,
                    "--model-name",
                    "fake-heal-v1",
                    "--input",
                    f"base_url={site.base_url}",
                ]
            )
        heal_out = json.loads(capsys.readouterr().out)
        assert rc_heal == 0
        assert heal_out["status"] == "proposal_ready"
        proposal_file = proposals_dir / heal_out["proposal_file"]
        assert proposal_file.exists()
        assert load_flow(flow_path).version == 1

        rc_accept = cli_main(
            [
                "accept",
                "--proposal",
                str(proposal_file),
                "--flow",
                str(flow_path),
            ]
        )
        acc_out = json.loads(capsys.readouterr().out)
        assert rc_accept == 0
        assert acc_out["status"] == "accepted"
        assert acc_out["version"] == 2
        assert load_flow(flow_path).version == 2


def test_cli_chain_e2e_list_to_form(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """W-08 #1f & #2: CLI `chain` maps list table row output into form write flow E2E."""
    with FictionalTestSite() as site:
        _dump_yaml(tmp_path / "list.yaml", _list_flow_dict())
        _dump_yaml(tmp_path / "form.yaml", _form_flow_dict())
        chain_path = _dump_yaml(
            tmp_path / "demo_chain.yaml",
            {
                "name": "list-to-form-chain",
                "steps": [
                    {
                        "id": "fetch_list",
                        "flow": "list.yaml",
                        "inputs": {"base_url": "{base_url}"},
                    },
                    {
                        "id": "submit_form",
                        "flow": "form.yaml",
                        "inputs": {
                            "base_url": "{base_url}",
                            "module_name": "{fetch_list.rows[0].模块}",
                        },
                    },
                ],
            },
        )
        creds_path = _make_creds_store(tmp_path / "creds.enc")

        rc = cli_main(
            [
                "chain",
                "--chain",
                str(chain_path),
                "--workdir",
                str(tmp_path / "chain_wd"),
                "--creds",
                str(creds_path),
                "--input",
                f"base_url={site.base_url}",
                "--auto-confirm",
            ]
        )
        captured = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert captured["status"] == "passed"
        assert captured["steps_completed"] == 2
        assert "fetch_list" in captured["outputs"]
        assert "submit_form" in captured["outputs"]


def test_workbench_pages_hitl_continue_and_proposal_accept_reject(tmp_path: Path) -> None:
    """W-08 #3 & R7: SSR workbench renders Chinese non-gray pages, HITL continue, accept/reject."""
    flows_dir = tmp_path / "flows"
    runs_dir = tmp_path / "runs"
    proposals_dir = tmp_path / "proposals"
    ev_dir = tmp_path / "evidence"
    for d in (flows_dir, runs_dir, proposals_dir, ev_dir):
        d.mkdir(parents=True, exist_ok=True)

    with FictionalTestSite() as site:
        site.set_mutations(table_reorder=True)
        flow_data = _list_flow_dict()
        flow_data["steps"][0]["expect"] = {
            "visible": [{"strategy": "css", "value": "th:first-child:has-text('编号')"}]
        }
        flow_path = _dump_yaml(flows_dir / "demo_list.yaml", flow_data)

        failed = run(load_flow(flow_path), {"base_url": site.base_url}, None, tmp_path / "r_fail")
        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "expect": {
                        "visible": [{"strategy": "css", "value": "th:first-child:has-text('状态')"}]
                    },
                    "rationale": "表格列顺序调整，首列变为状态",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            hres = heal_flow(
                flow_path=flow_path,
                inputs={"base_url": site.base_url},
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "heal_wd",
                proposals_dir=proposals_dir,
                failed_run=failed,
            )
        assert hres.proposal is not None
        for png in (tmp_path / "heal_wd" / "evidence").glob("*.png"):
            (ev_dir / png.name).write_bytes(png.read_bytes())

        hitl_result = RunResult(
            status="human_needed",
            reason=ReasonCode.HUMAN_NEEDED,
            failed_step_id="do_login",
            error="检测到扫码登录，等待人工完成",
            steps=[
                StepEvidence(
                    step_id="do_login",
                    action="login",
                    status="human_needed",
                    reason=ReasonCode.HUMAN_NEEDED,
                    duration_ms=420,
                    snapshot_excerpt="URL: http://127.0.0.1/login\nELEMENTS:\n[1] 扫码登录区域",
                    error="检测到扫码登录，请人工处理后点击继续",
                )
            ],
        )
        save_run_record(
            runs_dir,
            run_id="run-hitl-01",
            flow_name="demo-list-readonly",
            result=hitl_result,
            evidence_dir=ev_dir,
        )

        continued_ids: list[str] = []
        app = create_workbench_app(
            flows_dir=flows_dir,
            runs_dir=runs_dir,
            proposals_dir=proposals_dir,
            evidence_dir=ev_dir,
            on_human_continue=continued_ids.append,
        )
        client = TestClient(app)

        r_idx = client.get("/")
        assert r_idx.status_code == 200
        assert "流程工作台" in r_idx.text
        assert 'name="viewport"' in r_idx.text
        assert "#FAF7F2" in r_idx.text
        assert "demo-list-readonly" in r_idx.text
        assert hres.proposal.proposal_id in r_idx.text

        r_run = client.get("/runs/run-hitl-01")
        assert r_run.status_code == 200
        assert "HUMAN_NEEDED" in r_run.text
        assert ">继续<" in r_run.text
        r_cont = client.post("/runs/run-hitl-01/continue", follow_redirects=False)
        assert r_cont.status_code == 303
        assert continued_ids == ["run-hitl-01"]

        pid = hres.proposal.proposal_id
        r_prop = client.get(f"/proposals/{pid}")
        assert r_prop.status_code == 200
        assert "采纳提案" in r_prop.text
        assert "驳回提案" in r_prop.text
        if hres.proposal.screenshot_before:
            r_img = client.get(f"/media/proposal/{pid}/{hres.proposal.screenshot_before}")
            assert r_img.status_code == 200
            assert r_img.headers["content-type"] == "image/png"
        assert client.get(f"/media/proposal/{pid}/../secret.png").status_code == 404

        r_acc = client.post(f"/proposals/{pid}/accept", follow_redirects=False)
        assert r_acc.status_code == 303
        assert load_flow(flow_path).version == 2
