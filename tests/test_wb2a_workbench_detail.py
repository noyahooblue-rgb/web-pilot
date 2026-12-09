"""WB2a / P2-WP3: error details returned by the workbench never carry a server path."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from web_pilot import workbench
from web_pilot.workbench import create_workbench_app

_ORIGIN_HEADERS = {"Origin": "http://testserver"}
_SECRET_DIR = "/tmp/wb2a-private-dir"


def _app(tmp_path: Path) -> tuple[TestClient, str]:
    for name in ("flows", "runs", "proposals"):
        (tmp_path / name).mkdir()
    flow = {
        "name": "demo-list-readonly",
        "version": 1,
        "level": "readonly",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {},
        "steps": [{"id": "s", "intent": "open", "action": "goto", "url": "{input.base_url}/x"}],
    }
    flow_text = yaml.safe_dump(flow, allow_unicode=True, sort_keys=False)
    (tmp_path / "flows" / "demo.yaml").write_text(flow_text, encoding="utf-8")
    proposal = {
        "proposal_id": "prop-1",
        "status": "pending",
        "flow_name": "demo-list-readonly",
        "original_version": 1,
        "proposed_version": 2,
        "original_sha256": "0" * 64,
        "failed_step_id": "s",
        "failure_reason": "LOCATOR_NOT_FOUND",
        "rationale": "x",
        "diff_added": [],
        "diff_removed": [],
        "diff_modified": ["s"],
        "screenshot_before": None,
        "screenshot_after": None,
        "verification_status": "verified",
        "verification_note": "ok",
        "proposed_yaml": flow_text,
        "created_at": "2026-12-07T00:00:00Z",
    }
    (tmp_path / "proposals" / "prop-1.json").write_text(json.dumps(proposal), encoding="utf-8")
    app = create_workbench_app(
        flows_dir=tmp_path / "flows",
        runs_dir=tmp_path / "runs",
        proposals_dir=tmp_path / "proposals",
        on_human_continue=lambda _rid: None,
    )
    return TestClient(app), str(app.state.csrf_token)


@pytest.mark.parametrize(
    "action,patched", [("accept", "accept_proposal"), ("reject", "reject_proposal")]
)
def test_failure_detail_has_no_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str, patched: str
) -> None:
    client, token = _app(tmp_path)

    def _boom(*_a: object, **_k: object) -> None:
        raise ValueError(f"cannot write {_SECRET_DIR}/flow.yaml")

    monkeypatch.setattr(workbench, patched, _boom)
    resp = client.post(
        f"/proposals/prop-1/{action}",
        headers=_ORIGIN_HEADERS,
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code == 400
    assert _SECRET_DIR not in resp.text
