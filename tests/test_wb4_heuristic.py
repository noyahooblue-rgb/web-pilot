"""WB4 / WP-O2 (WQ3): a deterministic pre-match before the model is asked.

Only for readonly flows. It may change locator candidates and nothing else. The result is a
normal pending proposal that a person has to adopt; the review page says where it came from.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import run
from web_pilot.fake_model import FakeModelServer, make_tool_turn
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS, LocatorCandidate, load_flow, validate_flow_data
from web_pilot.healer import HealProposal, accept_proposal, heal_flow, load_proposal
from web_pilot.heuristic import (
    DEFAULT_MIN_MARGIN,
    DEFAULT_MIN_SCORE,
    propose_locator,
)
from web_pilot.llm import ModelConfig
from web_pilot.snapshot import InteractiveElement, PageSnapshot
from web_pilot.testsite import FictionalTestSite
from web_pilot.workbench import create_workbench_app

KW = tuple(DEFAULT_DANGER_KEYWORDS)


def _el(ref: int, role: str, name: str, **kw: Any) -> InteractiveElement:
    return InteractiveElement(
        ref_id=ref,
        role=role,
        tag=kw.get("tag", "a" if role == "link" else "button"),
        name=name,
        input_type="",
        value_masked="",
        disabled=False,
        checked=None,
        candidates=(LocatorCandidate(strategy="role", role=role, name=name),),
    )


def _snap(*elements: InteractiveElement) -> PageSnapshot:
    return PageSnapshot(
        url="http://127.0.0.1/x",
        title="t",
        elements=tuple(elements),
        text_summary="",
        annotated_screenshot=None,
    )


def _step(role: str = "link", name: str = "Open report", strategy: str = "role") -> Any:
    target: dict[str, Any] = (
        {"strategy": "role", "role": role, "name": name, "exact": True}
        if strategy == "role"
        else {"strategy": "css", "value": "#old"}
    )
    flow = validate_flow_data(
        {
            "name": "wb4-unit",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {},
            "outputs": {},
            "steps": [{"id": "c", "intent": "open", "action": "click", "target": [target]}],
        }
    )
    return flow.steps[0]


# --- the matcher ---


def test_defaults_are_the_ruled_ones() -> None:
    assert DEFAULT_MIN_SCORE == 0.85
    assert DEFAULT_MIN_MARGIN == 0.10


def test_a_small_rename_of_the_same_kind_of_element_matches() -> None:
    snap = _snap(_el(1, "link", "Open reports"), _el(2, "link", "Help"), _el(3, "button", "Go"))
    match = propose_locator(_step(name="Open report"), snap, KW)
    assert match is not None
    assert match.element.ref_id == 1
    assert DEFAULT_MIN_SCORE <= match.score <= 1.0
    assert match.score - match.runner_up >= DEFAULT_MIN_MARGIN


def test_case_spacing_and_punctuation_do_not_matter() -> None:
    snap = _snap(_el(1, "link", "  OPEN  Report »"), _el(2, "link", "Help"))
    match = propose_locator(_step(name="Open report"), snap, KW)
    assert match is not None and match.element.ref_id == 1 and match.score == 1.0


def test_the_role_must_be_the_same() -> None:
    snap = _snap(_el(1, "button", "Open report"), _el(2, "link", "Help"))
    assert propose_locator(_step(role="link", name="Open report"), snap, KW) is None


def test_a_different_name_is_not_a_match() -> None:
    snap = _snap(_el(1, "link", "Quarterly summary"), _el(2, "link", "Help"))
    assert propose_locator(_step(name="Open report"), snap, KW) is None


def test_two_equally_good_candidates_are_ambiguous() -> None:
    snap = _snap(_el(1, "link", "Open reports"), _el(2, "link", "Open report s"))
    assert propose_locator(_step(name="Open report"), snap, KW) is None


def test_a_best_match_with_a_danger_word_is_dropped_whole() -> None:
    snap = _snap(_el(1, "link", "Open reports"), _el(2, "link", "Help center"))
    assert propose_locator(_step(name="Open report"), snap, KW) is not None
    # 'reports' is a danger word here: the best match is dropped, no fallback to the next
    assert propose_locator(_step(name="Open report"), snap, (*KW, "reports")) is None


def test_a_step_without_a_role_locator_gets_no_heuristic() -> None:
    snap = _snap(_el(1, "link", "Open report"))
    assert propose_locator(_step(strategy="css"), snap, KW) is None


def test_thresholds_can_be_raised_but_never_lowered() -> None:
    snap = _snap(_el(1, "link", "Open reports"), _el(2, "link", "Help"))
    with pytest.raises(ValueError):
        propose_locator(_step(), snap, KW, min_score=0.5)
    with pytest.raises(ValueError):
        propose_locator(_step(), snap, KW, min_margin=0.01)
    assert propose_locator(_step(), snap, KW, min_score=0.99) is None  # raised: stricter


# --- in a real heal ---

_ORIGIN_HEADERS = {"Origin": "http://testserver"}


def _flow_dict(level: str = "readonly") -> dict[str, Any]:
    return {
        "name": "wb4-heal",
        "version": 1,
        "level": level,
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {"title": "{steps.title.out}"},
        "steps": [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/list"},
            {
                "id": "to_form",
                "intent": "go to the form page",
                "action": "click",
                "target": [
                    {"strategy": "role", "role": "link", "name": "前往表单页", "exact": True}
                ],
            },
            {
                "id": "title",
                "intent": "read the heading",
                "action": "read_text",
                "target": [{"strategy": "css", "value": "h1"}],
            },
        ],
    }


def _write(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _broken_run(site: FictionalTestSite, flow_path: Path, tmp: Path) -> Any:
    site.set_mutations(link_label_tweak=True)
    failed = run(load_flow(flow_path), {"base_url": site.base_url}, None, tmp / "r1")
    assert failed.status == "failed" and failed.failed_step_id == "to_form"
    return failed


def test_a_simple_rename_heals_without_any_model_call(tmp_path: Path) -> None:
    flow_path = _write(tmp_path / "flow.yaml", _flow_dict())
    before = _sha(flow_path)
    with FictionalTestSite() as site:
        failed = _broken_run(site, flow_path, tmp_path)
        with FakeModelServer([]) as model:  # no turns: any request would fail the heal
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            res = heal_flow(
                flow_path=flow_path,
                inputs={"base_url": site.base_url},
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )
        assert res.status == "proposal_ready", res.message
        assert res.model_calls == 0
        assert res.proposal is not None
        prop = res.proposal
        assert prop.source == "heuristic"
        assert prop.score is not None and prop.score >= DEFAULT_MIN_SCORE
        assert prop.status == "pending"
        assert prop.verification_status == "passed"
        assert _sha(flow_path) == before  # nothing was adopted
        assert prop.diff_modified == ["to_form"]
        assert prop.proposal_path is not None
        saved = load_proposal(prop.proposal_path)
        assert saved.source == "heuristic" and saved.score == prop.score


def test_only_the_locator_of_the_failed_step_changes(tmp_path: Path) -> None:
    flow_path = _write(tmp_path / "flow.yaml", _flow_dict())
    with FictionalTestSite() as site:
        failed = _broken_run(site, flow_path, tmp_path)
        with FakeModelServer([]) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            res = heal_flow(
                flow_path=flow_path,
                inputs={"base_url": site.base_url},
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )
    assert res.proposal is not None
    old = yaml.safe_load(flow_path.read_text(encoding="utf-8"))
    new = yaml.safe_load(res.proposal.proposed_yaml)
    for before, after in zip(old["steps"], new["steps"], strict=True):
        if before["id"] == "to_form":
            assert {k: v for k, v in before.items() if k != "target"} == {
                k: v for k, v in after.items() if k != "target"
            }
            assert before["target"] != after["target"]
        else:
            assert before == after
    assert new["version"] == old["version"] + 1
    assert {k: v for k, v in old.items() if k not in {"steps", "version"}} == {
        k: v for k, v in new.items() if k not in {"steps", "version"}
    }


def test_adopted_heuristic_and_adopted_model_proposals_replay_identically(tmp_path: Path) -> None:
    with FictionalTestSite() as site:
        site.set_mutations(link_label_tweak=True)
        outputs: dict[str, Any] = {}
        for label, use_heuristic in (("heuristic", True), ("model", False)):
            flow_path = _write(tmp_path / f"{label}.yaml", _flow_dict())
            failed = run(
                load_flow(flow_path), {"base_url": site.base_url}, None, tmp_path / f"{label}-r1"
            )
            turns = [
                make_tool_turn(
                    "propose_patch",
                    {
                        "target": [
                            {
                                "strategy": "role",
                                "role": "link",
                                "name": "前往表单页 »",
                                "exact": True,
                            }
                        ],
                        "rationale": "link text got a trailing marker",
                    },
                )
            ]
            with FakeModelServer(turns if not use_heuristic else []) as model:
                cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
                res = heal_flow(
                    flow_path=flow_path,
                    inputs={"base_url": site.base_url},
                    creds=None,
                    model_config=cfg,
                    workdir=tmp_path / f"{label}-heal",
                    failed_run=failed,
                    heuristic=use_heuristic,
                )
            assert res.status == "proposal_ready", res.message
            assert res.model_calls == (0 if use_heuristic else 1)
            assert res.proposal is not None and res.proposal.proposal_path is not None
            assert res.proposal.source == ("heuristic" if use_heuristic else "model")
            accept_proposal(res.proposal.proposal_path, flow_path)
            replay = run(
                load_flow(flow_path), {"base_url": site.base_url}, None, tmp_path / f"{label}-r2"
            )
            assert replay.status == "passed", replay.error
            assert replay.model_calls == 0
            outputs[label] = replay.outputs
        assert outputs["heuristic"] == outputs["model"]
        site.reset_mutations()
        original = run(
            load_flow(_write(tmp_path / "orig.yaml", _flow_dict())),
            {"base_url": site.base_url},
            None,
            tmp_path / "orig-r",
        )
        assert original.outputs == outputs["heuristic"]


def test_a_write_flow_never_uses_the_heuristic(tmp_path: Path) -> None:
    data = _flow_dict("write")
    data["steps"][1]["confirm"] = "human"
    flow_path = _write(tmp_path / "flow.yaml", data)
    with FictionalTestSite() as site:
        site.set_mutations(link_label_tweak=True)
        failed = run(
            load_flow(flow_path),
            {"base_url": site.base_url},
            None,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
        )
        assert failed.status == "failed"
        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [
                        {"strategy": "role", "role": "link", "name": "前往表单页 »", "exact": True}
                    ],
                    "rationale": "marker added",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1")
            res = heal_flow(
                flow_path=flow_path,
                inputs={"base_url": site.base_url},
                creds=DictCredentialProvider({}),
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
            )
    assert res.model_calls == 1
    if res.proposal is not None:
        assert res.proposal.source == "model"


def test_thresholds_below_the_defaults_are_refused(tmp_path: Path) -> None:
    flow_path = _write(tmp_path / "flow.yaml", _flow_dict())
    cfg = ModelConfig(base_url="http://127.0.0.1:9/v1", model="m")
    for min_score, min_margin in ((0.5, 0.10), (0.85, 0.0)):
        with pytest.raises(ValueError):
            heal_flow(
                flow_path=flow_path,
                inputs={},
                creds=None,
                model_config=cfg,
                workdir=tmp_path / "h",
                heuristic_min_score=min_score,
                heuristic_min_margin=min_margin,
            )


# --- bookkeeping and the review page ---


def test_old_proposal_files_without_a_source_still_load() -> None:
    data = {
        "proposal_id": "p",
        "status": "pending",
        "flow_name": "f",
        "original_version": 1,
        "proposed_version": 2,
        "original_sha256": "0" * 64,
        "failed_step_id": "s",
        "failure_reason": "PAGE_CHANGED",
        "verification_status": "passed",
        "proposed_yaml": "x: 1",
    }
    prop = HealProposal.from_dict(data)
    assert prop.source == "model" and prop.score is None


def _workbench(tmp_path: Path, **extra: Any) -> TestClient:
    for name in ("flows", "runs", "proposals"):
        (tmp_path / name).mkdir()
    flow_text = yaml.safe_dump(_flow_dict(), allow_unicode=True, sort_keys=False)
    (tmp_path / "flows" / "f.yaml").write_text(flow_text, encoding="utf-8")
    proposal = {
        "proposal_id": "prop-h",
        "status": "pending",
        "flow_name": "wb4-heal",
        "original_version": 1,
        "proposed_version": 2,
        "original_sha256": "0" * 64,
        "failed_step_id": "to_form",
        "failure_reason": "PAGE_CHANGED",
        "rationale": "r",
        "diff_added": [],
        "diff_removed": [],
        "diff_modified": ["to_form"],
        "screenshot_before": None,
        "screenshot_after": None,
        "verification_status": "passed",
        "verification_note": "ok",
        "proposed_yaml": flow_text,
        "created_at": "2026-12-09T00:00:00Z",
        **extra,
    }
    (tmp_path / "proposals" / "prop-h.json").write_text(json.dumps(proposal), encoding="utf-8")
    app = create_workbench_app(
        flows_dir=tmp_path / "flows",
        runs_dir=tmp_path / "runs",
        proposals_dir=tmp_path / "proposals",
        on_human_continue=lambda _rid: None,
    )
    return TestClient(app)


def test_the_review_page_says_it_is_heuristic_and_shows_the_score(tmp_path: Path) -> None:
    client = _workbench(tmp_path, source="heuristic", score=0.9137)
    page = client.get("/proposals/prop-h").text
    assert "source=heuristic" in page
    assert "0.91" in page
    listing = client.get("/").text
    assert "source=heuristic" in listing


def test_a_model_proposal_is_labelled_as_such(tmp_path: Path) -> None:
    client = _workbench(tmp_path)
    page = client.get("/proposals/prop-h").text
    assert "source=model" in page
    assert "source=heuristic" not in page
