"""WB2b / WP-O4 + WQ1: evidence screenshot policy (all | key | none)."""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any

import pytest

from web_pilot.engine import run
from web_pilot.evidence import resolve_screenshot_mode
from web_pilot.flow import FlowValidationError, validate_flow_data
from web_pilot.testsite import FictionalTestSite


def _data(level: str = "readonly", **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "name": "wb2b-evidence",
        "version": 1,
        "level": level,
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {},
        "steps": [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/form"},
            {
                "id": "r1",
                "intent": "read heading",
                "action": "read_text",
                "target": [{"strategy": "css", "value": "h1"}],
            },
            {
                "id": "r2",
                "intent": "read heading again",
                "action": "read_text",
                "target": [{"strategy": "css", "value": "h1"}],
            },
            {
                "id": "r3",
                "intent": "read heading last",
                "action": "read_text",
                "target": [{"strategy": "css", "value": "h1"}],
            },
        ],
    }
    data.update(extra)
    return data


def _pngs(root: Path) -> set[str]:
    return {p.name for p in (root / "evidence").glob("*.png")}


# ---- resolution rules ----------------------------------------------------------------


def test_defaults_follow_flow_level() -> None:
    assert resolve_screenshot_mode("readonly", None) == "key"
    assert resolve_screenshot_mode("write", None) == "all"


def test_debug_and_explicit_all_win() -> None:
    assert resolve_screenshot_mode("readonly", "key", debug=True) == "all"
    assert resolve_screenshot_mode("readonly", "all") == "all"


def test_write_level_refuses_none() -> None:
    with pytest.raises(ValueError, match="none"):
        resolve_screenshot_mode("write", "none")


def test_none_on_readonly_logs_a_loud_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="web_pilot.evidence"):
        assert resolve_screenshot_mode("readonly", "none") == "none"
    assert any(r.levelno >= logging.WARNING and "none" in r.getMessage() for r in caplog.records)


def test_flow_file_with_write_and_none_is_rejected_on_load() -> None:
    with pytest.raises(FlowValidationError):
        validate_flow_data(_data("write", evidence_screenshots="none"))


def test_flow_file_with_unknown_mode_is_rejected_on_load() -> None:
    with pytest.raises(FlowValidationError):
        validate_flow_data(_data(evidence_screenshots="sometimes"))


def test_flow_file_accepts_the_three_modes() -> None:
    for mode in ("all", "key"):
        assert validate_flow_data(_data(evidence_screenshots=mode)).evidence_screenshots == mode
    assert validate_flow_data(_data("readonly", evidence_screenshots="none")).level == "readonly"


# ---- behaviour in a real run ------------------------------------------------------------


def test_readonly_default_keeps_key_shots_and_digests_for_the_rest(tmp_path: Path) -> None:
    flow = validate_flow_data(_data())
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "passed", res.error
    shots = _pngs(tmp_path / "r")
    assert "g_after.png" in shots  # navigation changes the page state: kept
    assert "r3_after.png" in shots  # the last step is always kept
    assert not {"r1_before.png", "r1_after.png", "r2_before.png", "r2_after.png"} & shots
    middle = next(s for s in res.steps if s.step_id == "r1")
    assert middle.screenshot_after is None
    assert middle.snapshot_excerpt
    assert middle.text_digest == hashlib.sha256(middle.snapshot_excerpt.encode()).hexdigest()


def test_all_mode_keeps_before_and_after_of_every_step(tmp_path: Path) -> None:
    flow = validate_flow_data(_data(evidence_screenshots="all"))
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "passed", res.error
    shots = _pngs(tmp_path / "r")
    for sid in ("g", "r1", "r2", "r3"):
        assert f"{sid}_before.png" in shots
        assert f"{sid}_after.png" in shots


def test_write_flow_defaults_to_all(tmp_path: Path) -> None:
    flow = validate_flow_data(_data("write"))
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "passed", res.error
    shots = _pngs(tmp_path / "r")
    assert {"r1_before.png", "r1_after.png", "r2_before.png", "r2_after.png"} <= shots


def test_run_override_none_takes_no_pictures(tmp_path: Path) -> None:
    flow = validate_flow_data(_data())
    with FictionalTestSite() as site:
        res = run(
            flow,
            {"base_url": site.base_url},
            None,
            tmp_path / "r",
            evidence_screenshots="none",
        )
    assert res.status == "passed", res.error
    assert _pngs(tmp_path / "r") == set()
    assert all(s.text_digest for s in res.steps)


def test_run_refuses_none_for_a_write_flow(tmp_path: Path) -> None:
    flow = validate_flow_data(_data("write"))
    with FictionalTestSite() as site, pytest.raises(ValueError, match="none"):
        run(
            flow,
            {"base_url": site.base_url},
            None,
            tmp_path / "r",
            evidence_screenshots="none",
        )


def test_failed_step_keeps_its_own_shot_and_the_previous_state(tmp_path: Path) -> None:
    data = _data()
    data["steps"][2]["target"] = [{"strategy": "css", "value": "#no-such-element"}]
    data["steps"][2]["timeout_ms"] = 600
    flow = validate_flow_data(data)
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "failed"
    assert res.failed_step_id == "r2"
    bad = res.steps[-1]
    assert bad.screenshot_after is not None
    assert bad.screenshot_before == "g_after.png"
    shots = _pngs(tmp_path / "r")
    assert bad.screenshot_after in shots
    assert "g_after.png" in shots


def test_headed_debug_run_keeps_everything(tmp_path: Path) -> None:
    assert resolve_screenshot_mode("readonly", None, debug=True) == "all"
