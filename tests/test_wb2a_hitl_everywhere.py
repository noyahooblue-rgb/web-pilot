"""WB2a / P1-WP4-3: a second-factor, captcha or QR page stops the run wherever it shows up:
after any navigation and after a click that navigates, not only inside a login step."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from playwright.sync_api import Page

from web_pilot.engine import ReasonCode, run
from web_pilot.flow import validate_flow_data
from web_pilot.testsite import FictionalTestSite


def _flow(steps: list[dict[str, Any]]) -> Any:
    return validate_flow_data(
        {
            "name": "wb2a-hitl",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {},
            "steps": steps,
        }
    )


_READ_H1 = {
    "id": "r",
    "intent": "read the heading",
    "action": "read_text",
    "target": [{"strategy": "css", "value": "h1"}],
}


def test_goto_onto_a_second_factor_page_stops_the_run(tmp_path: Path) -> None:
    flow = _flow(
        [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/login-2fa"},
            _READ_H1,
        ]
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "human_needed"
    assert res.reason == ReasonCode.HUMAN_NEEDED
    assert res.failed_step_id == "g"


def test_click_that_leads_to_a_second_factor_page_stops_the_run(tmp_path: Path) -> None:
    flow = _flow(
        [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/to-2fa"},
            {
                "id": "c",
                "intent": "continue",
                "action": "click",
                "target": [{"strategy": "css", "value": "#go-on"}],
            },
            _READ_H1,
        ]
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "human_needed"
    assert res.reason == ReasonCode.HUMAN_NEEDED
    assert res.failed_step_id == "c"


def test_the_human_continue_hook_is_used_after_a_goto_too(tmp_path: Path) -> None:
    flow = _flow(
        [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/login-2fa"},
            _READ_H1,
        ]
    )
    kinds: list[str] = []

    def _hook(_page: Page, kind: str) -> None:
        kinds.append(kind)

    with FictionalTestSite() as site:
        res = run(
            flow, {"base_url": site.base_url}, None, tmp_path / "r", human_continue_hook=_hook
        )
    assert kinds == ["two_factor"]
    assert res.status == "passed"


def test_an_ordinary_page_is_not_stopped(tmp_path: Path) -> None:
    flow = _flow(
        [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/list?page=1"},
            _READ_H1,
        ]
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "passed"
