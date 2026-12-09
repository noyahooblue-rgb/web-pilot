"""WB3c: the four P1 findings of the security review (event #325).

K1  gate: a file that is not UTF-8 must not be skipped silently
K2  heal patch: inserted pre-steps are limited to dismissing things
K3  net_guard: a credential box outside any <form> arms nothing; the form action is read safely
K4  engine: a click that opens a second-factor box on the same URL still stops the run
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
from playwright.sync_api import sync_playwright

from web_pilot.engine import ReasonCode, _launch_chromium, run
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS, LocatorCandidate, validate_flow_data
from web_pilot.gate import scan_directory
from web_pilot.healer import _apply_patch_to_raw
from web_pilot.net_guard import (
    LoginPolicy,
    arm_login,
    install_readonly_guard,
    open_login_window,
)
from web_pilot.snapshot import InteractiveElement, PageSnapshot
from web_pilot.testsite import FictionalTestSite

KW = tuple(DEFAULT_DANGER_KEYWORDS)
_DEL = "httpx." + "delete"  # built by concatenation: this file must not trip the gate

# --- K1: gate and file encodings ---


def _write_bytes(root: Path, rel: str, data: bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _rules(root: Path) -> set[str]:
    return {v.rule for v in scan_directory(root)}


def test_a_gbk_source_file_is_still_scanned_and_reported(tmp_path: Path) -> None:
    src = f"# -*- coding: gbk -*-\n# 说明：测试\n{_DEL}('http://127.0.0.1/x')\n"
    _write_bytes(tmp_path, "src/app.py", src.encode("gb18030"))
    rules = _rules(tmp_path)
    assert "R1" in rules  # the content was read and judged
    assert "R-GATE" in rules  # and the odd encoding is a finding of its own


def test_a_utf16_workflow_is_still_scanned_and_reported(tmp_path: Path) -> None:
    text = "on: push\njobs:\n  a:\n    runs-on: self-hosted\n    env:\n      T: ${{ secrets.X }}\n"
    _write_bytes(tmp_path, ".github/workflows/leak.yml", text.encode("utf-16"))
    rules = _rules(tmp_path)
    assert "R9/CI" in rules
    assert "R-GATE" in rules


def test_a_file_no_decoder_understands_is_a_finding_not_a_pass(tmp_path: Path) -> None:
    _write_bytes(tmp_path, "src/blob.py", b"\xff\xff\xff")
    assert "R-GATE" in _rules(tmp_path)


def test_plain_utf8_with_and_without_bom_stays_clean(tmp_path: Path) -> None:
    _write_bytes(tmp_path, "src/a.py", "x = '清单'\n".encode())
    _write_bytes(tmp_path, "src/b.py", "x = '清单'\n".encode("utf-8-sig"))
    assert _rules(tmp_path) == set()


# --- K2: heal pre-steps ---


def _raw(level: str = "write") -> dict[str, Any]:
    return {
        "name": "wb3c-heal",
        "version": 1,
        "level": level,
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {},
        "steps": [
            {"id": "s1", "intent": "open", "action": "goto", "url": "{input.base_url}/form"},
            {
                "id": "s2",
                "intent": "submit",
                "action": "click",
                "target": [{"strategy": "text", "value": "继续"}],
                "confirm": "human" if level == "write" else "none",
            },
        ],
    }


def _snapshot() -> PageSnapshot:
    close = InteractiveElement(
        ref_id=7,
        role="button",
        tag="button",
        name="关闭公告",
        input_type="",
        value_masked="",
        disabled=False,
        checked=None,
        candidates=(LocatorCandidate(strategy="css", value="#btn-close-overlay"),),
    )
    return PageSnapshot(
        url="http://127.0.0.1/form",
        title="t",
        elements=(close,),
        text_summary="",
        annotated_screenshot=None,
    )


def _insert(level: str, step: dict[str, Any]) -> tuple[Any, ReasonCode, str]:
    raw = _raw(level)
    flow = validate_flow_data(raw)
    return _apply_patch_to_raw(raw, flow, "s2", {"insert_before_steps": [step]}, _snapshot())


@pytest.mark.parametrize(
    "step",
    [
        {
            "id": "x",
            "intent": "fill",
            "action": "fill",
            "target": [{"strategy": "css", "value": "#amount"}],
            "value": "999999",
        },
        {
            "id": "x",
            "intent": "select",
            "action": "select",
            "target": [{"strategy": "css", "value": "#env"}],
            "value": "PROD",
        },
        {
            "id": "x",
            "intent": "tick",
            "action": "check",
            "target": [{"strategy": "css", "value": "#agree"}],
        },
        {"id": "x", "intent": "go", "action": "goto", "url": "http://127.0.0.1/elsewhere"},
        {
            "id": "x",
            "intent": "get",
            "action": "download",
            "target": [{"strategy": "css", "value": "a"}],
        },
        {"id": "x", "intent": "key", "action": "press", "value": "Enter"},
    ],
)
@pytest.mark.parametrize("level", ["write", "readonly"])
def test_inserted_steps_may_only_dismiss_things(level: str, step: dict[str, Any]) -> None:
    patched, reason, _ = _insert(level, step)
    assert patched is None
    assert reason == ReasonCode.INVALID_FLOW


def test_inserted_click_may_not_carry_extra_fields() -> None:
    step = {
        "id": "x",
        "intent": "close",
        "action": "click",
        "element_id": 7,
        "confirm": "none",
        "value": "x",
    }
    patched, reason, _ = _insert("write", step)
    assert patched is None
    assert reason == ReasonCode.INVALID_FLOW


def test_in_a_write_flow_an_inserted_click_must_point_at_a_snapshot_element() -> None:
    step = {
        "id": "x",
        "intent": "close",
        "action": "click",
        "target": [{"strategy": "css", "value": "#btn-ok"}],
    }
    patched, reason, _ = _insert("write", step)
    assert patched is None
    assert reason == ReasonCode.INVALID_FLOW


def test_an_inserted_click_on_a_snapshot_element_is_accepted() -> None:
    step = {"id": "x", "intent": "close the notice", "action": "click", "element_id": 7}
    patched, reason, msg = _insert("write", step)
    assert patched is not None, msg
    inserted = [s for s in patched["steps"] if s["id"] == "x"]
    assert inserted and inserted[0]["target"][0]["value"] == "#btn-close-overlay"


def test_in_a_readonly_flow_a_selector_click_is_still_fine() -> None:
    step = {
        "id": "x",
        "intent": "close",
        "action": "click",
        "target": [{"strategy": "css", "value": "#btn-close-overlay"}],
    }
    patched, _reason, msg = _insert("readonly", step)
    assert patched is not None, msg


def test_a_wait_for_pre_step_is_accepted() -> None:
    step = {"id": "x", "intent": "wait", "action": "wait_for", "element_id": 7}
    patched, _reason, msg = _insert("write", step)
    assert patched is not None, msg


# --- K3: net_guard ---


@pytest.fixture()
def site() -> Any:
    with FictionalTestSite() as s:
        yield s


def _post(page: Any, path: str) -> None:
    page.evaluate(
        "p => fetch(p, {method: 'POST', body: '{}'}).then(r => r.status).catch(() => -1)", path
    )


def test_a_password_box_outside_any_form_arms_nothing(site: FictionalTestSite) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [True])
            page = context.new_page()
            page.goto(f"{site.base_url}/ajax-login")
            refusal = arm_login(context, page, page.locator("#p"), KW)
            open_login_window(context)
            _post(page, "/ajax-login")
            _post(page, "/api/ajax-login")
        finally:
            browser.close()
    assert refusal is not None and "form" in refusal
    assert [e for e in site.access_log if e[0] == "POST"] == []


def test_a_form_field_named_action_cannot_hide_the_real_action(site: FictionalTestSite) -> None:
    clobbered = """
    document.body.insertAdjacentHTML('beforeend',
      '<form id=f method=post action="/login"><input name=action value=x>'
      + '<input id=pw2 type=password></form>')
    """
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [True])
            page = context.new_page()
            page.goto(f"{site.base_url}/form")
            page.evaluate(clobbered)
            refusal = arm_login(context, page, page.locator("#pw2"), KW)
            open_login_window(context)
            _post(page, "/login")  # the form's real action
            _post(page, "/form")  # the page itself
        finally:
            browser.close()
    assert refusal is None
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login")], posts


def test_backslashes_in_a_declared_path_mean_slashes() -> None:
    policy = LoginPolicy()
    assert policy.arm("http://127.0.0.1:5555", "\\api\\login", KW) is None
    policy.open_window()
    assert policy.allows("POST", "http://127.0.0.1:5555/api/login") is True


# --- K4: a same-URL second-factor popup ---


def test_a_click_that_opens_a_second_factor_box_on_the_same_url_stops_the_run(
    tmp_path: Path, site: FictionalTestSite
) -> None:
    flow = validate_flow_data(
        {
            "name": "wb3c-mfa",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {},
            "steps": [
                {
                    "id": "g",
                    "intent": "open",
                    "action": "goto",
                    "url": "{input.base_url}/same-url-2fa",
                },
                {
                    "id": "c",
                    "intent": "continue",
                    "action": "click",
                    "target": [{"strategy": "css", "value": "#open-mfa"}],
                },
                {
                    "id": "r",
                    "intent": "read",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "h1"}],
                },
            ],
        }
    )
    res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "human_needed"
    assert res.reason == ReasonCode.HUMAN_NEEDED
    assert res.failed_step_id == "c"
    assert cast(Any, res).steps[-1].step_id == "c"
