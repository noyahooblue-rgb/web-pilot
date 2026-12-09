"""WB5b (ruling #341): what the fast path refuses is refused, not handed to the browser.

P1-WP5  FastPathBlocked ends the run as blocked (DANGER_BLOCKED / SITE_BLOCKED) with zero browser
        requests; only FastPathFallback goes to the browser. The browser goto of a readonly flow
        checks the URL for danger words as well.
P2-WP6  the human window reads form method/action with getAttribute (no DOM clobbering).
P2-WP7  table cells are scrubbed on both paths; an HTTPError response is closed.
"""

from __future__ import annotations

import io
import urllib.error
import urllib.request
from collections.abc import Iterator
from email.message import Message
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import sync_playwright

from web_pilot import engine, fastpath
from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import ReasonCode, _launch_chromium, run
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS, validate_flow_data
from web_pilot.net_guard import install_readonly_guard, open_human_window
from web_pilot.testsite import FictionalTestSite

KW = tuple(DEFAULT_DANGER_KEYWORDS)
SECRET = "Canary-Table-Cell-6631"


@pytest.fixture()
def site() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


def _flow(path: str, *, fast: bool, sites: tuple[str, ...] = ("127.0.0.1",)) -> Any:
    data: dict[str, Any] = {
        "name": "wb5b",
        "version": 1,
        "level": "readonly",
        "sites": list(sites),
        "inputs": {"base_url": "string"},
        "outputs": {},
        "steps": [
            {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}" + path},
            {
                "id": "t",
                "intent": "read",
                "action": "read_text",
                "target": [{"strategy": "css", "value": "h1"}],
            },
        ],
    }
    if fast:
        data["fast_path"] = "http"
    return validate_flow_data(data)


def _no_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("a blocked request must not be retried in the browser")

    monkeypatch.setattr(engine, "browser_session", boom)


# --- P1-WP5 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/list?action=Delete", "/admin/delete?id=1", "/x/%44elete"])
def test_a_danger_url_on_the_fast_path_is_blocked_with_no_request_at_all(
    site: FictionalTestSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    _no_browser(monkeypatch)
    res = run(_flow(path, fast=True), {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "blocked"
    assert res.reason == ReasonCode.DANGER_BLOCKED
    assert res.fast_path == "blocked"
    assert res.failed_step_id == "g"
    assert site.access_log == []


def test_a_site_outside_the_allowlist_on_the_fast_path_is_blocked(
    site: FictionalTestSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_browser(monkeypatch)
    flow = _flow("/list", fast=True, sites=("allowed.example.invalid",))
    res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "blocked"
    assert res.reason == ReasonCode.SITE_BLOCKED
    assert site.access_log == []


def test_a_redirect_to_a_forbidden_site_is_blocked_after_the_first_hop_only(
    site: FictionalTestSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_browser(monkeypatch)
    res = run(
        _flow("/redirect?to=http://outside.example.invalid/x", fast=True),
        {"base_url": site.base_url},
        None,
        tmp_path / "r",
    )
    assert (res.status, res.reason) == ("blocked", ReasonCode.SITE_BLOCKED)
    assert [p for _m, p in site.access_log] == ["/redirect?to=http://outside.example.invalid/x"]


def test_the_blocked_error_text_is_scrubbed(
    site: FictionalTestSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_browser(monkeypatch)
    creds = DictCredentialProvider({"demo.token": "Canary-Url-Token-7781"})
    flow = validate_flow_data(
        {
            "name": "wb5b-scrub",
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
                    "url": "{input.base_url}/delete?t={cred:demo.token}",
                },
                {
                    "id": "t",
                    "intent": "read",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "h1"}],
                },
            ],
            "fast_path": "http",
        }
    )
    res = run(flow, {"base_url": site.base_url}, creds, tmp_path / "r")
    assert res.status == "blocked"
    assert "Canary-Url-Token-7781" not in res.error


def test_what_merely_cannot_be_answered_still_goes_to_the_browser(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    res = run(_flow("/js-page", fast=True), {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.fast_path == "fallback"
    assert res.status == "passed"


@pytest.mark.parametrize("path", ["/list?action=Delete", "/admin/delete?id=1"])
def test_the_browser_goto_of_a_readonly_flow_checks_danger_words_too(
    site: FictionalTestSite, tmp_path: Path, path: str
) -> None:
    res = run(_flow(path, fast=False), {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.status == "blocked"
    assert res.reason == ReasonCode.DANGER_BLOCKED
    assert site.access_log == []


# --- P2-WP6 -------------------------------------------------------------------------------------


def test_the_human_window_is_not_fooled_by_fields_named_action_and_method(
    site: FictionalTestSite,
) -> None:
    clobber = """
    document.body.insertAdjacentHTML('beforeend',
      '<form method=post action="/login-2fa" style="width:100px;height:30px">'
      + '<input name=action value="/elsewhere"><input name=method value=get></form>')
    """
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [False])
            page = context.new_page()
            page.goto(f"{site.base_url}/form")
            page.evaluate(clobber)
            open_human_window(context, page, KW)
            page.evaluate(
                "p => fetch(p, {method: 'POST', body: 'x'}).then(r => r.status).catch(() => -1)",
                "/login-2fa",
            )
            page.evaluate(
                "p => fetch(p, {method: 'POST', body: 'x'}).then(r => r.status).catch(() => -1)",
                "/elsewhere",
            )
        finally:
            browser.close()
    assert [e for e in site.access_log if e[0] == "POST"] == [("POST", "/login-2fa")]


# --- P2-WP7 -------------------------------------------------------------------------------------


def test_fast_path_table_cells_are_scrubbed() -> None:
    import lxml.html

    root = lxml.html.fromstring(
        f"<table><thead><tr><th>k</th></tr></thead><tbody><tr><td>{SECRET}</td></tr>"
        "</tbody></table>"
    )
    assert fastpath._read_table(root, [SECRET]) == [{"k": "***"}]


def test_browser_table_cells_are_scrubbed_the_same_way(tmp_path: Path) -> None:
    rows = engine._scrub_rows([{"k": f"x {SECRET} y"}], [SECRET])
    assert rows == [{"k": "x *** y"}]


def test_an_http_error_response_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []

    class Body(io.BytesIO):
        def close(self) -> None:
            closed.append(True)
            super().close()

    def failing_open(self: Any, req: Any, timeout: float | None = None) -> Any:
        raise urllib.error.HTTPError(req.full_url, 404, "nope", Message(), Body(b"gone"))

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", failing_open)
    resp = fastpath.FastHttpClient(("127.0.0.1",)).get("http://127.0.0.1:9/x")
    assert resp.status == 404
    assert closed
