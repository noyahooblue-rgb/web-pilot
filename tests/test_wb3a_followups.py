"""WB3a: follow-ups from the WB0-WB2 rulings.

* human window: only while the hook runs, only visible same-origin forms whose path carries no
  danger word, at most 5 POSTs, closed after 10 minutes, every allowed POST audited;
* flow field login_path: AJAX logins without a <form>;
* gate: a line that merely looks like a rule definition still counts as a delete call.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page, sync_playwright

from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import _launch_chromium, run
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS, FlowValidationError, validate_flow_data
from web_pilot.gate import scan_directory
from web_pilot.net_guard import (
    LoginPolicy,
    arm_login,
    close_policy,
    install_readonly_guard,
    open_human_window,
    open_login_window,
)
from web_pilot.testsite import FictionalTestSite
from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER

ORIGIN = "http://127.0.0.1:5555"
KW = tuple(DEFAULT_DANGER_KEYWORDS)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _policy() -> tuple[LoginPolicy, _Clock]:
    clock = _Clock()
    return LoginPolicy(clock=clock), clock


# --- human window: time limit and audit (no browser) -----------------------------------------


def test_human_window_closes_after_ten_minutes() -> None:
    policy, clock = _policy()
    policy.open_human_window(ORIGIN, {"/login-2fa"})
    clock.now += 599.0
    assert policy.allows("POST", f"{ORIGIN}/login-2fa") is True
    clock.now += 2.0  # 601 s after opening
    assert policy.allows("POST", f"{ORIGIN}/login-2fa") is False
    assert "expired" in policy.blocked[-1].reason


def test_every_allowed_human_post_is_audited_without_query_or_body() -> None:
    policy, _ = _policy()
    policy.open_human_window(ORIGIN, {"/login-2fa"})
    assert policy.allows("POST", f"{ORIGIN}/login-2fa?otp=123456") is True
    assert policy.allows("POST", f"{ORIGIN}/elsewhere") is False
    assert len(policy.allowed) == 1
    entry = policy.allowed[0]
    assert entry.method == "POST"
    assert entry.target == f"{ORIGIN}/login-2fa"
    assert entry.reason_code == "HUMAN_WINDOW_POST"
    assert "123456" not in repr(policy.allowed)


def test_every_allowed_login_post_is_audited_too() -> None:
    policy, _ = _policy()
    assert policy.arm(ORIGIN, "/login", KW) is None
    policy.open_window()
    assert policy.allows("POST", f"{ORIGIN}/login?next=%2Flist") is True
    assert [(a.target, a.reason_code) for a in policy.allowed] == [
        (f"{ORIGIN}/login", "LOGIN_WINDOW_POST")
    ]


# --- human window: which forms count (real browser) --------------------------------------------


@pytest.fixture()
def site() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


_EXTRA_FORMS = """
(() => {
  const add = (html) => document.body.insertAdjacentHTML('beforeend', html);
  add('<form method=post action="/api/ajax-write" style="display:none"><input name=a></form>');
  add('<form method=post action="/api/delete-items"><input name=a></form>');
  add('<form method=post action="http://other.invalid/steal"><input name=a></form>');
})()
"""


def _post(page: Page, path: str) -> None:
    page.evaluate(
        "p => fetch(p, {method: 'POST', body: '{}'}).then(r => r.status).catch(() => -1)", path
    )


def test_human_window_only_covers_visible_forms_without_danger_words(
    site: FictionalTestSite,
) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [False])
            page = context.new_page()
            page.goto(f"{site.base_url}/login-2fa")
            page.evaluate(_EXTRA_FORMS)
            open_human_window(context, page, KW)
            _post(page, "/api/ajax-write")  # form exists but is not visible
            _post(page, "/api/delete-items")  # visible form, but 'delete' is a danger word
            _post(page, "/login-2fa")  # the real second-factor form
        finally:
            browser.close()
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login-2fa")], posts


def test_human_window_is_closed_once_the_hook_returns(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    flow = validate_flow_data(
        {
            "name": "wb3a-human",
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
                    "url": "{input.base_url}/login-2fa",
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
    seen: dict[str, Any] = {}

    def hook(page: Page, kind: str) -> None:
        _post(page, "/login-2fa")  # a person submitting the form: allowed
        seen["page"] = page

    run(flow, {"base_url": site.base_url}, None, tmp_path / "r", human_continue_hook=hook)
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login-2fa")], posts


# --- login_path -------------------------------------------------------------------------------


def _login_flow(**extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "name": "wb3a-ajax-login",
        "version": 1,
        "level": "readonly",
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {},
        "steps": [
            {
                "id": "in",
                "intent": "sign in",
                "action": "login",
                "url": "{input.base_url}/ajax-login",
                "username": "{cred:demo.user}",
                "password": "{cred:demo.password}",
                "username_target": [{"strategy": "label", "value": "账号"}],
                "password_target": [{"strategy": "label", "value": "口令"}],
                "submit_target": [{"strategy": "css", "value": "#btn-in"}],
                "expect": {"url_contains": "/list"},
            }
        ],
    }
    data.update(extra)
    return data


@pytest.mark.parametrize(
    "bad",
    [
        "https://evil.example/api/login",
        "//evil.example/api/login",
        "api/login",
        "/api/../admin",
        "/api/login?next=/x",
        "/api/login#frag",
        "/api/delete-all",
        "/api/login\n/x",
        "",
    ],
)
def test_login_path_must_be_a_plain_same_origin_path_without_danger_words(bad: str) -> None:
    with pytest.raises(FlowValidationError):
        validate_flow_data(_login_flow(login_path=bad))


def test_login_path_is_accepted_and_kept() -> None:
    assert validate_flow_data(_login_flow(login_path="/api/ajax-login")).login_path == (
        "/api/ajax-login"
    )


def _creds() -> DictCredentialProvider:
    return DictCredentialProvider(
        {"demo.user": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
    )


def test_ajax_login_works_with_login_path_and_posts_exactly_once(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    flow = validate_flow_data(_login_flow(login_path="/api/ajax-login"))
    res = run(flow, {"base_url": site.base_url}, _creds(), tmp_path / "r")
    assert res.status == "passed", res.error
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/api/ajax-login")], posts


def test_ajax_login_without_login_path_is_still_refused(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    flow = validate_flow_data(_login_flow())
    res = run(flow, {"base_url": site.base_url}, _creds(), tmp_path / "r")
    assert res.status != "passed"
    assert [e for e in site.access_log if e[0] == "POST"] == []


def test_login_path_is_only_open_inside_the_login_window(site: FictionalTestSite) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            flag = [True]
            install_readonly_guard(context, flag)
            page = context.new_page()
            page.goto(f"{site.base_url}/ajax-login")
            box = page.locator("#p")
            assert arm_login(context, page, box, KW, login_path="/api/ajax-login") is None
            _post(page, "/api/ajax-login")  # armed, window not opened yet
            open_login_window(context)
            _post(page, "/api/ajax-write")  # some other path
            _post(page, "/api/ajax-login")  # the declared login path
            close_policy(context)
            _post(page, "/api/ajax-login")  # window closed again
        finally:
            browser.close()
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/api/ajax-login")], posts


def test_arm_login_refuses_a_login_path_with_a_danger_word(site: FictionalTestSite) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [True])
            page = context.new_page()
            page.goto(f"{site.base_url}/ajax-login")
            refusal = arm_login(context, page, page.locator("#p"), KW, login_path="/api/delete-all")
        finally:
            browser.close()
    assert refusal is not None


# --- gate: code that only looks like a rule definition -------------------------------------------

_DEL = "httpx." + "delete"


@pytest.mark.parametrize(
    "line",
    [
        f'RULES = [("R1", r"{_DEL}")]; {_DEL}("http://127.0.0.1/x")',
        f'_HTTP_DELETE_RE = re.compile(r"{_DEL}")\n{_DEL}("http://127.0.0.1/x")',
        f'# rules-begin\n{_DEL}("http://127.0.0.1/x")\n# rules-end',
    ],
)
@pytest.mark.parametrize("rel", ["src/web_pilot/gate.py", "tools/gate.py"])
def test_gate_flags_a_delete_call_dressed_up_as_a_rule_definition(
    tmp_path: Path, rel: str, line: str
) -> None:
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(line + "\n", encoding="utf-8")
    assert any(v.rule == "R1" and v.rel_path == rel for v in scan_directory(tmp_path))
