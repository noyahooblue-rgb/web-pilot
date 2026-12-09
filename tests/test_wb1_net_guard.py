"""WB1 / P1-WP2 + P1-WP4-2: one shared network guard. Outside the narrow login allowance every
non-GET/HEAD/OPTIONS request is aborted; the allowance is one same-origin POST path taken from
the credential form, for at most 30 seconds and 3 requests, and a separate human window for the
forms of the page a person is working on."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from playwright.sync_api import Page, sync_playwright

from web_pilot.engine import _launch_chromium
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS
from web_pilot.net_guard import (
    LoginPolicy,
    arm_login,
    install_readonly_guard,
    open_human_window,
    open_login_window,
    policy_for,
)
from web_pilot.testsite import FictionalTestSite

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


# --- the policy itself (no browser) -----------------------------------------------------------


def test_nothing_is_allowed_before_a_path_is_armed() -> None:
    policy, _ = _policy()
    assert policy.allows("POST", f"{ORIGIN}/login") is False


def test_an_armed_path_is_not_usable_until_the_window_opens() -> None:
    policy, _ = _policy()
    assert policy.arm(ORIGIN, "/login", KW) is None
    assert policy.allows("POST", f"{ORIGIN}/login") is False
    policy.open_window()
    assert policy.allows("POST", f"{ORIGIN}/login") is True


def test_window_allows_at_most_three_posts() -> None:
    policy, _ = _policy()
    policy.arm(ORIGIN, "/login", KW)
    policy.open_window()
    assert [policy.allows("POST", f"{ORIGIN}/login") for _ in range(4)] == [True, True, True, False]


def test_window_closes_after_thirty_seconds() -> None:
    policy, clock = _policy()
    policy.arm(ORIGIN, "/login", KW)
    policy.open_window()
    clock.now += 29.9
    assert policy.allows("POST", f"{ORIGIN}/login") is True
    clock.now += 0.2
    assert policy.allows("POST", f"{ORIGIN}/login") is False


@pytest.mark.parametrize(
    "method,url",
    [
        ("POST", f"{ORIGIN}/api/other"),
        ("POST", "http://127.0.0.1:6666/login"),
        ("POST", "http://other.invalid/login"),
        ("PUT", f"{ORIGIN}/login"),
        ("DELETE", f"{ORIGIN}/login"),
        ("PATCH", f"{ORIGIN}/login"),
    ],
)
def test_only_a_post_to_the_armed_path_on_the_same_origin_passes(method: str, url: str) -> None:
    policy, _ = _policy()
    policy.arm(ORIGIN, "/login", KW)
    policy.open_window()
    assert policy.allows(method, url) is False
    assert policy.blocked, "a refusal must be recorded"


def test_a_query_string_does_not_change_which_path_is_meant() -> None:
    policy, _ = _policy()
    policy.arm(ORIGIN, "/login", KW)
    policy.open_window()
    assert policy.allows("POST", f"{ORIGIN}/login?next=/x") is True
    assert policy.allows("POST", f"{ORIGIN}/login/../api/other") is False


def test_a_path_with_a_danger_word_cannot_be_armed() -> None:
    policy, _ = _policy()
    reason = policy.arm(ORIGIN, "/api/delete/session", KW)
    assert reason is not None
    policy.open_window()
    assert policy.allows("POST", f"{ORIGIN}/api/delete/session") is False


def test_close_revokes_everything() -> None:
    policy, _ = _policy()
    policy.arm(ORIGIN, "/login", KW)
    policy.open_window()
    policy.close()
    assert policy.allows("POST", f"{ORIGIN}/login") is False


def test_human_window_allows_the_listed_form_paths_only_and_is_bounded() -> None:
    policy, clock = _policy()
    policy.open_human_window(ORIGIN, {"/login-2fa"})
    clock.now += 540.0  # a person takes a while, but the window is capped at 10 minutes
    results = [policy.allows("POST", f"{ORIGIN}/login-2fa") for _ in range(6)]
    assert results == [True] * 5 + [False]
    policy.close()
    assert policy.allows("POST", f"{ORIGIN}/login-2fa") is False


def test_human_window_does_not_cover_other_paths() -> None:
    policy, _ = _policy()
    policy.open_human_window(ORIGIN, {"/login-2fa"})
    assert policy.allows("POST", f"{ORIGIN}/api/ajax-write") is False


# --- in a real browser context ----------------------------------------------------------------


@pytest.fixture()
def site() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


def _fetch_post(page: Page, path: str) -> None:
    page.evaluate(
        "p => fetch(p, {method: 'POST', body: '{}'}).then(r => r.status).catch(() => -1)", path
    )


def test_without_a_window_a_login_step_still_cannot_post_anywhere(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            flag = [True]  # a login step is running, but nothing was armed
            install_readonly_guard(context, flag)
            page = context.new_page()
            page.goto(f"{site.base_url}/ajax-write")
            _fetch_post(page, "/api/ajax-write")
        finally:
            browser.close()
    assert [e for e in site.access_log if e[0] == "POST"] == []


def test_armed_login_form_posts_once_and_nothing_else_passes(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            flag = [True]
            install_readonly_guard(context, flag)
            assert policy_for(context) is not None
            page = context.new_page()
            page.goto(f"{site.base_url}/login")
            assert arm_login(context, page, page.locator("#p"), KW) is None
            open_login_window(context)
            _fetch_post(page, "/api/ajax-write")  # same page, same origin, other path
            page.fill("#u", "demo-user")
            page.fill("#p", "wrong-on-purpose")
            page.click("button[type=submit]")
            page.wait_for_load_state("domcontentloaded")
        finally:
            browser.close()
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login")], posts


def test_arming_from_a_field_that_is_not_a_password_box_is_refused(
    site: FictionalTestSite,
) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [True])
            page = context.new_page()
            page.goto(f"{site.base_url}/login")
            assert arm_login(context, page, page.locator("#u"), KW) is not None
        finally:
            browser.close()


def test_human_window_lets_the_person_submit_the_second_factor_form(
    site: FictionalTestSite,
) -> None:
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=True)
        try:
            context = browser.new_context()
            install_readonly_guard(context, [True])
            page = context.new_page()
            page.goto(f"{site.base_url}/login-2fa")
            open_human_window(context, page)
            _fetch_post(page, "/api/ajax-write")  # the page's own script is not the person
            page.fill("#otp", "123456")
            page.click("button[type=submit]")
            page.wait_for_load_state("domcontentloaded")
        finally:
            browser.close()
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login-2fa")], posts
