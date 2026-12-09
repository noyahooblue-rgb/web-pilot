"""WB3b / WP-O1: a resident headless browser. Each run still gets its own BrowserContext with its
own network guard, cookies and allowances; the pool only saves the browser start."""

from __future__ import annotations

import atexit
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import BrowserContext, sync_playwright

from web_pilot import engine
from web_pilot.credentials import DictCredentialProvider
from web_pilot.engine import _launch_chromium, run
from web_pilot.fake_model import FakeModelServer, make_tool_turn
from web_pilot.flow import load_flow, validate_flow_data
from web_pilot.healer import heal_flow
from web_pilot.llm import ModelConfig
from web_pilot.net_guard import policy_for
from web_pilot.pool import (
    BrowserPool,
    PoolBusyError,
    PoolClosedError,
    PoolThreadError,
)
from web_pilot.testsite import FictionalTestSite
from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def pool() -> Iterator[BrowserPool]:
    p = BrowserPool()
    yield p
    p.close()


@pytest.fixture()
def site() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


def _creds() -> DictCredentialProvider:
    return DictCredentialProvider(
        {"demo.user": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
    )


def _login_flow() -> Any:
    return validate_flow_data(
        {
            "name": "wb3b-login",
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
                    "url": "{input.base_url}/login",
                    "username": "{cred:demo.user}",
                    "password": "{cred:demo.password}",
                    "username_target": [{"strategy": "label", "value": "账号"}],
                    "password_target": [{"strategy": "label", "value": "口令"}],
                    "submit_target": [{"strategy": "role", "role": "button", "name": "登录"}],
                    "expect": {"url_contains": "/list"},
                }
            ],
        }
    )


def _status_flow() -> Any:
    return validate_flow_data(
        {
            "name": "wb3b-status",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {"body": "{steps.body.out}"},
            "steps": [
                {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/list"},
                {
                    "id": "body",
                    "intent": "read page",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "body"}],
                },
            ],
        }
    )


def _click_flow() -> Any:
    return validate_flow_data(
        {
            "name": "wb3b-click",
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
                    "url": "{input.base_url}/ajax-write",
                },
                {
                    "id": "c",
                    "intent": "refresh",
                    "action": "click",
                    "target": [{"strategy": "css", "value": "#btn-refresh"}],
                },
            ],
        }
    )


# --- lifecycle ----------------------------------------------------------------------------------


def test_one_browser_serves_many_runs(
    pool: BrowserPool, site: FictionalTestSite, tmp_path: Path
) -> None:
    for i in range(3):
        res = run(_status_flow(), {"base_url": site.base_url}, None, tmp_path / f"r{i}", pool=pool)
        assert res.status == "passed", res.error
    assert pool.launches == 1
    assert pool.is_running


def test_close_is_idempotent_and_a_closed_pool_refuses_work(pool: BrowserPool) -> None:
    with pool.lease():
        pass
    pool.close()
    pool.close()
    assert not pool.is_running
    with pytest.raises(PoolClosedError), pool.lease():
        pass


def test_pool_registers_an_exit_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    registered: list[Any] = []

    def spy_register(fn: Any, *_a: Any, **_k: Any) -> Any:
        registered.append(fn)
        return fn

    monkeypatch.setattr(atexit, "register", spy_register)
    p = BrowserPool()
    try:
        with p.lease():
            pass
        assert p.close in registered
    finally:
        p.close()


def test_idle_browser_is_closed_after_the_ttl() -> None:
    clock = _Clock()
    p = BrowserPool(idle_ttl_seconds=600.0, clock=clock)
    try:
        with p.lease():
            pass
        clock.now += 599.0
        assert p.reap() is False
        assert p.is_running
        clock.now += 2.0
        assert p.reap() is True
        assert not p.is_running
        with p.lease():  # comes back on demand
            pass
        assert p.launches == 2
    finally:
        p.close()


def test_a_browser_in_use_is_never_reaped() -> None:
    clock = _Clock()
    p = BrowserPool(idle_ttl_seconds=10.0, clock=clock)
    try:
        with p.lease():
            clock.now += 1000.0
            assert p.reap() is False
            assert p.is_running
    finally:
        p.close()


def test_concurrent_leases_are_capped_and_fail_fast() -> None:
    p = BrowserPool(max_contexts=1)
    try:
        with p.lease(), pytest.raises(PoolBusyError), p.lease():
            pass
        with p.lease():  # the slot came back
            pass
    finally:
        p.close()


def test_playwright_thread_affinity_is_reported_not_deadlocked(pool: BrowserPool) -> None:
    with pool.lease():
        pass
    errors: list[BaseException] = []

    def other_thread() -> None:
        try:
            with pool.lease():
                pass
        except BaseException as exc:
            errors.append(exc)

    t = threading.Thread(target=other_thread)
    t.start()
    t.join(timeout=20)
    assert not t.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], PoolThreadError)


def test_a_crashed_browser_is_replaced_on_the_next_lease(pool: BrowserPool) -> None:
    with pool.lease() as browser:
        pass
    browser.close()  # simulate a crash: the connection is gone
    with pool.lease() as fresh:
        assert fresh.is_connected()
    assert pool.launches == 2


def test_a_browser_that_dies_mid_run_fails_the_run_and_frees_the_slot(
    pool: BrowserPool, site: FictionalTestSite, tmp_path: Path
) -> None:
    def kill(context: BrowserContext, _flag: list[bool]) -> None:
        assert context.browser is not None
        context.browser.close()

    with pytest.raises(Exception):  # noqa: B017 - Playwright raises its own closed-target error
        run(
            _status_flow(),
            {"base_url": site.base_url},
            None,
            tmp_path / "dead",
            pool=pool,
            context_setup_hook=kill,
        )
    res = run(_status_flow(), {"base_url": site.base_url}, None, tmp_path / "ok", pool=pool)
    assert res.status == "passed", res.error


# --- isolation between runs ---------------------------------------------------------------------


def test_cookies_do_not_leak_from_one_run_to_the_next(
    pool: BrowserPool, site: FictionalTestSite, tmp_path: Path
) -> None:
    first = run(_login_flow(), {"base_url": site.base_url}, _creds(), tmp_path / "a", pool=pool)
    assert first.status == "passed", first.error
    second = run(_status_flow(), {"base_url": site.base_url}, None, tmp_path / "b", pool=pool)
    assert second.status == "passed", second.error
    assert "未登录" in str(second.outputs["body"])
    assert pool.launches == 1


def test_every_run_gets_its_own_guard_and_nothing_leaks_between_them(
    pool: BrowserPool, site: FictionalTestSite, tmp_path: Path
) -> None:
    seen: list[Any] = []

    def spy(context: BrowserContext, _flag: list[bool]) -> None:
        seen.append(policy_for(context))

    run(
        _login_flow(),
        {"base_url": site.base_url},
        _creds(),
        tmp_path / "a",
        pool=pool,
        context_setup_hook=spy,
    )
    run(
        _click_flow(),
        {"base_url": site.base_url},
        None,
        tmp_path / "b",
        pool=pool,
        context_setup_hook=spy,
    )
    assert len(seen) == 2 and all(p is not None for p in seen)
    assert seen[0] is not seen[1]
    # the second run's page script tried to POST; nothing but the login POST of run one got out
    posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login")], posts


def test_a_readonly_run_without_a_guard_is_refused_before_the_first_navigation(
    pool: BrowserPool,
    site: FictionalTestSite,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(engine, "install_readonly_guard", lambda *a, **k: None)
    with pytest.raises(RuntimeError, match="guard"):
        run(_status_flow(), {"base_url": site.base_url}, None, tmp_path / "x", pool=pool)
    assert [e for e in site.access_log if e[0] == "GET"] == []


def test_a_pool_is_only_used_for_runs_of_its_own_kind() -> None:
    headless_pool = BrowserPool(headless=True)
    headed_pool = BrowserPool(headless=False)
    assert headless_pool.usable_for(True) is True
    assert headless_pool.usable_for(False) is False  # a person must see this one: cold start
    assert headed_pool.usable_for(False) is True
    assert headed_pool.usable_for(True) is False
    assert engine._select_pool(headless_pool, headless=False) is None
    assert engine._select_pool(headless_pool, headless=True) is headless_pool
    assert engine._select_pool(None, headless=True) is None


# --- a browser provided from outside ------------------------------------------------------------


def test_an_externally_provided_browser_is_used_and_never_closed_by_the_pool(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    clock = _Clock()
    with sync_playwright() as pw:
        outside = _launch_chromium(pw, headless=True)
        calls: list[int] = []

        def source() -> Any:
            calls.append(1)
            return outside

        p = BrowserPool(browser_source=source, idle_ttl_seconds=1.0, clock=clock)
        res = run(_status_flow(), {"base_url": site.base_url}, None, tmp_path / "r", pool=p)
        assert res.status == "passed", res.error
        assert p.launches == 0  # the pool launched nothing itself
        clock.now += 100.0
        assert p.reap() is False  # not ours to close
        assert outside.is_connected()
        p.close()
        assert outside.is_connected()
        outside.close()


def test_an_external_source_is_asked_again_when_its_browser_is_gone() -> None:
    with sync_playwright() as pw:
        browsers = [_launch_chromium(pw, headless=True), _launch_chromium(pw, headless=True)]
        handed_out: list[Any] = []

        def source() -> Any:
            b = browsers[len(handed_out)]
            handed_out.append(b)
            return b

        p = BrowserPool(browser_source=source)
        with p.lease() as first:
            assert first is browsers[0]
        browsers[0].close()
        with p.lease() as second:
            assert second is browsers[1]
        p.close()
        browsers[1].close()


# --- healing shares the browser, not the context ------------------------------------------------


def test_heal_uses_the_pool_for_capture_verification_and_replays(
    pool: BrowserPool, tmp_path: Path
) -> None:
    from test_w3_healer import (
        _count_job_writes,
        _demo_creds,
        _make_write_form_flow_dict,
        _write_flow_yaml,
    )

    with FictionalTestSite() as site:
        site.set_mutations(button_rename=True)
        flow_path = _write_flow_yaml(
            tmp_path / "form_rename.yaml",
            _make_write_form_flow_dict(
                [{"strategy": "role", "role": "button", "name": "执行", "exact": True}]
            ),
        )
        creds = _demo_creds()
        inputs = {"base_url": site.base_url, "env_name": "DEMO-SIT"}
        failed = run(
            load_flow(flow_path),
            inputs,
            creds,
            tmp_path / "r1",
            confirm_hook=lambda _s, _i, _k: True,
            pool=pool,
        )
        assert failed.status == "failed"
        turns = [
            make_tool_turn(
                "propose_patch",
                {
                    "target": [
                        {"strategy": "role", "role": "button", "name": "立即触发", "exact": True}
                    ],
                    "rationale": "button renamed",
                },
            )
        ]
        with FakeModelServer(turns) as model:
            cfg = ModelConfig(base_url=model.base_url, model="fake-heal-v1", thinking_heal=True)
            hres = heal_flow(
                flow_path=flow_path,
                inputs=inputs,
                creds=creds,
                model_config=cfg,
                workdir=tmp_path / "heal",
                failed_run=failed,
                pool=pool,
            )
        assert hres.status == "proposal_ready", (hres.message, hres.status)
        assert hres.proposal is not None
        assert hres.proposal.verification_status == "passed"
        assert _count_job_writes(site) == 0
    assert pool.launches == 1
