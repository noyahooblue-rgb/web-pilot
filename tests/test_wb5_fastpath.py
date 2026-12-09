"""WB5 / WP-O3 (WQ2, WQ4): an opt-in HTTP fast path for readonly flows.

It may only ever GET, only to allowed sites, hop by hop, through the proxy the machine is
configured with. Whatever it cannot answer faithfully (script-built pages, logins, second
factors, missing elements, odd content types) falls back to the browser for the same flow.
"""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from web_pilot import engine
from web_pilot.credentials import EncryptedStorageStateVault
from web_pilot.engine import ReasonCode, run
from web_pilot.fastpath import (
    MAX_BODY_BYTES,
    MAX_REDIRECTS,
    FastHttpClient,
    FastPathBlocked,
    FastPathFallback,
    cookie_header_for,
    fast_path_available,
)
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS, FlowValidationError, validate_flow_data
from web_pilot.testsite import FictionalTestSite

KW = tuple(DEFAULT_DANGER_KEYWORDS)
ROOT = Path(__file__).resolve().parents[1]


def _flow(
    steps: list[dict[str, Any]], *, level: str = "readonly", fast: str | None = "http"
) -> Any:
    data: dict[str, Any] = {
        "name": "wb5",
        "version": 1,
        "level": level,
        "sites": ["127.0.0.1"],
        "inputs": {"base_url": "string"},
        "outputs": {
            key: f"{{steps.{sid}.out}}"
            for key, sid in (("title", "title"), ("table", "rows"))
            if any(st["id"] == sid for st in steps)
        },
        "steps": steps,
    }
    if fast is not None:
        data["fast_path"] = fast
    return validate_flow_data(data)


def _goto(path: str, sid: str = "g") -> dict[str, Any]:
    return {"id": sid, "intent": "open", "action": "goto", "url": "{input.base_url}" + path}


def _read(sid: str, css: str, action: str = "read_text") -> dict[str, Any]:
    return {
        "id": sid,
        "intent": "read",
        "action": action,
        "target": [{"strategy": "css", "value": css}],
    }


_LIST_STEPS = [_goto("/list"), _read("title", "h1"), _read("rows", "#items-table", "read_table")]


# --- loading ---


def test_the_extras_are_importable_here() -> None:
    assert fast_path_available() is True


def test_an_eligible_readonly_flow_loads_with_fast_path() -> None:
    assert _flow(_LIST_STEPS).fast_path == "http"
    assert _flow(_LIST_STEPS, fast=None).fast_path is None


@pytest.mark.parametrize(
    "bad_step",
    [
        {
            "id": "x",
            "intent": "click",
            "action": "click",
            "target": [{"strategy": "css", "value": "a"}],
        },
        {
            "id": "x",
            "intent": "fill",
            "action": "fill",
            "target": [{"strategy": "css", "value": "#a"}],
            "value": "1",
        },
        {
            "id": "x",
            "intent": "wait",
            "action": "wait_for",
            "target": [{"strategy": "css", "value": "a"}],
        },
        {
            "id": "x",
            "intent": "read",
            "action": "read_text",
            "target": [{"strategy": "role", "role": "heading", "name": "Title"}],
        },
        {
            "id": "x",
            "intent": "read",
            "action": "read_text",
            "target": [{"strategy": "label", "value": "Name"}],
        },
        {
            "id": "x",
            "intent": "table",
            "action": "read_table",
            "target": [{"strategy": "css", "value": "table"}],
            "next": [{"strategy": "css", "value": "a.next"}],
        },
    ],
)
def test_ineligible_steps_refuse_fast_path_at_load(bad_step: dict[str, Any]) -> None:
    with pytest.raises(FlowValidationError, match="fast_path"):
        _flow([_goto("/list"), bad_step])


def test_write_flows_cannot_use_fast_path() -> None:
    with pytest.raises(FlowValidationError, match="fast_path"):
        _flow(_LIST_STEPS, level="write")


def test_unknown_fast_path_value_is_refused() -> None:
    with pytest.raises(FlowValidationError):
        _flow(_LIST_STEPS, fast="ftp")


def test_a_missing_extra_is_an_explicit_error_at_load(monkeypatch: pytest.MonkeyPatch) -> None:
    from web_pilot import flow as flow_module

    monkeypatch.setattr(flow_module, "_fast_path_installed", lambda: False)
    with pytest.raises(FlowValidationError, match="lxml"):
        _flow(_LIST_STEPS)
    assert _flow(_LIST_STEPS, fast=None).fast_path is None  # other flows are not affected


def test_pins_and_hashes_cover_linux_and_windows() -> None:
    text = (ROOT / "requirements-fast.txt").read_text(encoding="utf-8")
    assert "lxml==" in text and "cssselect==" in text
    assert text.count("--hash=sha256:") >= 4
    assert "win_amd64" in text  # the Windows wheel must be in the offline bundle
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for pin in [ln.split(" ", 1)[0] for ln in text.splitlines() if "==" in ln]:
        assert pin.rstrip("\\") in pyproject


# --- cookies ---


def _cookie(**kw: Any) -> dict[str, Any]:
    base = {"name": "n", "value": "v", "domain": "127.0.0.1", "path": "/", "expires": -1}
    base.update(kw)
    return base


def test_cookies_are_filtered_by_domain_path_secure_and_expiry() -> None:
    now = 1_000_000.0
    jar = [
        _cookie(name="ok"),
        _cookie(name="other-host", domain="other.invalid"),
        _cookie(name="sub-path", path="/admin"),
        _cookie(name="secure-only", secure=True),
        _cookie(name="expired", expires=now - 1),
        _cookie(name="future", expires=now + 60),
        _cookie(name="dotted", domain=".127.0.0.1"),
    ]
    header = cookie_header_for("http://127.0.0.1:8080/list", jar, now=now)
    names = sorted(p.split("=")[0] for p in header.split("; "))
    assert names == ["dotted", "future", "ok"]
    assert "secure-only" in cookie_header_for("https://127.0.0.1/list", jar, now=now)
    assert "sub-path" in cookie_header_for("http://127.0.0.1/admin/x", jar, now=now)


# --- the client ---


@pytest.fixture()
def site() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


class _Proxy(BaseHTTPRequestHandler):
    seen: list[tuple[str, str]] = []  # (absolute url, cookie header)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        type(self).seen.append((self.path, self.headers.get("Cookie", "")))
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        location = ""
        try:
            with direct.open(self.path, timeout=10) as resp:
                body, code = resp.read(), resp.status
                ctype = resp.headers.get("Content-Type", "text/html")
        except urllib.error.HTTPError as err:  # a redirect or an error status: pass it on as is
            body, code = err.read(), err.code
            ctype = err.headers.get("Content-Type", "text/plain")
            location = err.headers.get("Location", "")
        except Exception:
            body, code, ctype = b"upstream failed", 502, "text/plain"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_NoRedirect = _NoRedirectHandler()


@pytest.fixture()
def proxy(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[_Proxy]]:
    _Proxy.seen = []
    server = HTTPServer(("127.0.0.1", 0), _Proxy)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{server.server_address[1]}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{server.server_address[1]}")
    yield _Proxy
    server.shutdown()


def test_the_client_has_get_and_nothing_else() -> None:
    client = FastHttpClient(("127.0.0.1",))
    public = {n for n in dir(client) if not n.startswith("_")}
    assert "get" in public
    assert not public & {"post", "put", "delete", "patch", "request", "send", "open", "head"}


def test_a_page_is_fetched_through_the_configured_proxy(
    site: FictionalTestSite, proxy: type[_Proxy]
) -> None:
    resp = FastHttpClient(("127.0.0.1",)).get(f"{site.base_url}/list")
    assert resp.status == 200 and b"items-table" in resp.body
    assert [u for u, _ in proxy.seen] == [f"{site.base_url}/list"]


def test_a_host_outside_the_allowlist_never_reaches_the_proxy(
    site: FictionalTestSite, proxy: type[_Proxy]
) -> None:
    with pytest.raises(FastPathBlocked):
        FastHttpClient(("127.0.0.1",)).get("http://outside.invalid/page")
    assert proxy.seen == []


def test_a_redirect_to_a_forbidden_site_is_stopped_before_it_is_requested(
    site: FictionalTestSite, proxy: type[_Proxy]
) -> None:
    with pytest.raises(FastPathBlocked):
        FastHttpClient(("127.0.0.1",)).get(f"{site.base_url}/redirect?to=http://outside.invalid/x")
    assert [u for u, _ in proxy.seen] == [f"{site.base_url}/redirect?to=http://outside.invalid/x"]


def test_a_redirect_inside_the_allowlist_is_followed(site: FictionalTestSite) -> None:
    resp = FastHttpClient(("127.0.0.1",)).get(f"{site.base_url}/redirect?to=/list")
    assert resp.status == 200 and resp.url.endswith("/list")


def test_endless_redirects_are_cut_off(site: FictionalTestSite) -> None:
    loop = f"{site.base_url}/redirect"  # with no target it redirects to itself
    with pytest.raises(FastPathBlocked, match="redirect"):
        FastHttpClient(("127.0.0.1",)).get(loop)
    assert MAX_REDIRECTS == 5


def test_a_url_with_a_danger_word_is_not_fetched(
    site: FictionalTestSite, proxy: type[_Proxy]
) -> None:
    client = FastHttpClient(("127.0.0.1",), danger_keywords=KW)
    for url in (f"{site.base_url}/delete?id=1", f"{site.base_url}/list?action=Publish"):
        with pytest.raises(FastPathBlocked):
            client.get(url)
    assert proxy.seen == []


def test_the_body_is_capped(site: FictionalTestSite, monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_BODY_BYTES == 5 * 1024 * 1024
    monkeypatch.setattr("web_pilot.fastpath.MAX_BODY_BYTES", 100)
    with pytest.raises(FastPathFallback, match="large"):
        FastHttpClient(("127.0.0.1",)).get(f"{site.base_url}/list")


def test_cookies_from_the_state_are_sent_only_where_they_belong(
    site: FictionalTestSite, proxy: type[_Proxy]
) -> None:
    jar = [
        _cookie(name="wp_session", value="valid-demo-session"),
        _cookie(name="elsewhere", value="x", domain="other.invalid"),
    ]
    FastHttpClient(("127.0.0.1",), cookies=jar).get(f"{site.base_url}/list")
    assert proxy.seen[0][1] == "wp_session=valid-demo-session"


# --- whole runs ---


def _no_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("the browser must not start for a fast-path run")

    monkeypatch.setattr(engine, "browser_session", boom)


def test_fast_and_browser_runs_give_identical_outputs(
    site: FictionalTestSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inputs = {"base_url": site.base_url}
    browser = run(_flow(_LIST_STEPS, fast=None), inputs, None, tmp_path / "b")
    assert browser.status == "passed" and browser.fast_path == "off"
    _no_browser(monkeypatch)
    fast = run(_flow(_LIST_STEPS), inputs, None, tmp_path / "f")
    assert fast.status == "passed", fast.error
    assert fast.fast_path == "http" and fast.fast_path_fallback_reason == ""
    assert fast.model_calls == 0
    assert fast.outputs == browser.outputs
    assert [s.step_id for s in fast.steps] == [s.step_id for s in browser.steps]
    assert all(s.text_digest for s in fast.steps if s.action != "goto")


def test_the_stored_login_state_is_used_without_a_browser(
    site: FictionalTestSite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state.bin"
    vault = EncryptedStorageStateVault(state, ttl_seconds=3600.0)
    vault.save(
        {"cookies": [_cookie(name="wp_session", value="valid-demo-session")]}, now=time.time()
    )
    steps = [_goto("/list"), _read("title", "p")]
    inputs = {"base_url": site.base_url}
    flow = _flow(steps)
    browser = run(_flow(steps, fast=None), inputs, None, tmp_path / "b", storage_state_path=state)
    _no_browser(monkeypatch)
    fast = run(flow, inputs, None, tmp_path / "f", storage_state_path=state)
    assert fast.fast_path == "http"
    assert fast.outputs["title"] == browser.outputs["title"] and "已登录" in fast.outputs["title"]


@pytest.mark.parametrize(
    ("steps", "needle"),
    [
        ([_goto("/no-such-page"), _read("title", "h1")], "status"),
        ([_goto("/list"), _read("title", "#not-there")], "not found"),
        ([_goto("/login"), _read("title", "h1")], "login"),
        ([_goto("/login-2fa"), _read("title", "h1")], "human"),
        ([_goto("/js-page"), _read("title", "h1")], "script"),
        ([_goto("/plain"), _read("title", "h1")], "content type"),
    ],
)
def test_what_the_fast_path_cannot_answer_goes_to_the_browser_with_a_reason(
    site: FictionalTestSite,
    tmp_path: Path,
    steps: list[dict[str, Any]],
    needle: str,
) -> None:
    inputs = {"base_url": site.base_url}
    fast = run(_flow(steps), inputs, None, tmp_path / "f")
    browser = run(_flow(steps, fast=None), inputs, None, tmp_path / "b")
    assert fast.fast_path == "fallback"
    assert needle in fast.fast_path_fallback_reason.lower()
    assert (fast.status, fast.reason, fast.failed_step_id, fast.outputs) == (
        browser.status,
        browser.reason,
        browser.failed_step_id,
        browser.outputs,
    )


def test_a_script_built_page_gives_the_browser_answer_after_fallback(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    steps = [_goto("/js-page"), _read("title", "h1")]
    res = run(_flow(steps), {"base_url": site.base_url}, None, tmp_path / "r")
    assert res.fast_path == "fallback"
    assert res.status == "passed" and res.outputs["title"] == "脚本渲染标题"


def test_a_redirect_out_of_the_allowlist_never_reaches_the_proxy_and_ends_like_the_browser(
    site: FictionalTestSite, tmp_path: Path, proxy: type[_Proxy]
) -> None:
    steps = [_goto("/redirect?to=http://outside.invalid/x"), _read("title", "h1")]
    inputs = {"base_url": site.base_url}
    res = run(_flow(steps), inputs, None, tmp_path / "r")
    seen_by_fast_run = [u for u, _ in proxy.seen]
    plain = run(_flow(steps, fast=None), inputs, None, tmp_path / "b")
    # ruling #341: a fast-path block is final (no browser retry); the verdict matches the browser
    assert res.fast_path == "blocked" and "allowlist" in res.error
    assert (res.status, res.reason) == ("blocked", ReasonCode.SITE_BLOCKED)
    assert (res.status, res.reason) == (plain.status, plain.reason)
    assert seen_by_fast_run == [f"{site.base_url}/redirect?to=http://outside.invalid/x"]


def test_the_bench_knows_the_three_tiers() -> None:
    from web_pilot import bench

    assert {"replay_cold", "replay_pool", "replay_http"} <= set(bench.SCENARIOS)
