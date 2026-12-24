"""No write leaves a readonly flow, whatever in the browser sends it.

What counts is what the server got. Every way to send is first tried without a guard: one that this
browser does not know proves nothing and is skipped.
"""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest
from playwright.sync_api import Browser, sync_playwright

from web_pilot import engine, net_guard, site_gate
from web_pilot.engine import run
from web_pilot.flow import validate_flow_data
from web_pilot.pool import BrowserPool
from web_pilot.site_gate import SiteGate, close_gated, new_gated_context

SEND = "fetch('/api/delete',{method:'POST',body:'x'})"
KEEP = SEND.replace("body:'x'", "body:'x',keepalive:true")
BEACON = "navigator.sendBeacon('/api/delete','x')"
AWAY = SEND.replace("'/api", "location.origin+'/api")
SERVICE = "navigator.serviceWorker.register('/sw.js').then(()=>navigator.serviceWorker.ready)"


def script(text: str) -> str:
    return f"URL.createObjectURL(new Blob([`{text}`]))"


def leaving(event: str, what: str) -> str:
    return f"addEventListener('{event}',()=>{{{what}}});location.href='/blank'"


def form(extra: str = "") -> str:
    made = "const f=document.createElement('form');f.method='post';f.action='/api/delete';"
    return f"{made}{extra}document.body.append(f);f.submit()"


REMOTE = SEND.replace("'/api/delete'", "'${location.origin}/api/delete'")
WAYS = {
    "fetch": SEND,
    "worker": f"new Worker({script(REMOTE)})",
    "shared worker": f"new SharedWorker({script(REMOTE)})",
    "written window": "const w=open('');w.document.write("
    f"`<base href=${{location.origin}}/><script>{SEND}<\\/script>`)",
    "fetch of a window": f"open('').{AWAY}",
    "fetch of a frame": "const i=document.createElement('iframe');document.body.append(i);"
    f"i.contentWindow.{AWAY}",
    "window": "open('/post')",
    "window without opener": "open('/post','_blank','noopener')",
    "window of another site": "open('http://localhost:'+location.port+'/post')",
    "another site": "location.href='http://localhost:'+location.port+'/post'",
    "prerendered": "const s=document.createElement('script');s.type='speculationrules';"
    """s.textContent='{"prerender":[{"source":"list","urls":["/post"],"eagerness":"immediate"}]}';"""
    "document.head.append(s);setTimeout(()=>location.href='/post',400)",
    "pagehide beacon": leaving("pagehide", BEACON),
    "pagehide keepalive": leaving("pagehide", KEEP),
    "visibilitychange": f"document.addEventListener('visibilitychange',()=>{{{KEEP}}});"
    "location.href='/blank'",
    "unload": leaving("unload", KEEP),
    "fetchLater": "fetchLater('/api/delete',{method:'POST',body:'x',activateAfter:0})",
    "fetchLater, leaving": "fetchLater('/api/delete',{method:'POST',body:'x'});"
    "location.href='/blank'",
    "service worker": f"{SERVICE}.then(r=>r.active.postMessage(1))",
    "background fetch": f"{SERVICE}.then(r=>r.backgroundFetch.fetch('a',"
    "[new Request('/api/delete',{method:'POST',body:'x'})]))",
    "form": form(),
    "form in a window": form("f.target='_blank';"),
    "ping": "const a=document.createElement('a');a.href='#x';a.ping='/api/delete';"
    "document.body.append(a);a.click()",
    "report of the browser": "location.href='/report'",
    "delete": SEND.replace("POST", "DELETE"),
}
WORKER = f"""self.oninstall=()=>skipWaiting();self.onactivate=e=>e.waitUntil(clients.claim());
self.onmessage=e=>e.waitUntil({SEND});"""


@pytest.fixture
def site() -> Iterator[tuple[str, list[str]]]:
    got: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            if self.path == "/sw.js":
                return self.answer(WORKER, "text/javascript")
            body = "<!doctype html><p>x</p>"
            if self.path == "/post":
                body += f"<script>{SEND}</script>"
            if self.path == "/report":
                body += "<img src=data:,x>"
            self.answer(body, "text/html")

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            got.append(" ".join([self.path, body, self.headers.get("X-HTTP-Method", "")]).strip())
            self.answer("{}", "application/json")

        do_DELETE = do_POST

        def answer(self, body: str, kind: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", kind)
            if self.path == "/report":
                rule = "img-src 'none'; report-uri /api/delete"
                self.send_header("Content-Security-Policy", rule)
            self.end_headers()
            self.wfile.write(body.encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", got
    server.shutdown()
    server.server_close()


@pytest.fixture
def launch() -> Iterator[Callable[..., Browser]]:
    with sync_playwright() as pw:
        started: list[Browser] = []

        def start(args: tuple[str, ...] = engine._BROWSER_ARGS) -> Browser:
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(engine, "_BROWSER_ARGS", args)
                started.append(engine._launch_chromium(pw, headless=True))
            return started[-1]

        yield start
        for browser in started:
            browser.close()


@pytest.fixture
def as_https(monkeypatch: pytest.MonkeyPatch) -> None:
    """The SiteGate sees no write, as with https: the rest has to hold without it."""
    monkeypatch.setattr(SiteGate, "unsent", lambda *_: False)


SITES = ("127.0.0.1", "localhost")


def visit(browser: Browser, base: str, js: str, *, guard: bool, wait_ms: int = 700) -> list[str]:
    """Do ``js`` on a page; the writes that the guard refused."""
    context = new_gated_context(browser, SITES)
    policy = net_guard.install_readonly_guard(context, [False]) if guard else None
    page = context.new_page()
    page.goto(base)
    page.evaluate(f"()=>{{try{{{js}}}catch(e){{}}}}")
    page.wait_for_timeout(wait_ms)
    close_gated(context)
    return [b.method for b in policy.blocked] if policy else []


@pytest.mark.parametrize("way", WAYS)
def test_no_way_to_send_gets_past(way: str, site: Any, launch: Any, as_https: Any) -> None:
    base, got = site
    wait = 2500 if way == "background fetch" else 700
    # Without the arguments too: the gates have to hold by themselves. Not for a background fetch:
    # in Chrome 128 it does not even go through the proxy of its context.
    browser = launch(())
    visit(browser, base, WAYS[way], guard=False, wait_ms=wait)
    works = bool(got)
    got.clear()
    guarded = [launch()] if way == "background fetch" else [browser, launch()]
    for one in guarded:
        for _ in range(2):
            visit(one, base, WAYS[way], guard=True, wait_ms=wait)
    assert got == []
    if not works:
        pytest.skip(f"this browser does not send it: {browser.version}")


def test_the_site_gate_refuses_what_the_browser_gate_did_not_see(
    site: Any, launch: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, got = site
    monkeypatch.setattr(net_guard._BrowserGate, "_refusal", lambda *_: "")
    assert visit(launch(()), base, WAYS["shared worker"], guard=True) == ["POST"]
    assert got == []


def test_the_browser_gate_holds_without_the_site_gate(site: Any, launch: Any) -> None:
    base, got = site
    context = launch(()).new_context()
    policy = net_guard.install_readonly_guard(context, [False])
    page = context.new_page()
    page.goto(base)
    page.evaluate(f"()=>{{{WAYS['shared worker']}}}")
    page.wait_for_timeout(500)
    assert got == [] and [b.method for b in policy.blocked] == ["POST"]


# ---- a registration ------------------------------------------------------------------------------


def confirmed(browser: Browser, base: str) -> tuple[Any, Any, Any]:
    entry = {"url": f"{base}/api/list", "content_type": "text/plain;charset=utf-8", "json": 1}
    data = {
        "name": "d",
        "version": 1,
        "level": "readonly",
        "sites": ["127.0.0.1"],
        "query_posts": [entry],
        "steps": [{"id": "o", "intent": "x", "action": "goto", "url": base}],
    }
    context = new_gated_context(browser, SITES)
    policy = net_guard.install_readonly_guard(context, [False])
    page = context.new_page()
    net_guard.allow_queries(page, validate_flow_data(data).query_posts, {})
    page.goto(base)
    return context, page, policy


ASK = "fetch('/api/list',{method:'POST',body:'1'})"


def test_the_same_query_may_go_out_many_times_at_once(site: Any, launch: Any) -> None:
    base, got = site
    context, page, policy = confirmed(launch(), base)
    page.evaluate(f"()=>Promise.all([1,2,3,4,5].map(()=>{ASK}))")
    assert got == ["/api/list 1"] * 5 and policy.blocked == []
    close_gated(context)


def test_nothing_else_can_use_the_registration_of_a_query(site: Any, launch: Any) -> None:
    """Sent at the same moment to the same address with the same body, but with one more header."""
    base, got = site
    context, page, _ = confirmed(launch(()), base)
    other = "fetch('${location.origin}/api/list',{method:'POST',body:'1',%s})"
    header = other % "headers:{'X-HTTP-Method':'DELETE'}"
    page.evaluate(
        f"()=>{{window.w=new SharedWorker({script(f'onconnect=()=>setInterval(()=>{header},5)')})}}"
    )
    for _ in range(15):
        page.evaluate(f"()=>{ASK}.catch(()=>0)")
    page.wait_for_timeout(300)
    assert got and set(got) == {"/api/list 1"}
    close_gated(context)


def test_a_query_that_was_given_up_leaves_no_registration(site: Any, launch: Any) -> None:
    base, _ = site
    context, page, _ = confirmed(launch(), base)
    page.evaluate(
        """async () => {
          for (let i = 0; i < 40; i++) {
            const stop = new AbortController();
            const asked = fetch('/api/list', {method: 'POST', body: '1', signal: stop.signal});
            setTimeout(() => stop.abort(), i % 8);
            await asked.catch(() => 0);
          }
        }"""
    )
    page.wait_for_timeout(300)
    gate = net_guard._BROWSER_GATES[context.browser]
    assert gate._registered == []
    close_gated(context)


def test_an_old_registration_is_void(launch: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    context = launch().new_context()
    policy = net_guard.install_readonly_guard(context, [False])
    gate = net_guard._BROWSER_GATES[context.browser]

    class Sent:
        method, url = "POST", "http://127.0.0.1/a"
        headers: ClassVar[dict[str, str]] = {}

    event = {"url": Sent.url, "headers": {}}
    gate.register(policy, Sent(), b"", login=False)
    assert gate._take(event, "POST", Sent.url) is not None
    assert gate._take(event, "POST", Sent.url) is None  # once
    gate.register(policy, Sent(), b"", login=False)
    monkeypatch.setattr(net_guard, "REGISTERED_SECONDS", -1)
    assert gate._take(event, "POST", Sent.url) is None


# ---- a login that is sent on ---------------------------------------------------------------------


def test_only_the_redirect_of_a_login_is_followed(launch: Any) -> None:
    got: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            self.reply(200, b"<form method=post action=/login><input type=password></form>")

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            got.append(self.path)
            self.reply(307 if self.path in ("/login", "/next") else 200, b"in")

        def reply(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Location", {"/login": "/next"}.get(self.path, "/home"))
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    context = new_gated_context(launch(), SITES)
    policy = net_guard.install_readonly_guard(context, [True])
    page = context.new_page()
    page.goto(base)
    assert net_guard.arm_login(context, page, page.locator("input"), ("delete",)) is None
    net_guard.open_login_window(context)
    page.evaluate("fetch('/next',{method:'POST',body:'x'}).catch(()=>0)")
    assert got == [] and len(policy.blocked) == 1  # not by itself, only as the next hop
    page.evaluate("document.forms[0].submit()")
    page.wait_for_url("**/home")
    assert got == ["/login", "/next", "/home"] and len(policy.blocked) == 1
    close_gated(context)
    server.shutdown()
    server.server_close()


# ---- the end of a run ----------------------------------------------------------------------------


@pytest.mark.parametrize("pooled", [False, True])
def test_a_page_that_sends_when_it_is_closed(
    site: Any, tmp_path: Path, as_https: Any, pooled: bool
) -> None:
    base, got = site
    leave = "location.href=`javascript:for(const e of ['pagehide','visibilitychange'])"
    leave += f"addEventListener(e,()=>{{for(let i=0;i<4;i++){{{BEACON};{KEEP}}}}});void 0`"
    flow = validate_flow_data(
        {
            "name": "d",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "steps": [{"id": "o", "intent": "x", "action": "goto", "url": base}],
        }
    )

    def setup(context: Any, _login: Any) -> None:
        context.add_init_script(leave.removeprefix("location.href=`javascript:").removesuffix("`"))

    pool = BrowserPool() if pooled else None
    try:
        for _ in range(4):
            result = run(flow, {}, None, tmp_path, context_setup_hook=setup, pool=pool)
            assert result.status == "passed", result.error
        time.sleep(0.5)
        assert got == []
        if pool is not None:  # and the next one may write again
            with pool.lease() as browser:
                visit(browser, base, SEND, guard=False)
            assert got == ["/api/delete x"]
    finally:
        if pool is not None:
            pool.close()


def test_the_network_is_cut_before_anything_is_let_go(
    launch: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where the page closes and the guard goes, the browser has no way out any more."""
    context = new_gated_context(launch(), SITES)
    net_guard.install_readonly_guard(context, [False])
    gate = site_gate.gate_for(context)
    assert gate is not None
    port = int(gate.proxy["server"].rsplit(":", 1)[1])
    order: list[str] = []

    def watch(name: str, then: Callable[..., Any]) -> Callable[..., Any]:
        def called(*args: Any) -> Any:
            with contextlib.suppress(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", port), timeout=5).close()
                order.append("still open")
            order.append(name)
            return then(*args)

        return called

    monkeypatch.setattr(context, "close", watch("closed", context.close))
    monkeypatch.setattr(site_gate, "release_guard", watch("let go", net_guard.release_guard))
    close_gated(context)
    assert order == ["closed", "let go"]


def test_closing_the_site_gate_cuts_an_open_tunnel() -> None:
    """https: the gate cannot see what goes through, but at the end nothing does any more."""
    with socket.create_server(("127.0.0.1", 0)) as far:
        far.settimeout(5)
        gate = SiteGate((f"127.0.0.1:{far.getsockname()[1]}",))
        port = int(gate.proxy["server"].rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as near:
            near.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % far.getsockname()[1])
            there, _ = far.accept()
            there.settimeout(5)
            assert b"200" in near.recv(1000)
            near.sendall(b"before")
            assert there.recv(100) == b"before"
            gate.close()
            with contextlib.suppress(OSError):
                near.sendall(b"after")
            with contextlib.suppress(ConnectionError):
                assert there.recv(100) == b""
            there.close()


@pytest.mark.parametrize("how", ["detached", "killed"])
def test_a_guard_that_is_gone_lets_nothing_out(site: Any, how: str) -> None:
    """The browser sends what a guard held when the guard goes. The network is ours as well."""
    base, got = site
    code = f"""
import os, sys, time
from playwright.sync_api import sync_playwright
from web_pilot import engine, net_guard
from web_pilot.site_gate import new_gated_context
def held(self, event):
    if event["request"]["method"] == "POST":
        if {how!r} == "killed":
            os._exit(0)
        waiting.append(1)
    else:
        self._cdp.send("Fetch.continueRequest", {{"requestId": event["requestId"]}})
waiting = []
net_guard._BrowserGate._held = held
with sync_playwright() as pw:
    browser = engine._launch_chromium(pw, headless=True)
    context = new_gated_context(browser, ("127.0.0.1",))
    net_guard.install_readonly_guard(context, [False])
    context.unroute_all()
    page = context.new_page()
    page.goto({base!r})
    page.evaluate({f"()=>{{{SEND}}}"!r})
    while not waiting:
        page.wait_for_timeout(20)
    net_guard._BROWSER_GATES[browser]._cdp.detach()
    page.wait_for_timeout(500)
    print("detached")
"""
    env = os.environ | {"PYTHONPATH": str(Path(net_guard.__file__).parents[1])}
    done = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60
    )
    time.sleep(0.7)
    assert done.returncode == 0 and ("detached" in done.stdout) is (how == "detached"), done.stderr
    assert got == []
