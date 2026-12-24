"""A person shows the way once; the flow finds it again, also for another version."""

from __future__ import annotations

import json
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
import yaml
from playwright.sync_api import Page, expect

from web_pilot.credentials import EncryptedStorageStateVault
from web_pilot.demonstrate import (
    Demonstration,
    DemonstrationError,
    demonstrate,
    sign_in,
    verify,
)
from web_pilot.engine import run
from web_pilot.flow import validate_flow_data

V1, V2 = "DEMO-APP_V01.1_B44", "DEMO-APP_V01.1_B45"
SECRET = "FAKE-secret-1"

SEARCH = """<!doctype html><meta charset="utf-8"><title>DEMO</title>
<label>批次选择 <select id="batch"><option value="">全部</option>
<option value="b1">一批</option></select></label>
<label>版本 <input id="v"></label><span class="btn" onclick="query()">查 询</span>
<button>高级查询</button><a href="/pw">设置</a><iframe src="/frame"></iframe>
<table><thead><tr><th>单号</th><th>版本</th></tr></thead><tbody id="out">
<tr><td>0</td><td><a href="/order/OLD">OLD</a></td></tr></tbody></table>
<script>
async function query() {
  const q = new URLSearchParams({v: document.getElementById('v').value,
                                 b: document.getElementById('batch').value});
  const d = await (await fetch('/api/orders?' + q, {method: METHOD})).json();
  document.getElementById('out').innerHTML =
    d.map((v, i) => `<tr><td>${i}</td><td><a href="/order/${v}">${v}</a></td></tr>`).join('');
}
</script>"""

ORDER = """<!doctype html><meta charset="utf-8"><title>DEMO</title><h1>发版单</h1>
<div class="grid"><table><thead><tr><th>模块</th><th>提交号</th></tr></thead></table>
<table><tbody></tbody></table></div><button id="next">下一页</button>
<script>
let page = 0;
async function load(n) {
  const order = location.pathname.split('/')[2];
  const d = await (await fetch('/api/rows?p=' + n + '&o=' + order)).json();
  page = n;
  document.querySelector('tbody').innerHTML =
    d.map(m => `<tr><td>${m}</td><td>c-${m}</td></tr>`).join('');
  document.getElementById('next').disabled = n === 1;
}
document.getElementById('next').onclick = () => load(page + 1);
load(0);
</script>"""

PASSWORD = '<!doctype html><meta charset="utf-8"><input type="password" aria-label="PIN">'
FRAME = '<!doctype html><meta charset="utf-8"><button>框里的按钮</button>'


class Handler(BaseHTTPRequestHandler):
    method = "GET"

    def log_message(self, *_: Any) -> None: ...

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        signed_in = "sid=1" in (self.headers.get("Cookie") or "")
        kind, extra = "text/html; charset=utf-8", {}
        if parts.path == "/in":
            body, extra = "<!doctype html><p>ok</p>", {"Set-Cookie": "sid=1; HttpOnly"}
        elif parts.path == "/pw":
            body = PASSWORD
        elif parts.path == "/frame":
            body = FRAME
        elif not signed_in:
            body = "<!doctype html><p>sign in first</p>"
        elif parts.path.startswith("/api/"):
            time.sleep(0.3)
            kind = "application/json"
            if parts.path == "/api/orders":
                wanted = query.get("v", [""])[0]
                body = json.dumps([v for v in (V1, V2, "DEMO-X") if wanted in v])
            else:
                order, n = query["o"][0], query["p"][0]
                body = json.dumps([f"{order[-3:]}-m{n}{i}" for i in "ab"])
        else:
            page = ORDER if unquote(parts.path).startswith("/order/") else SEARCH
            body = page.replace("METHOD", json.dumps(self.method))
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in extra.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


@pytest.fixture
def site() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Site", (Handler,), {}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def vault(tmp_path: Path, site: str) -> EncryptedStorageStateVault:
    """The session of a person who signed in by hand; the cookie ends with the browser."""
    kept = EncryptedStorageStateVault(tmp_path / "state.bin")
    sign_in(f"{site}/in", kept, headless=True, on_page=lambda p: press_bar(p, "登录好了"))
    return kept


def press_bar(page: Page, title: str) -> None:
    page.get_by_role("button", name=title, exact=True).click()


def to_the_order(page: Page) -> None:
    page.locator("#batch").focus()
    page.keyboard.press("ArrowDown")
    page.locator("#v").click()
    page.keyboard.type(V1)
    page.get_by_text("查 询", exact=True).click()
    page.get_by_role("link", name=V1).click()
    page.get_by_text("B44-m0a", exact=True).wait_for()


def pick_the_table(page: Page) -> None:
    press_bar(page, "到了，选表格")
    page.get_by_text("c-B44-m0a").click()
    page.get_by_role("button", name="下一页").click()


def nothing_secret(page: Page) -> None:
    expect(page.get_by_text(f"版本：{V1}")).to_be_visible()  # what was typed, to look over
    press_bar(page, "没有，保存")


def show(
    site: str, vault: EncryptedStorageStateVault, *steps: Callable[[Page], None], path: str = "/"
) -> Demonstration:
    def person(page: Page) -> None:
        page.set_default_timeout(5000)
        for step in steps:
            step(page)

    return demonstrate(
        site + path,
        name="demo",
        inputs={"version": V1, "batch": "DEMO-unused"},
        vault=vault,
        headless=True,
        on_page=person,
    )


def test_the_flow_works_for_the_next_version(
    site: str, vault: EncryptedStorageStateVault, tmp_path: Path
) -> None:
    demo = show(site, vault, to_the_order, pick_the_table, nothing_secret)
    text = yaml.safe_dump(demo.flow, allow_unicode=True)
    assert V1 not in text and "{input.version}" in text
    assert [s["action"] for s in demo.flow["steps"]] == [
        *("goto", "select", "fill", "click", "click", "read_table")
    ]
    assert list(demo.flow["inputs"]) == ["version"]
    assert demo.headers == ["模块", "提交号"] and len(demo.seen) == 2 and not demo.writes

    state = tmp_path / "state.bin"
    verify(demo, {"version": V1}, tmp_path / "v", vault_path=state, headless=True)
    flow = validate_flow_data(yaml.safe_load(text))
    result = run(flow, {"version": V2}, None, tmp_path / "w", storage_state_path=state)
    assert result.status == "passed", result.error
    assert [r["模块"] for r in result.outputs["rows"]] == [
        "B45-m0a",
        "B45-m0b",
        "B45-m1a",
        "B45-m1b",
    ]


def type_and_pick(page: Page, text: str, row: str) -> None:
    page.locator("#v").click()
    page.keyboard.type(text)
    if row != "OLD":
        page.get_by_text("查 询", exact=True).click()
        page.get_by_role("link", name=row).wait_for()
    press_bar(page, "到了，选表格")
    page.get_by_text(row).click()
    press_bar(page, "只有一页")


def test_a_list_that_is_queried_with_post_is_refused_at_once(
    vault: EncryptedStorageStateVault,
) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Post", (Handler,), {"method": "POST"}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"

    def person(page: Page) -> None:
        type_and_pick(page, V2, V2)
        press_bar(page, "没有，保存")

    try:
        with pytest.raises(DemonstrationError, match="手工填写") as caught:
            show(base, vault, person)
        assert f"POST {base}/api/orders" in str(caught.value)
        assert V2 not in str(caught.value)  # not the query string
    finally:
        server.shutdown()
        server.server_close()


def test_the_recording_keeps_what_loaded_the_table(
    site: str, vault: EncryptedStorageStateVault
) -> None:
    demo = show(site, vault, to_the_order, pick_the_table, nothing_secret)
    *steps, read = demo.flow["steps"]
    rows = {"url": f"{site}/api/rows", "query": [["p", "0"], ["o", "{input.version}"]]}
    assert read["loaded_by"] == {
        "after": steps[-1]["id"],  # the click on the version
        "answers": [
            {"url": f"{site}/order/{{input.version}}", "query": [], "type": "text/html"},
            rows | {"type": "application/json"},
        ],
    }


def test_a_typed_secret_can_be_taken_back(site: str, vault: EncryptedStorageStateVault) -> None:
    def person(page: Page) -> None:
        type_and_pick(page, SECRET, "OLD")
        press_bar(page, "有，作废")

    with pytest.raises(DemonstrationError, match="作废") as caught:
        show(site, vault, person)
    assert SECRET not in str(caught.value)


def test_an_input_that_is_too_short_to_tell_is_not_guessed(
    site: str, vault: EncryptedStorageStateVault
) -> None:
    def person(page: Page) -> None:
        page.set_default_timeout(5000)
        type_and_pick(page, "1", "OLD")
        press_bar(page, "没有，保存")

    with pytest.raises(DemonstrationError, match="太短"):
        demonstrate(
            f"{site}/",
            name="d",
            inputs={"batch": "1"},
            vault=vault,
            headless=True,
            on_page=person,
        )


def test_a_password_box_voids_the_recording(site: str, vault: EncryptedStorageStateVault) -> None:
    def types_it(page: Page) -> None:
        page.locator("input").focus()
        page.keyboard.type(SECRET)

    with pytest.raises(DemonstrationError, match="密码框") as caught:
        show(site, vault, types_it, path="/pw")
    assert SECRET not in str(caught.value)


@pytest.mark.parametrize(
    "box",
    [
        '<input id="p" style="-webkit-text-security:disc" placeholder="PINX">',
        '<input id="p" type="text" autocomplete="current-password">',
        '<input id="p" autocomplete="one-time-code" placeholder="6 digits">',
        '<input id="p" name="userPwd">',
        '<input id="p" style="font-family:text-security-disc">',
        "<label>校验码 <input id='p'></label>",
        '<label>动态口令 <input id="p"></label>',
        """<input id="p" type="password"><i id="eye" onclick="p.type='text'">eye</i>""",
        # Frameworks often put a new element there instead.
        """<input id="p" type="password"><i id="eye"
           onclick="p.outerHTML='<input id=p type=text>'">eye</i>""",
    ],
)
def test_a_secret_in_any_kind_of_box_voids_the_recording(box: str) -> None:
    class Secret(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            table = "<table><thead><tr><th>A</th></tr></thead>"
            table += "<tbody><tr><td>row1</td></tr></tbody></table>"
            body = f'<!doctype html><meta charset="utf-8">{box}<button>go</button>{table}'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def person(page: Page) -> None:
        page.set_default_timeout(3000)
        if "eye" in box:
            page.locator("#eye").click()
        page.keyboard.press("Tab")  # no click on the box itself
        page.locator("#p").focus()
        page.keyboard.type(SECRET)
        page.get_by_role("button", name="go").click()
        page.wait_for_timeout(300)
        if not page.get_by_role("button", name="到了，选表格").is_visible():
            return  # the recording ended itself
        press_bar(page, "到了，选表格")
        page.get_by_text("row1").click()
        press_bar(page, "只有一页")
        press_bar(page, "没有，保存")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Secret)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(DemonstrationError, match="密码框") as caught:
            demonstrate(
                f"http://127.0.0.1:{server.server_port}/",
                name="d",
                inputs={},
                headless=True,
                on_page=person,
            )
        assert SECRET not in str(caught.value)
    finally:
        server.shutdown()
        server.server_close()


def test_an_address_with_a_ticket_is_neither_kept_nor_repeated() -> None:
    for name in ("ticket", "code", "q"):
        url = f"http://127.0.0.1:9/?{name}={SECRET}"
        with pytest.raises(DemonstrationError) as caught:
            demonstrate(url, name="d", inputs={}, headless=True)
        assert SECRET not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize("where", ["iframe", "popup"])
def test_what_cannot_be_replayed_stops_the_recording(
    site: str, vault: EncryptedStorageStateVault, where: str
) -> None:
    def person(page: Page) -> None:
        if where == "iframe":
            page.frame_locator("iframe").get_by_role("button").click()
        else:
            page.get_by_role("link", name="设置").click(modifiers=["ControlOrMeta"])

    with pytest.raises(DemonstrationError, match="iframe" if where == "iframe" else "新窗口"):
        show(site, vault, person)


def test_a_dangerous_click_is_refused(site: str, vault: EncryptedStorageStateVault) -> None:
    def person(page: Page) -> None:
        page.evaluate("document.querySelector('button').textContent = '提交'")
        page.get_by_role("button", name="提交").click()
        page.goto(f"{site}/order/{V1}")
        page.get_by_text("B44-m0a", exact=True).wait_for()
        pick_the_table(page)

    with pytest.raises(DemonstrationError, match="提交"):
        show(site, vault, person)
