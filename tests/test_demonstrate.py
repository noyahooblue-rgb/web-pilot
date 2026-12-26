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
from web_pilot.engine import ReasonCode, RunResult, run
from web_pilot.flow import validate_flow_data
from web_pilot.live_page import shown_address
from web_pilot.sanitize import sanitize_error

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

ORDER = """<!doctype html><meta charset="utf-8"><title>DEMO</title><h1>发版单 ORDER</h1>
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
            order = unquote(parts.path).split("/")[-1]
            body = page.replace("METHOD", json.dumps(self.method)).replace("ORDER", order)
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
    page.get_by_role("heading", name="发版单").click()


def nothing_secret(page: Page) -> None:
    expect(page.get_by_text(f"版本：{V1}")).to_be_visible()  # what was typed, to look over
    expect(page.get_by_text(f"version：“发版单 {V1}”")).to_be_visible()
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
        versions=["version"],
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


def test_a_list_that_is_queried_with_post_is_refused_unless_it_is_confirmed(
    vault: EncryptedStorageStateVault,
) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Post", (Handler,), {"method": "POST"}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"

    def person(page: Page) -> None:
        type_and_pick(page, V1, V1)
        page.get_by_role("cell", name=V1).click()
        press_bar(page, "勾好了")  # without a tick; ends the recording

    try:
        with pytest.raises(DemonstrationError, match="手工填写") as caught:
            show(base, vault, person)
        assert f"POST {base}/api/orders" in str(caught.value)
        assert V1 not in str(caught.value)  # not the query string
    finally:
        server.shutdown()
        server.server_close()


def test_the_recording_keeps_what_loaded_the_table(
    site: str, vault: EncryptedStorageStateVault
) -> None:
    demo = show(site, vault, to_the_order, pick_the_table, nothing_secret)
    *steps, read = demo.flow["steps"]
    rows = {"url": f"{site}/api/rows", "query": [["p", "0"], ["o", "{input.version}"]]}
    after = {"after": steps[-1]["id"]}  # the click on the version, which opened a new page
    assert read["loaded_by"] == {
        "answers": [
            after | {"url": f"{site}/order/{{input.version}}", "query": [], "type": "text/html"},
            after | rows | {"type": "application/json"},
        ],
    }


def test_a_typed_secret_can_be_taken_back(site: str, vault: EncryptedStorageStateVault) -> None:
    def person(page: Page) -> None:
        page.evaluate(f"document.body.insertAdjacentHTML('afterbegin', '<h1>{V1}</h1>')")
        type_and_pick(page, SECRET, "OLD")
        page.get_by_role("heading").click()
        press_bar(page, "有，作废")

    with pytest.raises(DemonstrationError, match="里有密码或口令，这次录制作废") as caught:
        show(site, vault, person)
    assert SECRET not in str(caught.value)


def test_an_input_that_is_too_short_to_tell_is_not_guessed(
    site: str, vault: EncryptedStorageStateVault
) -> None:
    def person(page: Page) -> None:
        page.set_default_timeout(5000)
        page.evaluate("document.body.insertAdjacentHTML('afterbegin', '<h1>DEMO_B44</h1>')")
        type_and_pick(page, "1", "OLD")
        page.get_by_role("heading").click()
        press_bar(page, "没有，保存")

    with pytest.raises(DemonstrationError, match="分不清"):
        demonstrate(
            f"{site}/",
            name="d",
            inputs={"batch": "1", "version": "DEMO_B44"},
            versions=["version"],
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
    for part in ("?ticket", "?code", "?accessKey", "#/home?token", "#token", ";jsessionid", "?q"):
        url = f"http://127.0.0.1:9/{part}={SECRET}"
        with pytest.raises(DemonstrationError) as caught:
            demonstrate(url, name="d", inputs={}, headless=True)
        assert SECRET not in "".join(traceback.format_exception(caught.value))


LIST = """<!doctype html><meta charset="utf-8"><table><thead><tr><th>A</th></tr></thead>
<tbody id="t"><tr><td>OLD</td></tr></tbody></table><script>
let show = a => t.innerHTML = a.map(m => `<tr><td>${m}</td></tr>`).join('');
const get = (u, f = () => {}) =>
  fetch(u).then(r => { if (!r.ok) throw 0; return r.json(); }).then(f);
</script>"""
Broken = Callable[[str], bool]


def record_and_replay(
    html: str,
    act: Callable[[Page], None],
    tmp_path: Path,
    *,
    path: str = "/",
    inputs: dict[str, str] | None = None,
    later: dict[str, str] | None = None,
    broken: Broken = lambda _: False,
    paged: bool = False,
) -> tuple[Demonstration, RunResult, str]:
    """Record on a small site, then replay after the server stopped answering ``broken`` paths.

    With inputs, the page has a heading with the version, and is about the later one in the replay.
    """
    replaying = threading.Event()
    title = "<h1>发版单 DEMO_B44</h1>" if inputs else ""
    after = (later or NOW)["version"]

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            data = self.path.startswith("/api")
            shown = LIST + title + html
            if replaying.is_set():
                shown = shown.replace("DEMO_B44", after)
            body, code = shown.encode(), 200
            if data:
                if "slow" in self.path:
                    time.sleep(1.5)
                query = parse_qs(urlsplit(self.path).query)
                body = json.dumps([f"NEW{query.get('v', [''])[0]}"]).encode()
                code = 500 if replaying.is_set() and broken(self.path) else 200
            self.send_response(code)
            kind = "application/json" if data else "text/html; charset=utf-8"
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    bar: list[str] = []

    def person(page: Page) -> None:
        page.set_default_timeout(4000)
        act(page)
        page.wait_for_timeout(600)
        if page.get_by_text("窗口会自动关闭").is_visible():
            return  # the recording ended itself
        press_bar(page, "到了，选表格")
        page.locator("#t td").first.click()
        if page.get_by_text("网页还在加载").is_visible():
            page.wait_for_timeout(1500)
            page.locator("#t td").first.click()
        if paged:
            page.locator("#n").click()
        else:
            press_bar(page, "只有一页")
        if inputs and page.get_by_role("button", name="网页上没有写").is_visible():
            page.get_by_role("heading").click()
        page.wait_for_timeout(300)
        if page.get_by_role("button", name="没有，保存", exact=True).is_visible():
            bar.append(page.get_by_text("下面这些会写进流程").inner_text())
            press_bar(page, "没有，保存")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        demo = demonstrate(
            f"http://127.0.0.1:{server.server_port}{path}",
            name="d",
            inputs=inputs or {},
            versions=["version"] if inputs else [],
            headless=True,
            on_page=person,
        )
        replaying.set()
        flow = validate_flow_data(demo.flow)
        result = run(flow, later or inputs or {}, None, tmp_path, timeout_ms=3500)
        return demo, result, bar[0]
    finally:
        server.shutdown()
        server.server_close()


def ask(page: Page) -> None:
    page.locator("#q").click()


def ask_and_unfold(page: Page) -> None:
    ask(page)
    page.wait_for_timeout(400)
    page.locator("#e").click()


BUTTON = """<button id="q" onclick="%s">查</button>"""
UNFOLD = """<button id="e" onclick="get('/api/dict')">展开</button>"""
PARTS = """let a = []; for (const i of [2001, 2002])
  get('/api/p?groupId=' + i, () => {a.push(i); show(a)})"""
PAGED = """<button id="n">下一页</button><script>let k = 0; const load = i => {
  t.innerHTML = ''; n.disabled = i == 2; const a = [];
  for (const s of ['x', 'y'])
    get(`/api/part?side=${s}&p=${i}`, () => { a.push(s + i); k = i; show(a); });
}; load(0); n.onclick = () => load(k + 1);</script>"""


@pytest.mark.parametrize(
    ("html", "act", "broken", "paged"),
    [
        (BUTTON % "get('/api/list', show)" + UNFOLD, ask_and_unfold, "list", False),
        (BUTTON % "get('/api/1001', show); get('/api/1002')", ask, "1001", False),
        (BUTTON % PARTS, ask, "2001", False),
        (PAGED, lambda _: None, "side=x&p=1", True),
    ],
    ids=["a later action", "the same shape", "one of two parts", "a part of the second page"],
)
def test_any_part_of_the_list_that_fails_is_noticed(
    html: str, act: Callable[[Page], None], broken: str, paged: bool, tmp_path: Path
) -> None:
    good = record_and_replay(html, act, tmp_path / "good", paged=paged)[1]
    assert good.status == "passed", good.error
    bad = record_and_replay(html, act, tmp_path / "bad", paged=paged, broken=lambda p: broken in p)
    assert (bad[1].status, bad[1].reason) == ("failed", ReasonCode.INCOMPLETE), bad[1].outputs


NOW, THEN = {"version": "DEMO_B44"}, {"version": "DEMO_B45"}


def test_the_table_cannot_be_picked_while_it_loads(tmp_path: Path) -> None:
    html = BUTTON % "get('/api/list', show); get('/api/slow')"
    demo, result, _ = record_and_replay(html, ask, tmp_path, broken=lambda p: "slow" in p)
    assert any("slow" in a["url"] for a in demo.flow["steps"][-1]["loaded_by"]["answers"])
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE)


def test_a_later_reload_must_answer_too(tmp_path: Path) -> None:
    html = """<script>get('/api/list', show); get('/api/list', show)</script>
<script>const again = () => { show(['STALE']); setTimeout(() => get('/api/list', show), 900); };
</script><button id="q" onclick="again()">查</button>"""

    def person(page: Page) -> None:
        ask(page)
        page.wait_for_timeout(1000)

    result = record_and_replay(html, person, tmp_path)[1]
    assert result.outputs["rows"] == [{"A": "NEW"}], result.error


@pytest.mark.parametrize(("total", "slow"), [("", 2000), ("<p>共 3 条</p>", 2200)])
@pytest.mark.parametrize("every", [700, 1300])
def test_polling_is_not_taken_for_the_next_page(
    every: int, total: str, slow: int, tmp_path: Path
) -> None:
    html = (
        """<button id="n">下一页</button><script>let k = 0, c = 0;
const draw = () => show([`p${k} ${c}`]);
get('/api/list?page=0', draw); setInterval(() => get('/api/state', () => { c++; draw(); }), EVERY);
const next = () => { k++; n.disabled = k == LAST; draw(); };
n.onclick = () => setTimeout(() => get('/api/list?page=' + (k + 1), next), SLOW);
</script>""".replace("SLOW", str(slow))
        .replace("EVERY", str(every))
        .replace("LAST", "2" if total else "1")
    )
    result = record_and_replay(total + html, lambda _: None, tmp_path, paged=True)[1]
    pages = [r["A"][:2] for r in result.outputs.get("rows", [])]
    if total:
        assert pages == ["p0", "p1", "p2"], result.error
    else:
        assert pages == ["p0", "p1"] or result.reason == ReasonCode.INCOMPLETE, pages


NUMBERED = """<script>let from = 1;
document.querySelector('thead tr').innerHTML = '<th>#</th><th>A</th>';
show = a => { t.innerHTML = a.map((v, i) => `<tr><td>${from + i}</td><td>${v}</td></tr>`).join('');
  from += a.length; };</script>"""


@pytest.mark.parametrize("numbered", [False, True])
@pytest.mark.parametrize("second", [["b"], ["a", "b"], ["c"]])
def test_a_row_that_comes_again_on_the_next_page_hides_another(
    second: list[str], numbered: bool, tmp_path: Path
) -> None:
    """A new row pushed the list on by one, so the total still fits."""
    html = (
        NUMBERED * numbered
        + """<p>共 %d 条</p><button id="n">下一页</button><script>show(['a', 'b']);
n.onclick = () => get('/api/list?page=1', () => { n.disabled = true; show(%s); });</script>"""
    )
    html = html % (2 + len(second), json.dumps(second))
    result = record_and_replay(html, lambda _: None, tmp_path, paged=True)[1]
    if second == ["c"]:
        assert [r["A"] for r in result.outputs["rows"]] == ["a", "b", "c"], result.error
    else:
        assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE), result.outputs


KEY = "FAKE9Xy2Zp8Qw4Mn7Vb3Rt6Kl1"


@pytest.mark.parametrize(
    ("label", "name", "typed", "kept"),
    [
        ("AccessKey", "", "FAKE-1", False),
        ("API key", "", "FAKE-1", False),
        ("应用密钥", "", "FAKE-1", False),
        ("授权码", "", "FAKE-1", False),
        ("AK", "", "FAKE-1", False),
        ("编号", "apiKey1", "FAKE-1", False),
        ("编号", "accessKeyId", "FAKE-1", False),
        ("备注", "", KEY, False),
        ("备注", "", "FAKE!demo#words!only", False),
        ("备注", "", "FAKEonlyTwoDigits12", False),
        ("App ID", "appId", "10023", True),
        ("应用", "appKeyword", "demo", True),
        ("凭证号", "", "10023", True),
        ("模块", "", "demo-order-service-api", True),
    ],
)
def test_a_key_in_an_ordinary_box_is_never_kept(
    label: str, name: str, typed: str, kept: bool, tmp_path: Path
) -> None:
    def person(page: Page) -> None:
        page.locator("#k").click()
        page.keyboard.type(typed)
        page.keyboard.press("Tab")

    html = (
        f"<script>get('/api/list', show)</script><label>{label} <input id=k name='{name}'></label>"
    )
    if kept:
        demo = record_and_replay(html, person, tmp_path)[0]
        assert typed in json.dumps(demo.flow["steps"])
        return
    with pytest.raises(DemonstrationError, match="密码框|像密钥") as caught:
        record_and_replay(html, person, tmp_path)
    assert typed not in "".join(traceback.format_exception(caught.value))


APPROVALS = """<table class="demo"><thead><tr><th>处理人</th><th>意见</th></tr></thead>
<tbody><tr><td>甲</td><td>同意</td></tr></tbody></table>"""


@pytest.mark.parametrize("change", ["another table is left", "another table is in its place"])
def test_another_table_is_never_read_for_the_one_shown(change: str, tmp_path: Path) -> None:
    left = "document.querySelector('table').outerHTML = OTHER"
    before = "document.querySelector('table').insertAdjacentHTML('beforebegin', OTHER)"
    html = """<script>document.querySelector('table').className = 'demo';
get('/api/list', a => { show(a); if ('DEMO_B44'.endsWith('5')) CHANGE; });</script>"""
    html = html.replace("CHANGE", left if "left" in change else before)
    html = html.replace("OTHER", json.dumps(APPROVALS).replace("</", "<\\/"))
    path = "/?v=DEMO_B44"
    demo, result, _ = record_and_replay(
        html, lambda _: None, tmp_path, path=path, inputs=NOW, later=THEN
    )
    assert result.status == "failed", result.outputs
    assert demo.flow["steps"][-1]["columns"] == ["A"]


def test_a_notice_above_the_table_does_not_hide_it(tmp_path: Path) -> None:
    html = """<script>document.querySelector('table').className = 'demo-table';
get('/api/list', a => { show(a);
  if ('DEMO_B44'.endsWith('5')) document.body.prepend(document.createElement('div')); });
</script>"""
    path = "/?v=DEMO_B44"
    result = record_and_replay(html, lambda _: None, tmp_path, path=path, inputs=NOW, later=THEN)[1]
    assert result.status == "passed", result.error


def test_a_late_state_is_not_the_next_page_of_a_list_in_the_document(tmp_path: Path) -> None:
    """Nothing says which address the next page has, and no total tells the end."""
    html = """<button id="n">下一页</button><script>let k = 0, c = 0;
const draw = () => show([`p${k} ${c}`]); draw();
const next = () => { k++; n.disabled = true; draw(); };
n.onclick = () => { setTimeout(() => get('/api/state', () => { c++; draw(); }), 900);
  setTimeout(() => get('/api/list?page=1', next), 2200); };</script>"""
    result = record_and_replay(html, lambda _: None, tmp_path, paged=True)[1]
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE), result.outputs


SELECT = """<select id="q" onchange="get('/api/list?v=' + this.value, show)">
<option value="0">-</option>%s</select>"""
FROM_ADDRESS = """<script>
get('/api/list?v=' + new URLSearchParams(location.search).get('batch'), show)</script>"""


def links(*names: str) -> str:
    return "".join(
        f"""<a href="#" onclick="get('/api/list?v=' + this.text, show)">{n}</a> """ for n in names
    )


def choose(page: Page) -> None:
    page.locator("#q").focus()
    page.keyboard.press("ArrowDown")


@pytest.mark.parametrize(
    ("html", "act", "path", "value"),
    [
        (SELECT % "<option>2</option>", choose, "/", "2"),
        (links("8831"), lambda p: p.get_by_text("8831").click(), "/", "8831"),
        (links("demo-x"), lambda p: p.get_by_text("demo-x").click(), "/", "DEMO-X"),
        (FROM_ADDRESS, lambda _: None, "/?batch=2", "2"),
        # Too long a text to find it by: only its place would be kept.
        (links(f"DEMO-X {'x' * 90}"), lambda p: p.get_by_text("DEMO-X").click(), "/", "DEMO-X"),
    ],
    ids=["choice", "link", "other case", "address", "place"],
)
def test_what_may_belong_to_this_order_only_is_refused(
    html: str, act: Callable[[Page], None], path: str, value: str, tmp_path: Path
) -> None:
    with pytest.raises(DemonstrationError, match="分不清|会点错"):
        record_and_replay(html, act, tmp_path, path=path, inputs=NOW | {"order": value})


@pytest.mark.parametrize(
    ("html", "act"),
    [
        (links("DEMO_B44"), lambda p: p.get_by_role("link", name="DEMO_B44").click()),
        # What the person sees is the version; its value is a number of the website.
        (SELECT % "<option value=DEMO_B45>批次 DEMO_B44</option>", choose),
    ],
    ids=["link", "choice"],
)
def test_the_next_order_gets_its_own_list(
    html: str, act: Callable[[Page], None], tmp_path: Path
) -> None:
    result = record_and_replay(html, act, tmp_path, inputs=NOW, later=THEN)[1]
    assert result.status == "passed", result.error
    assert result.outputs["rows"] == [{"A": "NEWDEMO_B45"}]


def test_secrets_of_the_page_are_not_kept_and_the_rest_is_shown(tmp_path: Path) -> None:
    query = f"get('/api/list?access_token={SECRET}&dept=demo', show)"
    demo, result, bar = record_and_replay(BUTTON % query, ask, tmp_path, path="/?dept=demo")
    assert result.status == "passed", result.error
    assert SECRET not in yaml.safe_dump(demo.flow) and SECRET not in bar
    assert "起始网址" in bar and "access_token={any}&dept=demo" in bar


def test_what_changes_and_what_stays_are_shown_apart(tmp_path: Path) -> None:
    html = "<input id=v>" + SELECT % "<option value=7>批次二</option>"

    def person(page: Page) -> None:
        page.locator("#v").click()
        page.keyboard.type("DEMO_B44")
        choose(page)

    bar = record_and_replay(html, person, tmp_path, inputs=NOW)[2]
    varying, fixed = bar.split("【每张单都一样】")
    assert "DEMO_B44" in varying and "批次二（7）" in fixed and "DEMO_B44" not in fixed


def test_a_session_in_the_path_is_not_in_the_error(tmp_path: Path) -> None:
    html = BUTTON % f"get('/api/list;jsessionid={SECRET}', show)"
    demo, result, bar = record_and_replay(html, ask, tmp_path, broken=lambda p: "list" in p)
    assert result.reason == ReasonCode.INCOMPLETE and "/api/list" in result.error
    assert SECRET not in result.error + bar + yaml.safe_dump(demo.flow)


def test_searches_while_typing_and_polling_do_not_void_the_proof(tmp_path: Path) -> None:
    html = """<input id="q" oninput="get('/api/list?v=' + this.value, show)">
<script>setInterval(() => get('/api/state?_=' + Date.now()), 800)</script>"""

    def person(page: Page) -> None:
        page.locator("#q").click()
        page.keyboard.type("DEMO_B44", delay=150)

    demo, result, _ = record_and_replay(html, person, tmp_path, inputs=NOW, later=THEN)
    assert result.status == "passed", (result.error, demo.flow["steps"][-1])
    assert result.outputs["rows"] == [{"A": "NEWDEMO_B45"}]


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
        press_bar(page, "没有，保存")

    with pytest.raises(DemonstrationError, match="提交"):
        show(site, vault, person)


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (
            "https://a:b@demo.example.com/list/query?token=FAKE",
            "https://demo.example.com/list/query",
        ),
        (
            "https://demo.example.com/hook/eyJhbGciOiJub25l.FAKE/x",
            "https://demo.example.com/hook/…/x",
        ),
        ("https://demo.example.com/%46AKE%46AKE%46AKE", "https://demo.example.com/…"),
        ("https://demo.example.com/s;jsessionid=FAKE/x", "https://demo.example.com/s/x"),
        (
            "https://demo.example.com/login?service=a|b&ticket=FAKE",
            "https://demo.example.com/login",
        ),
        ("https://demo.example.com/#/a'b?ticket=FAKE", "https://demo.example.com/"),
        ("https://demo.example.com/getReleaseOrderModules", None),
        ("https://demo-host-0123456789.example.com:8443/", None),
    ],
)
def test_a_message_shows_no_key_that_is_part_of_an_address(url: str, shown: str | None) -> None:
    assert shown_address(url) == (shown or url)
    # What an error says, as when a website sends the browser to its sign-in page with a ticket.
    text = sanitize_error(f"redirected outside allowlist: {url} (x)")
    assert text == f"redirected outside allowlist: {shown or url} (x)"
