"""POST from a readonly flow: only a request that a person confirmed, in all its parts."""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page

from web_pilot.demonstrate import Demonstration, DemonstrationError, demonstrate
from web_pilot.engine import ReasonCode, RunResult, run
from web_pilot.flow import FlowValidationError, validate_flow_data
from web_pilot.query_post import (
    ShapeError,
    candidate,
    from_data,
    identity,
    matches,
    problem,
    read_request,
    reminder,
)

LIST = "http://demo.example.com:8080/api/orders/list"
JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
V1, V2 = "DEMO-APP_V01.1_B44", "DEMO-APP_V01.1_B45"
UUID1, UUID2 = "11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555"


def entry(**parts: Any) -> dict[str, Any]:
    return {"url": LIST, "content_type": JSON} | parts


def flow(*entries: Any, level: str = "readonly") -> dict[str, Any]:
    return {
        "name": "demo",
        "version": 1,
        "level": level,
        "sites": ["demo.example.com"],
        "inputs": {"version": "x"},
        "query_posts": list(entries),
        "steps": [
            {"id": "a", "intent": "x", "action": "goto", "url": "http://demo.example.com:8080/"}
        ],
    }


# ---- what may stand in a flow --------------------------------------------------------------------


def test_a_confirmed_request_is_kept() -> None:
    kept = entry(
        query=[["v", "{input.version}"], ["_", "{time}"]],
        headers=[["x-csrf-token", "{any}"], ["x-target", "orders.list"]],
        json={"pageNum": "{page:int}", "orderId": "{number}", "op": "list"},
    )
    assert [q.as_data() for q in validate_flow_data(flow(kept)).query_posts] == [kept]


@pytest.mark.parametrize(
    "bad",
    [
        LIST,
        {"url": LIST},
        entry(url="http://demo.example.com:8080/api/orders/deleteById"),
        entry(url="http://demo.example.com:8080/api/%64elete"),
        entry(url="http://demo.example.com:8080/api/../admin"),
        entry(url="http://demo.example.com:8080/api/list?do=1"),
        entry(url="http://demo.example.com:8080/api/list;jsessionid=1"),
        entry(url="http://user:pw@demo.example.com:8080/api/list"),
        entry(url="http://other.example.com/api/list"),
        entry(url="/api/list"),
        entry(url="http://demo.example.com:8080/a b"),
        entry(query=[["action", "delete"]]),
        entry(form=[["_method", "PUT"]]),
        entry(form=[], json={}),
        entry(json={"v": "{input.other}"}),
        entry(json={"query": "mutation { x }"}),
        entry(json={"method": "order.deleteOrder"}),
        entry(json={"op": "delete_order"}),
        entry(json={"op": "删除"}),
        entry(json=[{"op": "cancel"}]),
        entry(json={"operation": {"id": "{number}"}}),
        entry(json={"moduleCode": "{number}"}),
        entry(json={"type": "{input.version}"}),
        entry(json={"id": "{page}"}),
        entry(json={"id": "{time}"}),
        entry(json={"id": "{any}"}),
        entry(headers=[["x-action", "{any}"]]),
        entry(headers=[["x-target", "{number}"]]),
        entry(json={"data": '{"password":"x"}'}),
        entry(json={"accessKey": "x"}),
        entry(json={"opcode": "{number}"}),
        entry(json={"calls": [{"actionid": "{uuid}"}]}),
        entry(json={"userpwd": "x"}),
    ],
)
def test_an_unsafe_entry_is_refused(bad: Any) -> None:
    with pytest.raises(FlowValidationError):
        validate_flow_data(flow(bad))


def test_only_a_readonly_flow_has_confirmed_queries() -> None:
    with pytest.raises(FlowValidationError, match="readonly"):
        validate_flow_data(flow(entry(), level="write"))


# ---- what a recording keeps ----------------------------------------------------------------------

BODY = {
    "method": "order.list",
    "version": V1,
    "text": f"like {V1}",
    "orderId": 8831,
    "trace": UUID1,
    "sub": {"type": {"id": 88310}, "short": 883},
    "pageNum": 1,
    "pageSize": 20,
    "status": [1001, 2002],
    "time": "2026-12-24T10:00:00",
    "ts": 1700000000000,
    "all": True,
    "none": None,
}
HEADERS = {
    "Content-Type": f"{JSON};charset=UTF-8",
    "X-Target": "orders.list",
    "X-CSRF-Token": "FAKE-secret-1",
    "X-Request-Id": UUID1,
    "Accept": "*/*",
    "sec-ch-ua": "x",
}


def raw(body: Any = BODY, url: str = LIST, headers: dict[str, str] | None = None) -> Any:
    given = HEADERS if headers is None else headers
    return read_request(url, given, body if isinstance(body, bytes) else json.dumps(body).encode())


def test_what_a_recording_keeps() -> None:
    found = candidate(raw(url=f"{LIST}?v={V1}&_=1700000000000"), {"version": V1, "batch": "20"})
    data = found.entry.as_data()
    assert data == {
        "url": LIST,
        "content_type": "application/json;charset=utf-8",
        "query": [["v", "{input.version}"], ["_", "{time}"]],
        "headers": [
            ["x-csrf-token", "{any}"],
            ["x-request-id", "{any}"],
            ["x-target", "orders.list"],
        ],
        "json": BODY
        | {"version": "{input.version}", "text": "like {input.version}"}
        | {"pageNum": "{page:int}", "ts": "{time:int}"},
    }
    text = "\n".join(found.entry.lines())
    assert "FAKE-secret-1" not in text and "内容 orderId = 8831" in text
    may = [found.entry.leaves()[no][0][1:] for no in found.may_differ]
    assert sorted(may) == [("orderId",), ("trace",)]  # nothing that chooses, no short number

    every = found.confirmed(set(found.may_differ)).as_data()["json"]
    assert (every["orderId"], every["trace"]) == ("{number:int}", "{uuid}")
    with pytest.raises(ShapeError):
        found.confirmed({0})


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (b'{"op":"list","op":"delete"}', None),
        (b"{", None),
        (b'{"a":NaN}', None),
        (b'{"a":1e999}', None),
        (b"\xff", None),
        (b"--x\r\n\r\n--x--", {"content-type": "multipart/form-data; boundary=x"}),
        ({"a": "{number}"}, None),
        ({"a": "{input.version}"}, None),
        ({"jwt": "x"}, None),
        ({"credential": "x"}, None),
        ({"ticketAction": "list"}, None),
        ({"data": '{"password":"x"}'}, None),
        ({"a": "eyJhbGciOi.x"}, None),
        ({"a": "FAKE9Xy2Zp8Qw4Mn7Vb3"}, None),
        ({"code": "FAKE9Xy2Zp8Qw4Mn7Vb3"}, None),
        ({"密码": "x"}, None),
        ({"userPass": "x"}, None),
        ({"ak": "x"}, None),
        ({"captcha": "x7"}, None),
        ({"in": [{"sk": 7}]}, None),
        ({"text": "user=a&password=b"}, None),
        ({"tokenId": "x"}, None),
        ({"tokenType": "x"}, None),
        ({"captchaId": "x"}, None),
        ({"userPass": "y1"}, None),
        ({}, {"X-HTTP-Method": "DELETE"}),
        ({}, {"X-Method-Override": "DELETE"}),
        ({}, {"X-Auth-Action": "FAKE9Xy2Zp8Qw4Mn7Vb3"}),
        ({}, {"X-Action": "order.delete"}),
    ],
)
def test_what_cannot_be_confirmed(body: Any, headers: dict[str, str] | None) -> None:
    with pytest.raises(ShapeError) as caught:
        candidate(raw(body, headers=headers), {"version": V1})
    assert "FAKE" not in str(caught.value)


@pytest.mark.parametrize(
    "url", [f"http://demo.example.com/{V1}/list", LIST.replace("//", "//user:pw@")]
)
def test_an_address_that_cannot_be_confirmed(url: str) -> None:
    with pytest.raises(ShapeError) as caught:
        candidate(raw(url=url), {"version": V1})
    assert "pw" not in str(caught.value) and V1 not in str(caught.value)


@pytest.mark.parametrize("url", [f"{LIST}?v=%ff", f"{LIST}?%fe=1"])
def test_a_query_string_that_cannot_be_read(url: str) -> None:
    with pytest.raises(ShapeError):
        raw(url=url)


@pytest.mark.parametrize(
    "name", "opcode optype cmdid funcid serviceid transcode actionid verb do opCode".split()
)
def test_a_number_that_may_choose_the_operation_cannot_be_left_open(name: str) -> None:
    assert not candidate(raw({name: 123456}), {}).may_differ
    assert not candidate(raw({name: [{"id": 123456}]}), {}).may_differ


def test_a_list_says_which_one_it_is() -> None:
    calls = [{"id": 1001, "op": "list"}, {"id": 8831, "op": "close"}]
    found = candidate(raw({"calls": calls, "transactionId": [7001, 7002]}), {})
    lines = found.entry.lines()
    assert "内容 calls.第 2 个.id = 8831" in lines and "内容 transactionId.第 1 个 = 7001" in lines
    assert len(found.may_differ) == 4


@pytest.mark.parametrize(
    ("body", "word"),
    [({"cmd2": "order.close"}, "close"), ({"a": "rollback"}, "rollback"), ({"start": 0}, "")],
)
def test_words_that_only_remind(body: dict[str, Any], word: str) -> None:
    assert reminder(candidate(raw(body), {}).entry) == word


def test_ordinary_fields_can_be_confirmed() -> None:
    body: dict[str, Any] = {"createUser": "", "moduleCode": "pay", "orderBy": "updateTime"}
    body |= {"state": "已提交"}
    body |= {"isPass": 1, "auditPass": "Y", "ticketNo": 1, "signTime": "", "authStatus": "ok"}
    body |= {"signStatus": 1}
    found = candidate(raw(body | {"batch": "1", "type": "1"}), {"batch": "1"})
    assert found.entry.body == body | {"batch": "1", "type": "1"}
    assert reminder(found.entry) == "create"  # looked at by the person; it decides nothing


@pytest.mark.parametrize(
    ("change", "passes"),
    [
        ({}, True),
        ({"orderId": 99999}, True),
        ({"pageNum": 12}, True),
        ({"trace": UUID2}, True),
        ({"orderId": 999}, False),
        ({"orderId": "99999"}, False),
        ({"orderId": -9999}, False),
        ({"orderId": 9999.0}, False),
        ({"trace": "x"}, False),
        ({"pageNum": 1234567}, False),
        ({"pageNum": "2"}, False),
        ({"pageSize": 50}, False),
        ({"method": "order.close"}, False),
        ({"sub": {"type": {"id": 88311}, "short": 883}}, False),
        ({"version": V1}, False),
        ({"more": 1}, False),
        ({"all": 1}, False),
        ({"none": ""}, False),
        ({"status": [1001]}, False),
        ({"status": [2002, 1001]}, False),
    ],
)
def test_only_the_same_body_matches(change: dict[str, Any], passes: bool) -> None:
    found = candidate(raw(), {"version": V1})
    confirmed = found.confirmed(set(found.may_differ))
    again = from_data(json.loads(json.dumps(confirmed.as_data(), sort_keys=True)))
    now = raw(BODY | {"version": V2, "text": f"like {V2}", "ts": 1800000000000} | change)
    for kept in (confirmed, again):
        assert matches(kept, now, {"version": V2}) is passes


@pytest.mark.parametrize(
    ("url", "headers", "passes"),
    [
        (LIST, {}, True),
        (LIST, {"X-CSRF-Token": "FAKE-secret-2", "X-Request-Id": UUID2}, True),
        (LIST, {"X-CSRF-Token": ""}, False),
        (LIST, {"X-Target": "orders.close"}, False),
        (LIST, {"X-More": "1"}, False),
        (LIST, {"Content-Type": JSON}, False),
        (f"{LIST}?action=x", {}, False),
        (f"{LIST}/1", {}, False),
        (LIST.replace(":8080", ""), {}, False),
        (LIST.replace("list", "%6cist"), {}, False),
    ],
)
def test_only_the_same_address_and_headers_match(
    url: str, headers: dict[str, str], passes: bool
) -> None:
    kept = candidate(raw(), {"version": V1}).entry
    assert matches(kept, raw(url=url, headers=HEADERS | headers), {"version": V1}) is passes
    assert not matches(kept, raw(headers={"Content-Type": JSON}), {"version": V1})


def test_an_input_cannot_smuggle_in_another_field() -> None:
    kept = from_data(entry(content_type=FORM, form=[["v", "{input.version}"]]))
    evil, form = "x&op=close", {"content-type": FORM}
    assert not matches(kept, raw(b"v=x&op=close", headers=form), {"version": evil})
    assert matches(kept, raw(b"v=x%26op%3Dclose", headers=form), {"version": evil})
    assert not matches(kept, raw(b"v=12345", headers=form), {"version": "{number}"})


def test_another_page_is_another_request_but_another_time_is_not() -> None:
    class Sent:
        url, headers = LIST, HEADERS

        def __init__(self, **change: Any) -> None:
            self.post_data_buffer = json.dumps(BODY | change).encode()

    kept = candidate(raw(), {"version": V1}).entry
    assert problem(kept) == ""
    first = identity(kept, Sent())
    assert identity(kept, Sent(ts=1800000000000)) == first != identity(kept, Sent(pageNum=2))


# ---- in a browser: what the server really gets ---------------------------------------------------

Got = list[str]


@pytest.fixture
def site() -> Iterator[Callable[[Any], tuple[str, Got]]]:
    """A page, and a list of the POST requests that arrived."""
    servers = []

    def start(pages: str | dict[str, str]) -> tuple[str, Got]:
        got: Got = []
        by_path = pages if isinstance(pages, dict) else {"/": pages}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None: ...

            def do_GET(self) -> None:
                if self.path == "/w.js":
                    return self.answer(200, WORKER, "text/javascript")
                page = by_path.get(self.path.split("?")[0], by_path["/"])
                self.answer(200, page, "text/html; charset=utf-8")

            def do_POST(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode()
                got.append(f"{self.path} {body}".strip())
                if self.path == "/api/gw?slow":  # the page goes on before the answer is complete
                    self.send_response(200)
                    self.send_header("Content-Length", "9")
                    self.end_headers()
                    self.wfile.flush()
                    return time.sleep(2)
                if self.path == "/api/redir":
                    return self.answer(307, "", JSON)
                asked = json.loads(body) if body[:1] == "{" else {}
                no, version = asked.get("pageNum", 1), str(asked.get("v", ""))
                rows = [f"{version[-3:]} p{no} {i}" for i in "ab"]
                self.answer(200, json.dumps(rows), JSON)

            def answer(self, code: int, body: str, kind: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body.encode())))
                if code == 307:
                    self.send_header("Location", "/api/delete")
                self.end_headers()
                self.wfile.write(body.encode())

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}", got

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


WORKER = """self.onmessage = e => fetch(e.data, {method: 'POST', body: '{"op":"other"}'})
  .finally(() => postMessage(1)); self.oninstall = () => skipWaiting();
self.onactivate = e => e.waitUntil(clients.claim());
self.onfetch = e => { if (e.request.url.endsWith('/sw')) e.respondWith(
  fetch('/api/gw', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: '{"op":"list"}'})); };"""


def post(
    url: str, body: str = '{"op":"list"}', headers: str = f"{{'Content-Type':'{JSON}'}}"
) -> str:
    return f"await fetch('{url}',{{method:'POST',headers:{headers},body:{json.dumps(body)}}})"


FRAME = "const f=document.createElement('iframe');f.src='/f';document.body.append(f);" + (
    "await new Promise(r=>f.onload=r);await f.contentWindow.go()"
)
ACTION = "const f=document.createElement('form');f.method='POST';f.action='%s';"
ACTION += "document.body.append(f);f.submit();await new Promise(r=>setTimeout(r,500))"
SERVICE = "const s=navigator.serviceWorker;await s.register('/w.js');await s.ready;"
SERVICE += "while(!s.controller)await new Promise(r=>setTimeout(r,20));await fetch('/sw')"
# The browser does not show the body of a stream; it looks like a request without one.
STREAM = "const s=new ReadableStream({start(c){c.enqueue(new Uint8Array([100]));c.close()}});"
STREAM += "await fetch('/api/none',{method:'POST',body:s,duplex:'half'})"
# What it asks for belongs to no page, so nobody could stop it: there is none.
SHARED = "const s=new Blob([`fetch('${location.origin}/api/%s',{method:'POST',body:'x'})`]);"
SHARED += "new SharedWorker(URL.createObjectURL(s))"
OK, REDIR = '/api/gw {"op":"list"}', '/api/redir {"op":"list"}'


@pytest.mark.parametrize(
    ("script", "arrives"),
    [
        (post("/api/gw"), [OK]),
        (post("/api/gw?action=delete&id=1"), []),
        (post("/api/gw", '{"op":"\\u0064elete"}'), []),
        (post("/api/gw", headers=f"{{'Content-Type':'{JSON}','X-HTTP-Method':'DELETE'}}"), []),
        (post("/api/gw", headers=f"{{'Content-Type':'{JSON}','X-Action':'x'}}"), []),
        (post("/api/gw", headers="{}"), []),
        (post("/api/gw").replace("'POST'", "'PUT'"), []),
        (post("/api/redir"), [REDIR]),  # and never /api/delete
        (post("/api/redir").replace("'POST',", "'POST',keepalive:true,"), [REDIR]),
        (
            "const x=new XMLHttpRequest();x.open('POST','/api/redir',true,'u','p');"
            f"x.setRequestHeader('Content-Type','{JSON}');"
            """x.send('{"op":"list"}');await new Promise(r=>x.onloadend=r)""",
            [],
        ),
        (ACTION % "http://u:p@'+location.host+'/api/none", []),
        ("await fetch('/api/none',{method:'POST'})", ["/api/none"]),
        (STREAM, ["/api/none"]),  # and never what it held
        ("await fetch('/api/none',{method:'POST',body:new Blob(['delete'])})", []),
        ("navigator.sendBeacon('/api/none', 'delete')", []),
        (FRAME, []),
        (SERVICE, []),
        ("open('/f').onload=function(){this.go()};await new Promise(r=>setTimeout(r,500))", []),
        (
            "const w=new Worker('/w.js');w.postMessage('/api/gw');"
            "await new Promise(r=>w.onmessage=r)",
            [],
        ),
    ],
)
def test_what_reaches_the_server(
    site: Any, tmp_path: Path, script: str, arrives: list[str]
) -> None:
    inside = "if(window!==top||opener){" + post("/api/gw") + "}else{" + script + "}"
    if script != FRAME and "open('/f')" not in script:
        inside = script
    base, got = site(
        f'<!doctype html><button onclick="go()">Q</button><p>x</p>'
        f"<script>async function go(){{{inside};}}</script>"
    )
    ask = {"content_type": JSON, "json": {"op": "list"}}
    data = flow(*({"url": base + p} | ask for p in ("/api/gw", "/api/redir")))
    data["query_posts"].append({"url": f"{base}/api/none", "content_type": ""})
    data |= {
        "sites": ["127.0.0.1"],
        "steps": [
            {"id": "o", "intent": "x", "action": "goto", "url": base},
            {"id": "c", "intent": "x", "action": "click"}
            | {"target": [{"strategy": "css", "value": "button"}]},
            {"id": "p", "intent": "x", "action": "read_table"}
            | {"target": [{"strategy": "css", "value": "p"}]},
        ],
    }
    result = run(validate_flow_data(data), {"version": V1}, None, tmp_path, timeout_ms=1500)
    assert got == arrives
    refused = [b.reason for b in result.blocked_requests]
    if arrives == [REDIR]:
        # With keepalive and a page route, Chromium 159 leaves the next hop hanging (128 does not):
        # it is never sent, so there is nothing to refuse.
        assert refused == ["a confirmed query was redirected"] or (
            "keepalive" in script and refused == []
        )
    else:
        assert bool(refused) is not bool(arrives), refused


# ---- a recording, and its replay -----------------------------------------------------------------

LISTING = """<!doctype html><meta charset="utf-8"><h1 id="h"></h1>
<input id="q" aria-label="版本"><button id="s">查</button>
<table><thead><tr><th>A</th></tr></thead><tbody id="t"><tr><td>OLD</td></tr></tbody></table>
<button id="n">下一页</button><script>
let no = 1;
const ask = async () => {
  const body = {op: 'list', v: q.value, pageNum: no, ts: Date.now(), orderId: ORDER_NO, bad: 0};
  const got = await fetch('/api/gw', {method: 'POST', body: JSON.stringify(body),
    headers: {'Content-Type': 'application/json', 'X-Request-Id': crypto.randomUUID()}});
  if (!got.ok) return;
  h.textContent = '发版单 ' + q.value;
  t.innerHTML = (await got.json()).map(r => `<tr><td>${r}</td></tr>`).join('');
  n.disabled = no == 2;
};
s.onclick = () => { no = 1; ask(); }; n.onclick = () => { no++; ask(); };
</script>"""


def button(page: Page, name: str) -> None:
    page.get_by_role("button", name=name, exact=True).click()


def record(base: str, *, confirm: Callable[[Page], None]) -> Demonstration:
    def person(page: Page) -> None:
        page.set_default_timeout(4000)
        page.locator("#q").click()
        page.keyboard.type(V1)
        page.locator("#s").click()
        page.get_by_text("B44 p1 a").wait_for()
        button(page, "到了，选表格")
        page.get_by_text("B44 p1 a").click()
        page.locator("#n").click()
        page.locator("#h").click()
        confirm(page)

    versions = {"version": V1}
    return demonstrate(
        base, name="d", inputs=versions, versions=["version"], headless=True, on_page=person
    )


def replay(demo: Demonstration, tmp_path: Path) -> RunResult:
    data = validate_flow_data(demo.flow)
    return run(data, {"version": V2}, None, tmp_path, timeout_ms=4000)


@pytest.mark.parametrize("differs", [True, False])
def test_a_recorded_query_works_for_the_next_order(
    site: Any, tmp_path: Path, differs: bool
) -> None:
    base, got = site(LISTING.replace("ORDER_NO", "10000 + Math.floor(Math.random() * 80000)"))

    def confirm(page: Page) -> None:
        page.get_by_text(re.compile("内容 op = list")).wait_for()
        page.get_by_label("只是查询 1").check()
        if differs:
            page.get_by_label(re.compile("每次都不同 内容 orderId")).check()
        button(page, "勾好了")
        page.get_by_text("【会放行的 POST 查询】").wait_for()
        button(page, "没有，保存")

    demo = record(base, confirm=confirm)
    assert not demo.writes and V1 not in json.dumps(demo.flow)
    assert demo.flow["steps"][-1]["loaded_by"]["answers"][-1]["post"] == 0
    got.clear()
    result = replay(demo, tmp_path)
    refused = [b for b in result.blocked_requests if b.method == "POST"]  # Chrome asks for more
    if differs:
        rows = [r["A"] for r in result.outputs["rows"]]
        assert rows == ["B45 p1 a", "B45 p1 b", "B45 p2 a", "B45 p2 b"], result.error
        assert len(got) == 2 and not refused
    else:
        assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE), result.outputs
        assert not got and refused


@pytest.mark.parametrize(
    ("how", "says"), [("nothing", "没有确认它只是查询"), ("changes", "改动操作")]
)
def test_what_is_not_confirmed_ends_the_recording(site: Any, how: str, says: str) -> None:
    base, _ = site(LISTING.replace("ORDER_NO", "1"))
    name = "勾好了" if how == "nothing" else "有改动操作，作废"
    with pytest.raises(DemonstrationError, match=says):
        record(base, confirm=lambda page: button(page, name))


def test_a_request_with_a_secret_ends_the_recording_without_naming_it(site: Any) -> None:
    base, _ = site(LISTING.replace("ORDER_NO", "1, apiKey: 'FAKE-secret-9'"))
    with pytest.raises(DemonstrationError, match="像是密钥") as caught:
        record(base, confirm=lambda _: None)
    assert "FAKE" not in str(caught.value)


SEARCH = """<!doctype html><meta charset="utf-8"><input id="q" aria-label="版本"><p id="o"></p>
<button id="s">查</button><script>
const ask = async () => {
  await fetch('/api/gw', {method: 'POST', body: JSON.stringify({op: 'search', v: q.value}),
    headers: {'Content-Type': 'application/json'}});
  o.innerHTML = `<a href="/order?v=${q.value}">${q.value}</a>`;
};
EVENT</script>"""
ORDER = """<!doctype html><meta charset="utf-8"><h1 id="h"></h1>
<table><thead><tr><th>A</th></tr></thead><tbody id="t"></tbody></table><script>
const v = new URLSearchParams(location.search).get('v'); h.textContent = '发版单 ' + v;
const ask = async () => {
  const got = await fetch('/api/gw', {method: 'POST', body: JSON.stringify({op: 'list', v}),
    headers: {'Content-Type': 'application/json'}});
  t.innerHTML = (await got.json()).map(r => `<tr><td>${r}</td></tr>`).join('');
};
ask(); setInterval(ask, 1500);</script>"""


def searches_and_lists(page: Page, ticked: Callable[[list[Any]], list[Any]]) -> None:
    page.set_default_timeout(4000)
    page.locator("#q").click()
    page.keyboard.type(V1, delay=20)
    page.locator("#s").click()
    page.get_by_role("link", name=V1, exact=True).click()
    page.get_by_text("B44 p1 a").wait_for()
    button(page, "到了，选表格")
    page.get_by_text("B44 p1 a").click()
    button(page, "只有一页")
    page.locator("#h").click()
    boxes = page.get_by_label(re.compile("只是查询"))
    boxes.nth(1).wait_for()
    for box in ticked(boxes.all()):
        box.check()
    button(page, "勾好了")
    button(page, "没有，保存")


@pytest.mark.parametrize("event", ["s.onclick = ask", "q.oninput = ask", "SLOW"])
def test_a_search_and_a_list_that_both_ask_with_post(site: Any, tmp_path: Path, event: str) -> None:
    """The search belongs to a document that is gone; the list asks again and again."""
    search = SEARCH.replace("EVENT", event)
    if event == "SLOW":
        search = SEARCH.replace("EVENT", "s.onclick = ask").replace("/api/gw", "/api/gw?slow")
    base, got = site({"/order": ORDER, "/": search})

    def person(page: Page) -> None:
        searches_and_lists(page, lambda boxes: boxes)

    demo = demonstrate(
        base,
        name="d",
        inputs={"version": V1},
        versions=["version"],
        headless=True,
        on_page=person,
    )
    assert V1 not in json.dumps(demo.flow)
    got.clear()
    result = replay(demo, tmp_path)
    assert [r["A"] for r in result.outputs.get("rows", [])] == ["B45 p1 a", "B45 p1 b"], (
        result.error
    )
    assert '"op":"search","v":"DEMO-APP_V01.1_B45"' in got[0]


@pytest.mark.parametrize("queries", [True, False])
def test_a_shared_worker_sends_nothing(site: Any, tmp_path: Path, queries: bool) -> None:
    script = "".join(f"try{{{SHARED % p}}}catch(e){{}};" for p in ("delete", "redir"))
    script = script.replace("const s", "var s")
    base, got = site(f"<!doctype html><p>x</p><script>{script}</script>")
    data: dict[str, Any] = flow() | {"sites": ["127.0.0.1"]}
    if queries:
        data["query_posts"] = [{"url": f"{base}/api/redir", "content_type": ""}]
    else:
        del data["query_posts"]
    data["steps"][0]["url"] = base
    data["steps"].append(
        {"id": "p", "intent": "x", "action": "wait_for"}
        | {"target": [{"strategy": "text", "value": "never"}]}
    )
    run(validate_flow_data(data), {"version": V1}, None, tmp_path, timeout_ms=1500)
    assert got == []  # what the guard saw would say nothing here


def test_a_recording_has_no_shared_workers_either(site: Any) -> None:
    base, _ = site("<!doctype html><p>x</p>")
    seen: list[Any] = []

    def person(page: Page) -> None:
        seen.append(page.evaluate("typeof SharedWorker"))
        button(page, "到了，选表格")
        page.close()

    with pytest.raises(DemonstrationError):
        demonstrate(base, name="d", inputs={}, headless=True, on_page=person)
    assert seen == ["undefined"]


def test_what_was_not_confirmed_is_told_though_the_address_is_the_same(site: Any) -> None:
    """The search of the page before is not ticked; the list, at the same address, is."""
    base, _ = site({"/order": ORDER, "/": SEARCH.replace("EVENT", "s.onclick = ask")})

    def person(page: Page) -> None:
        searches_and_lists(page, lambda boxes: boxes[1:])

    demo = demonstrate(
        base,
        name="d",
        inputs={"version": V1},
        versions=["version"],
        headless=True,
        on_page=person,
    )
    assert demo.writes == [f"POST {base}/api/gw"]


@pytest.mark.parametrize(
    "over",
    [
        "<a href='/cas/login?ticket=FAKE-TICKET' style='position:fixed;inset:0;z-index:9'>x</a>",
        "<iframe src='/cas/login?ticket=FAKE-TICKET'"
        " style='position:fixed;inset:0;width:100%;height:100%;z-index:9'></iframe>",
        "",
    ],
)
def test_an_error_about_a_click_shows_nothing_of_the_page(
    site: Any, tmp_path: Path, over: str
) -> None:
    """What lies over a link, or the link itself, may hold the ticket of a sign-in."""
    link = "<a id='l' href='/next?ticket=FAKE-TICKET'>go</a>"
    if not over:
        link = link.replace("<a ", "<a hidden ")
    base, _ = site(f"<!doctype html><p>x</p>{link}{over}")
    flow = {
        "name": "d",
        "version": 1,
        "level": "readonly",
        "sites": ["127.0.0.1"],
        "steps": [
            {"id": "o", "intent": "x", "action": "goto", "url": base},
            {"id": "c", "intent": "x", "action": "click"}
            | {"target": [{"strategy": "css", "value": "#l"}]},
        ],
    }
    result = run(validate_flow_data(flow), {}, None, tmp_path, timeout_ms=1500)
    assert result.status == "failed" and result.error
    assert "FAKE" not in result.error and "FAKE" not in str([s.error for s in result.steps])
