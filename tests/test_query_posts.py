"""POST from a readonly flow: only a request a person confirmed, in all its parts."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

import pytest

from web_pilot.engine import run
from web_pilot.flow import FlowValidationError, validate_flow_data
from web_pilot.net_guard import LoginPolicy
from web_pilot.query_post import ShapeError, from_data, shape_of

LIST = "http://demo.example.com:8080/api/orders/list"
JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
V1, V2 = "DEMO-APP_V01.1_B44", "DEMO-APP_V01.1_B45"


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


def test_a_confirmed_request_is_kept() -> None:
    entry = {"url": LIST, "query": [["v", "{input.version}"]], "json": {"page": "{number}"}}
    assert [q.as_data() for q in validate_flow_data(flow(entry)).query_posts] == [entry]


@pytest.mark.parametrize(
    "entry",
    [
        LIST,
        {"url": "http://demo.example.com:8080/api/orders/delete"},
        {"url": "http://demo.example.com:8080/api/%64elete"},
        {"url": "http://demo.example.com:8080/api/../admin"},
        {"url": "http://demo.example.com:8080/api/list?do=1"},
        {"url": "http://user:pw@demo.example.com:8080/api/list"},
        {"url": "http://other.example.com/api/list"},
        {"url": "/api/list"},
        {"url": "http://demo.example.com:8080/a b"},
        {"url": LIST, "query": [["action", "delete"]]},
        {"url": LIST, "form": [["_method", "PUT"]]},
        {"url": LIST, "form": [], "json": {}},
        {"url": LIST, "json": {"v": "{input.other}"}},
        {"url": LIST, "json": {"query": "mutation { x }"}},
        {"url": LIST, "json": {"method": "order.deleteOrder"}},
        {"url": LIST, "json": {"op": "delete_order"}},
        {"url": LIST, "json": {"op": "删除"}},
        {"url": LIST, "json": [{"op": "cancel"}]},
        {"url": LIST, "json": {"deleteOrder": {}}},
    ],
)
def test_an_unsafe_entry_is_refused(entry: Any) -> None:
    with pytest.raises(FlowValidationError):
        validate_flow_data(flow(entry))


def test_a_write_flow_has_no_confirmed_queries() -> None:
    with pytest.raises(FlowValidationError, match="readonly"):
        validate_flow_data(flow({"url": LIST}, level="write"))


RECORDED = {
    "method": "order.list",
    "version": V1,
    "text": f"like {V1}",
    "orderId": 8831,
    "actionId": "A1",
    "pageNum": 1,
    "status": [1, 2],
    "orderBy": "updateTime",
    "state": "已提交",
    "csrfToken": "FAKE-secret-1",
    "all": True,
}


def test_what_a_recording_keeps() -> None:
    body = json.dumps(RECORDED).encode()
    shape = shape_of(f"{LIST}?v={V1}&_t=17000", JSON, body, {"version": V1})
    assert shape.as_data() == {
        "url": LIST,
        "query": [["v", "{input.version}"], ["_t", "{number}"]],
        "json": RECORDED
        | {"version": "{input.version}", "text": "like {input.version}", "orderId": "{id}"}
        | {"pageNum": "{number}", "csrfToken": "{hidden}"},
    }
    assert "FAKE-secret-1" not in shape.text() and shape.changing() is None


@pytest.mark.parametrize(
    ("kind", "body"),
    [
        (JSON, b'{"op":"list","op":"delete"}'),
        (JSON, b"{"),
        (JSON, b'{"a":NaN}'),
        (JSON, b"\xff"),
        ("multipart/form-data; boundary=x", b"--x\r\n\r\n--x--"),
        (JSON, b'{"a":"{id}"}'),
    ],
)
def test_a_body_that_cannot_be_described_is_not_confirmable(kind: str, body: bytes) -> None:
    with pytest.raises(ShapeError):
        shape_of(LIST, kind, body, {})


def request(**change: Any) -> SimpleNamespace:
    """The next order: another version, order, page and token."""
    now = RECORDED | {"version": V2, "text": f"like {V2}", "orderId": 9, "pageNum": 3}
    now |= {"csrfToken": "FAKE-secret-2"} | change.pop("fields", {})
    data = {
        "method": "POST",
        "url": f"{LIST}?v={V2}&_t=18000",
        "headers": {"content-type": JSON},
        "post_data_buffer": json.dumps(now).encode(),
    }
    return SimpleNamespace(**(data | change))


@pytest.mark.parametrize(
    ("change", "passes"),
    [
        ({}, True),
        ({"url": f"{LIST}?v={V2}&_t=18000&action=x"}, False),
        ({"url": LIST}, False),
        ({"url": f"{LIST}?v={V1}&_t=18000"}, False),
        ({"url": f"{LIST}/1?v={V2}&_t=1"}, False),
        ({"url": f"{LIST}?v={V2}&_t=1".replace(":8080", "")}, False),
        ({"method": "PUT"}, False),
        ({"headers": {"content-type": JSON, "x-http-method-override": "DELETE"}}, False),
        ({"headers": {"content-type": JSON, "X-HTTP-Method": "DELETE"}}, False),
        ({"headers": {"content-type": JSON, "x-method-override": "DELETE"}}, False),
        ({"headers": {"content-type": FORM}}, False),
        ({"headers": {"content-length": "9"}, "post_data_buffer": None}, False),
        ({"post_data_buffer": b"{}"}, False),
        ({"fields": {"method": "order.close"}}, False),
        ({"fields": {"actionId": "A2"}}, False),
        ({"fields": {"version": V1}}, False),
        ({"fields": {"more": 1}}, False),
        ({"fields": {"orderId": "close"}}, False),
        ({"fields": {"pageNum": "x"}}, False),
        ({"fields": {"all": 1}}, False),
        ({"fields": {"status": [1, 2, 3]}}, False),
    ],
)
def test_only_the_same_request_goes_out(change: dict[str, Any], passes: bool) -> None:
    body = json.dumps(RECORDED).encode()
    entry = shape_of(f"{LIST}?v={V1}&_t=17000", JSON, body, {"version": V1})
    policy = LoginPolicy()
    allowed = policy.allows_query(request(**change), (entry,), {"version": V2})
    assert allowed is passes and len(policy.allowed) == passes


def test_an_input_cannot_smuggle_in_another_field() -> None:
    entry = from_data({"url": LIST, "form": [["v", "{input.version}"]]})
    evil = "x&op=close"
    for body, passes in ((f"v={evil}", False), (f"v={quote(evil)}", True)):
        seen = request(headers={"content-type": FORM}, post_data_buffer=body.encode(), url=LIST)
        assert LoginPolicy().allows_query(seen, (entry,), {"version": evil}) is passes


# ---- in a browser: what the server really gets ---------------------------------------------------


@pytest.fixture
def gateway() -> Iterator[Callable[[str], tuple[str, list[str]]]]:
    servers = []

    def start(script: str) -> tuple[str, list[str]]:
        got: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None: ...

            def do_GET(self) -> None:
                self.answer(
                    200,
                    f'<!doctype html><button onclick="go()">Q</button><p>x</p>'
                    f"<script>async function go(){{{script}}}</script>",
                )

            def do_POST(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                got.append(f"{self.path} {self.rfile.read(size).decode()}")
                self.answer(307 if self.path == "/api/redir" else 200, "{}")

            def answer(self, code: int, body: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "text/html" if body[0] == "<" else JSON)
                self.send_header("Content-Length", str(len(body)))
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


def post(url: str, body: str = '{"op":"list"}', headers: str = "{}") -> str:
    return f"await fetch('{url}',{{method:'POST',headers:{headers},body:{json.dumps(body)}}})"


@pytest.mark.parametrize(
    ("script", "arrives"),
    [
        (post("/api/gw"), ['/api/gw {"op":"list"}']),
        (post("/api/gw?action=delete&id=1"), []),
        (post("/api/gw", '{"op":"\\u0064elete"}'), []),
        (post("/api/gw", '{"op":"order.deleteOrder"}'), []),
        (post("/api/gw", headers="{'X-HTTP-Method':'DELETE'}"), []),
        (post("/api/redir"), ['/api/redir {"op":"list"}']),  # and never /api/delete
        (
            "const f=document.createElement('iframe');f.src='/f';document.body.append(f);"
            "await new Promise(r=>f.onload=r);await f.contentWindow.go()",
            [],
        ),
    ],
)
def test_what_reaches_the_server(
    gateway: Any, tmp_path: Path, script: str, arrives: list[str]
) -> None:
    if "iframe" in script:
        script = f"if(window!==top){{{post('/api/gw')}}}else{{{script}}}"
    base, got = gateway(script)
    data = flow(*({"url": base + p, "json": {"op": "list"}} for p in ("/api/gw", "/api/redir")))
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
    assert bool(refused) is (arrives != ['/api/gw {"op":"list"}']), refused
    if "redir" in script:
        assert refused == ["a confirmed query was redirected"]
