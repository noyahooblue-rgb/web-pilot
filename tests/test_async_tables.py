"""Lists that a page's script loads and pages through: every row once, or a clear failure."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from web_pilot.engine import ReasonCode, RunResult, run
from web_pilot.flow import validate_flow_data

PAGES = [["DEMO-A", "DEMO-B"], ["DEMO-C", "DEMO-D"], ["DEMO-E"]]

#: The way common component libraries draw a table: one <table> for the header, one for the rows.
PAGE = """<!doctype html><meta charset="utf-8"><title>DEMO</title>
<div id="grid">
<table><thead><tr><th>模块</th><th>提交号</th><th class="gutter"></th></tr></thead></table>
<table><tbody></tbody></table></div>
<ul><li id="li"><button id="next">下一页</button></li></ul>
<script>
const opt = Object.fromEntries(new URLSearchParams(location.search));
let page = 0;
async function load(n) {
  const r = await fetch('/rows?page=' + n + '&fail=' + (opt.fail || ''));
  if (!r.ok) return;
  const d = await r.json();
  page = n;
  document.querySelector('tbody').innerHTML =
    d.rows.map(m => `<tr><td>${m}</td><td>c-${m}</td></tr>`).join('');
  if (opt.end !== 'noop') {
    const last = n === d.pages - 1;
    if (opt.end === 'class')
      document.getElementById('li').className = last ? 'x-pagination-disabled' : '';
    else document.getElementById('next').disabled = last;
  }
  window.pages = d.pages;
}
document.getElementById('next').onclick = () => { if (page + 1 < window.pages) load(page + 1); };
setTimeout(() => load(0), 200);
</script>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_: Any) -> None: ...

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        code, body, kind = 200, PAGE.encode(), "text/html; charset=utf-8"
        if parts.path == "/rows":
            time.sleep(0.6)
            n = int(query["page"][0])
            code = 500 if query.get("fail") == [str(n)] else 200
            body = json.dumps({"rows": PAGES[n], "pages": len(PAGES)}).encode()
            kind = "application/json"
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    server.server_close()


def read(url: str, tmp_path: Path, max_pages: int = 10, timeout_ms: int = 4000) -> RunResult:
    flow = validate_flow_data(
        {
            "name": "demo-async",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "outputs": {"rows": "{steps.rows.out}"},
            "steps": [
                {"id": "open", "intent": "打开列表", "action": "goto", "url": url},
                {
                    "id": "rows",
                    "intent": "读全部页",
                    "action": "read_table",
                    "target": [{"strategy": "css", "value": "#grid"}],
                    "next": [{"strategy": "role", "role": "button", "name": "下一页"}],
                    "max_pages": max_pages,
                },
            ],
        }
    )
    return run(flow, {}, None, tmp_path, timeout_ms=timeout_ms)


@pytest.mark.parametrize("end", ["disabled", "class", "noop"])
def test_every_page_is_read_once(site: str, tmp_path: Path, end: str) -> None:
    result = read(f"{site}?end={end}", tmp_path)
    assert result.status == "passed", result.error
    assert result.outputs["rows"] == [
        {"模块": m, "提交号": f"c-{m}"} for page in PAGES for m in page
    ]


SHELL = """<!doctype html><meta charset="utf-8"><p id="note">x</p><div id="w"><div id="g">
<table><thead><tr><th>模块</th><th>号</th></tr></thead><tbody id="t">%s</tbody></table></div></div>
<button id="n" class="next">下一页</button><button id="q">查询</button><button id="e">展开</button>
<script>
const $ = id => document.getElementById(id);
const show = a => $('t').innerHTML = a.map(m => `<tr><td>${m}</td><td>c</td></tr>`).join('');
let p = 0;
async function load(n, more = '') {
  const r = await fetch('/data?p=' + n + more);
  if (!r.ok) throw 0;
  show(await r.json()); p = n; $('n').disabled = n === 2;
}
$('n').onclick = () => load(p + 1);
%s
</script>"""
OLD = "<tr><td>OLD</td><td>c</td></tr>"


def step(name: str, action: str, css: str, **more: Any) -> dict[str, Any]:
    target = [{"strategy": "css", "value": css}]
    return {"id": name, "intent": name, "action": action, "target": target} | more


READ = step("rows", "read_table", "#g", next=[{"strategy": "css", "value": ".next"}], max_pages=9)
QUERY = [step("q", "click", "#q"), step("e", "click", "#e")]


def run_page(
    tmp_path: Path, rows: str, script: str, steps: list[dict[str, Any]], shell: str = SHELL
) -> RunResult:
    asked: list[str] = []

    class Page(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            code, body = 200, (shell % (rows, script)).encode()
            if parts.path == "/data":
                time.sleep(float(query.get("d", ["0.1"])[0]))
                asked.append(self.path)
                again = asked.count(self.path) > 1
                code = 500 if "f" in query or ("once" in query and not again) else 200
                body = json.dumps([f"p{query['p'][0]}{x}" for x in "ab"]).encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass  # the browser is gone already

    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        flow = {
            "name": "demo",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "outputs": {"rows": "{steps.rows.out}"},
            "steps": [{"id": "open", "intent": "x", "action": "goto", "url": url}, *steps],
        }
        return run(validate_flow_data(flow), {}, None, tmp_path, timeout_ms=2500)
    finally:
        server.shutdown()
        server.server_close()


CLEAR = "$('n').onclick = () => { $('t').innerHTML = ''; $('n').disabled = true; %s }; load(0);"
CASES: dict[str, tuple[str, str, list[dict[str, Any]]]] = {
    "the first load is slower than the time limit": ("", "load(0, '&d=4')", [READ]),
    "old rows while a slow load runs": (OLD, "load(0, '&d=4')", [READ]),
    "the next page is slower than the time limit": ("", CLEAR % "load(1, '&d=4')", [READ]),
    "the next page clears the table and fails": ("", CLEAR % "load(1, '&f=1')", [READ]),
    "a failed query, then another click": (
        OLD,
        "$('n').disabled = true; $('e').hidden = true; $('q').onclick = () =>"
        " { fetch('/data?p=0&f=1'); setTimeout(() => { $('e').hidden = false; }, 700); };",
        [QUERY[0], step("shown", "wait_for", "#e"), QUERY[1], READ],
    ),
    "a blocked query, then another click": (
        OLD,
        "$('q').onclick = () => fetch('/data', {method: 'POST'}); $('n').disabled = true;",
        [*QUERY, READ],
    ),
    "the table is replaced by an error": (
        OLD,
        "$('n').disabled = true;"
        " fetch('/data?p=0&d=1').then(() => { $('w').innerHTML = '加载失败'; })",
        [READ],
    ),
    "two buttons for the next page": (
        "",
        "document.body.append($('n').cloneNode(true)); load(0)",
        [READ],
    ),
    "a retry after too many pages": ("", "load(0)", [READ | {"max_pages": 2, "retries": 1}]),
    "no rows at all": ("", "$('n').disabled = true", [READ]),
    "the page says that there are more rows": (
        OLD,
        "$('n').disabled = true; $('note').textContent = '共 1,000 条'",
        [READ],
    ),
    "two columns of the same name": (
        OLD,
        "$('n').disabled = true; document.querySelectorAll('th')[1].textContent = '模块'",
        [READ],
    ),
}


@pytest.mark.parametrize("name", CASES)
def test_what_may_be_incomplete_is_never_a_success(name: str, tmp_path: Path) -> None:
    result = run_page(tmp_path, *CASES[name])
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE), result.outputs


@pytest.mark.parametrize(
    ("rows", "script"),
    [
        ("", "load(0)"),
        ("", "setTimeout(() => load(0), 900)"),
        ("", "$('n').onclick = () => setTimeout(() => load(p + 1), 800); load(0)"),
        ("", "$('note').textContent = '共 6 条'; load(0)"),
        # A failure is forgiven once the same request is answered.
        (OLD, "load(0, '&once=1').catch(() => load(0, '&once=1'))"),
    ],
)
def test_slow_or_late_pages_are_read_in_full(rows: str, script: str, tmp_path: Path) -> None:
    result = run_page(tmp_path, rows, script, [READ])
    assert result.status == "passed", result.error
    assert [r["模块"] for r in result.outputs["rows"]] == ["p0a", "p0b", "p1a", "p1b", "p2a", "p2b"]


NEW = "show(['NEW'])"
ASK = f"fetch('/gw?op=list&v=V2').then(r => {{ if (r.ok) {NEW}; }})"

#: What the page does on 查询 and on 展开, how the server answers op=list, and what is read.
PROOFS: dict[str, tuple[str, str, str, list[str] | None]] = {
    "the query answers": (ASK, "", "ok", ["NEW"]),
    "the query answers late": (f"setTimeout(() => {ASK}, 900)", "", "ok", ["NEW"]),
    "a counter fails, which says nothing about the list": (
        f"fetch('/count'); {ASK}",
        "",
        "ok",
        ["NEW"],
    ),
    "the query never goes out": ("", "", "ok", None),
    "another operation of the same gateway answers": (ASK, "fetch('/gw?op=dict')", "500", None),
    "the query for another version answers": (ASK.replace("V2", "V1"), "", "ok", None),
    "a download follows a failed query": (ASK, "location.href = '/export'", "500", None),
    "a download follows a query under way": (ASK, "location.href = '/export'", "slow", ["NEW"]),
    "the page gives the query up": (
        ASK.replace("V2'", "V2', {signal: AbortSignal.timeout(300)}"),
        "",
        "slow",
        None,
    ),
    "the session has ended": (ASK, "", "login", None),
    "the gateway answers with a page": (ASK, "", "html", None),
    "a write is blocked, which may be the query": (
        f"{ASK}; fetch('/gw?op=x', {{method: 'POST'}})",
        "",
        "ok",
        None,
    ),
    "the last query fails after a good one": (f"{ASK}.then(() => {ASK})", "", "ok once", None),
}


@pytest.mark.parametrize("name", PROOFS)
def test_the_table_is_read_only_after_its_query_answered(name: str, tmp_path: Path) -> None:
    query, more, server_says, wanted = PROOFS[name]
    script = f"""$('n').disabled = true;
      $('q').onclick = () => {{ {query} }}; $('e').onclick = () => {{ {more} }};"""
    asked: list[str] = []

    class Page(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            code, kind, body = 200, "application/json", "{}"
            head: dict[str, str] = {}
            if self.path == "/":
                kind, body = "text/html; charset=utf-8", SHELL % (OLD, script)
            elif self.path == "/export":
                kind, head = "text/csv", {"Content-Disposition": "attachment; filename=a.csv"}
            elif self.path == "/count":
                code = 500
            elif self.path == "/login":
                kind = "text/html"
            elif "op=list" in self.path:
                asked.append(self.path)
                if server_says == "slow":
                    time.sleep(1.5)
                elif server_says == "login":
                    code, head = 302, {"Location": "/login"}
                elif server_says == "html":
                    kind = "text/html"
                elif server_says == "500" or (server_says == "ok once" and len(asked) > 1):
                    code = 500
            self.send_response(code)
            for key, value in {"Content-Type": kind, **head}.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            try:
                self.wfile.write(body.encode())
            except OSError:
                pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        good = {
            "after": "q",
            "url": f"{base}/gw",
            "query": [["op", "list"], ["v", "{input.version}"]],
        }
        proof = {"answers": [good | {"type": "application/json"}]}
        flow = {
            "name": "demo",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"version": "x"},
            "outputs": {"rows": "{steps.rows.out}"},
            "steps": [
                {"id": "open", "intent": "x", "action": "goto", "url": base + "/"},
                step("q", "click", "#q"),
                step("e", "click", "#e"),
                step("rows", "read_table", "#g", loaded_by=proof),
            ],
        }
        result = run(validate_flow_data(flow), {"version": "V2"}, None, tmp_path, timeout_ms=3000)
    finally:
        server.shutdown()
        server.server_close()
    if wanted is None:
        assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE), result.outputs
        assert "V2" not in result.error and "V1" not in result.error  # no query strings
    else:
        assert result.status == "passed", result.error
        assert [r["模块"] for r in result.outputs["rows"]] == wanted


NO_PROOF: dict[str, Any] = {"loaded_by": {"answers": []}}


@pytest.mark.parametrize(
    ("note", "status"), [("共 2 条", "passed"), ("共 4 条", "failed"), ("", "failed")]
)
def test_a_pager_that_does_nothing_needs_a_total(note: str, status: str, tmp_path: Path) -> None:
    script = f"$('note').textContent = '{note}'; $('n').onclick = null; load(0)"
    result = run_page(tmp_path, "", script, [READ | NO_PROOF])
    assert result.status == status, (result.error, result.outputs)


TICK = "setInterval(() => { document.querySelector('td + td').textContent += '.'; }, 400);"


def test_a_row_that_changes_by_itself_is_not_the_next_page(tmp_path: Path) -> None:
    """The pager asks a second after the click; until then only a state in the table changes."""
    script = f"{TICK} $('n').onclick = () => setTimeout(() => load(p + 1), 1000); load(0)"
    result = run_page(tmp_path, "", script, [READ | NO_PROOF])
    assert result.status == "passed", result.error
    assert [r["模块"] for r in result.outputs["rows"]] == ["p0a", "p0b", "p1a", "p1b", "p2a", "p2b"]
    # The same at the end of a pager that stays enabled: nothing tells whether that is a page.
    script = f"{TICK} $('n').onclick = null; load(0)"
    result = run_page(tmp_path, "", script, [READ | NO_PROOF])
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE)


def test_a_placeholder_is_not_a_row(tmp_path: Path) -> None:
    row = "<tr><td colspan='2'>暂无数据</td></tr>"
    result = run_page(tmp_path, row, "$('n').disabled = true", [READ | NO_PROOF])
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE)


def test_a_page_that_does_not_load_is_not_taken_for_the_end(site: str, tmp_path: Path) -> None:
    result = read(f"{site}?fail=1", tmp_path)
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE)
    assert "2" in (result.error or "")


def test_more_pages_than_allowed_is_a_failure(site: str, tmp_path: Path) -> None:
    result = read(site, tmp_path, max_pages=2)
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE)


def test_a_list_that_never_loads_is_not_an_empty_list(site: str, tmp_path: Path) -> None:
    result = read(f"{site}?fail=0", tmp_path, timeout_ms=1500)
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE)
