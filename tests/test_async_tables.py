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
    class Page(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            code, body = 200, (shell % (rows, script)).encode()
            if parts.path == "/data":
                time.sleep(float(query.get("d", ["0.1"])[0]))
                code = 500 if "f" in query else 200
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
        # A failure is forgiven once the same address answers.
        (OLD, "fetch('/data?p=0&f=1').finally(() => load(0))"),
    ],
)
def test_slow_or_late_pages_are_read_in_full(rows: str, script: str, tmp_path: Path) -> None:
    result = run_page(tmp_path, rows, script, [READ])
    assert result.status == "passed", result.error
    assert [r["模块"] for r in result.outputs["rows"]] == ["p0a", "p0b", "p1a", "p1b", "p2a", "p2b"]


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
