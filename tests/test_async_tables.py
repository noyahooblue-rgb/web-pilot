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
