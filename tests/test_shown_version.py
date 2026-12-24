"""Whatever a replay clicked, rows of another version than the one asked for are never returned."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from playwright.sync_api import Page

from web_pilot.demonstrate import Demonstration, DemonstrationError, demonstrate
from web_pilot.engine import ReasonCode, RunResult, run
from web_pilot.flow import FlowValidationError, validate_flow_data
from web_pilot.shown_version import named_versions, written_as

V = "DEMO-APP_V01.1_B"
OLD, NEW, OTHER = V + "44", V + "45", V + "46"

SCRIPT = """<script>
const $ = id => document.getElementById(id);
const get = (u, f) => fetch(u).then(r => r.json()).then(f);
const show = rows => $('t').innerHTML = rows.map(r => '<tr><td>' + r.join('</td><td>') + '</td></tr>').join('');
</script>"""  # noqa: E501


def table(*versions: str, more: str = "") -> str:
    rows = "".join(f"<tr><td>{v}</td><td>m{i}</td></tr>" for i, v in enumerate(versions))
    head = "<thead><tr><th>版本</th><th>模块</th></tr></thead>"
    return f"<div id=g><table>{head}<tbody id=t>{rows}</tbody></table></div>{more}"


def click(css: str) -> Callable[[Page], None]:
    return lambda page: page.locator(css).first.click()


def nothing(_page: Page) -> None: ...


def try_it(
    tmp_path: Path,
    before: str,
    after: str = "",
    *,
    where: str = "h1",
    act: Callable[[Page], None] = nothing,
    paged: bool = False,
    path: str = f"/?v={OLD}",
    now: dict[str, str] | None = None,
    then: dict[str, str] | None = None,
    versions: tuple[str, ...] = ("version",),
    answer: Callable[[str, bool], Any] = lambda _path, _later: [["-", "m"]],
    asked_again: list[str] | None = None,
) -> tuple[Demonstration, RunResult]:
    """Record on the page ``before`` and replay on ``after``, one version later."""
    later = threading.Event()

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None: ...

        def do_GET(self) -> None:
            kind = "text/html; charset=utf-8"
            if self.path.startswith("/api"):
                kind = "application/json"
                body = json.dumps(answer(self.path, later.is_set()))
            else:
                body = SCRIPT + (after if later.is_set() else before)
            data = f"<!doctype html>{body}".encode() if "html" in kind else body.encode()
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def person(page: Page) -> None:
        def bar(title: str) -> None:
            page.get_by_role("button", name=title, exact=True).click()

        page.set_default_timeout(3000)
        act(page)
        page.wait_for_timeout(700)
        bar("到了，选表格")
        page.locator("#t td").nth(1).click()
        if paged:
            page.locator("#n").click()
        else:
            bar("只有一页")
        if not where:
            return bar("网页上没有写")
        page.locator(where).first.click()
        asking = page.get_by_text("回放时靠它核对没有读错单")
        while asking.is_visible():
            page.wait_for_timeout(50)
        if page.get_by_role("button", name="没有，保存").is_visible():
            bar("没有，保存")
        elif page.get_by_role("button", name="网页上没有写").is_visible():
            if asked_again is not None:
                asked_again.append(page.locator("div").last.inner_text())
            bar("网页上没有写")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        demo = demonstrate(
            f"http://127.0.0.1:{server.server_port}{path}",
            name="d",
            inputs=now or {"version": OLD},
            versions=versions,
            headless=True,
            on_page=person,
        )
        later.set()
        flow = validate_flow_data(demo.flow)
        result = run(flow, then or {"version": NEW}, None, tmp_path, timeout_ms=2500)
        return demo, result
    finally:
        server.shutdown()
        server.server_close()


def title(text: str, more: str = "") -> str:
    return f"<h1>发版单 {text}</h1>{table('-', '-')}{more}"


FINE = title(OLD)
FRAME = f"<iframe srcdoc='<p>{OTHER}</p>'></iframe>"
SHADOW = f"""<div id=s></div><script>
$('s').attachShadow({{mode: 'open'}}).innerHTML = '<p>{OTHER}</p>'</script>"""
PAGER = "<button id=n>下一页</button>"
SECOND = (
    "<script>$('n').onclick = () => { $('n').disabled = true; %s get('/api/2', show); }</script>"
)
BACK = "document.querySelector('h1').textContent = '发版单 %s';"


@pytest.mark.parametrize(
    "after",
    [
        title(OTHER),
        title(NEW + "-hotfix"),
        title(NEW + "_R2"),
        title(NEW + "0"),
        title(f"{OTHER}（基于 {NEW}）"),
        title(NEW, f"<div class=card><b>{OTHER}</b><button>查看</button></div>"),
        title(NEW, f"<a href='#'>{OTHER.lower()}</a>"),
        title(NEW, f"<a href='#'>{NEW}_patch.sql</a>"),
        title(NEW, f"<p>{V[:-1]}<em>B46</em></p>"),
        table("-", "-"),
        f"<h1 hidden>发版单 {NEW}</h1>{table('-')}",
        title(NEW.lower()),
        title(NEW[:-1] + "\u200b" + NEW[-1]),
        title(f"<b>{NEW}</b><i>-hotfix</i>"),
        title(NEW, FRAME),
        title(NEW, SHADOW),
        # What this page is about changes once more after the table was there.
        title(NEW, f"<script>setTimeout(() => {{ {BACK % OTHER} }}, 300)</script>"),
    ],
    ids=(
        "other order|hotfix|second round|longer number|based on it|card beside|other case beside|"
        "patch file|split by a highlight|no title|hidden title|lower case|zero width|attached|"
        "in a frame|in a shadow root|late change"
    ).split("|"),
)
def test_a_page_that_is_not_only_about_this_version_is_not_read(after: str, tmp_path: Path) -> None:
    result = try_it(tmp_path, FINE, after)[1]
    assert (result.status, result.reason) == ("failed", ReasonCode.INCOMPLETE), result.outputs
    assert not result.outputs.get("rows") and V not in result.error


def test_a_place_that_is_there_twice_is_not_used(tmp_path: Path) -> None:
    before = f"<p id=v>{OLD}</p>{table('-', '-')}"
    after = f"<p id=v>{NEW}</p><p id=v>{NEW}</p>{table('-', '-')}"
    result = try_it(tmp_path, before, after, where="#v")[1]
    assert result.reason == ReasonCode.INCOMPLETE and "2 times" in result.error


@pytest.mark.parametrize(
    "after",
    [
        title(NEW),
        title(NEW, f"<ul><li>{NEW}.zip</li><li>{NEW}.tar.gz</li><li>见 {NEW}.</li></ul>"),
        title(f"{V}<em>45</em>"),
        # The title comes late, and is empty or another one's until then.
        title("", f"<script>setTimeout(() => {{ {BACK % NEW} }}, 1200)</script>"),
        title(OTHER, f"<script>setTimeout(() => {{ {BACK % NEW} }}, 1200)</script>"),
    ],
    ids=["same page", "files", "highlighted", "late title", "old title first"],
)
def test_the_page_of_this_version_is_read(after: str, tmp_path: Path) -> None:
    demo, result = try_it(tmp_path, FINE, after)
    assert result.status == "passed", result.error
    assert [r["模块"] for r in result.outputs["rows"]] == ["m0", "m1"]
    assert demo.version_from == result.version_from == "page"  # a person compares the rows
    assert demo.flow["steps"][-1]["shows"]["text"] == "发版单 {input.version}"


@pytest.mark.parametrize("second", [NEW, OTHER])
def test_the_version_is_checked_on_every_page(second: str, tmp_path: Path) -> None:
    """The title changes with the second page, and back when it has been read."""
    turn = (BACK % second) + "setTimeout(() => { %s }, 2600);" % (BACK % NEW)
    end = "<p>共 3 条</p>" + PAGER
    result = try_it(
        tmp_path, title(OLD, end + SECOND % ""), title(NEW, end + SECOND % turn), paged=True
    )[1]
    assert (result.status == "passed") == (second == NEW), (result.error, result.outputs)


@pytest.mark.parametrize(
    ("rows", "second", "good"),
    [
        ((NEW, NEW), NEW, True),
        ((OTHER, OTHER), OTHER, False),
        ((NEW, OTHER), NEW, False),
        ((NEW, NEW), OTHER, False),
        ((NEW, NEW + "-hotfix"), NEW, False),
    ],
)
def test_every_row_has_to_be_of_the_version(
    rows: tuple[str, ...], second: str, good: bool, tmp_path: Path
) -> None:
    more = "<p>共 3 条</p>" + PAGER + SECOND % ""
    demo, result = try_it(
        tmp_path,
        table(OLD, OLD, more=more),
        table(*rows, more=more),
        where="#t td",
        paged=True,
        answer=lambda _path, later: [[second if later else OLD, "m9"]],
    )
    assert demo.flow["steps"][-1]["shows"] == {"input": "version", "column": "版本", "also": []}
    assert (result.status == "passed") == good, (result.error, result.outputs)
    assert result.reason == (ReasonCode.OK if good else ReasonCode.INCOMPLETE)
    assert not good or result.version_from == "column"


CARDS = """<div id=o></div><script>get('/api/orders', orders => $('o').innerHTML = orders.map(v =>
  `<div class=card><span>${v}</span><button onclick="get('/api/order?v=${v}', d => {
     $('o').innerHTML = '<h1>发版单 ' + d[0][0] + '</h1>'; show([['-', d[0][0]]]) })">查看</button></div>`
).join(''))</script>"""  # noqa: E501


@pytest.mark.parametrize(
    ("later", "good"), [([NEW], True), ([OTHER], False), ([OTHER, NEW], False)]
)
def test_a_button_beside_the_version_opens_the_right_order_or_none(
    later: list[str], good: bool, tmp_path: Path
) -> None:
    def answer(path: str, replaying: bool) -> Any:
        asked = parse_qs(urlsplit(path).query).get("v")
        return [asked] if asked else later if replaying else [OLD]

    page = table("-", "-", more=CARDS)
    result = try_it(tmp_path, page, page, act=click("#o button"), answer=answer)[1]
    assert (result.status == "passed") == good, (result.error, result.outputs)
    assert result.outputs.get("rows", []) == ([{"版本": "-", "模块": NEW}] if good else [])


def search(shown: str) -> str:
    """The page repeats what was typed at once; the answer is slower."""
    return (
        table("-", "-")
        + f"""<input id=q><button id=b>查</button><p id=e></p><script>
$('b').onclick = () => {{ $('e').textContent = '搜索：' + $('q').value;
  get('/api/slow', () => {{ show([['-', 'm']]); {shown} }}); }};</script>"""
    )


def type_it(page: Page) -> None:
    page.locator("#q").click()
    page.keyboard.type(OLD)
    page.locator("#b").click()
    page.wait_for_timeout(500)


def slowly(_path: str, _later: bool) -> Any:
    time.sleep(0.3)
    return []


LEFT = f"<ul><li>{OLD}</li></ul>"


@pytest.mark.parametrize(
    ("page", "where", "act", "why"),
    [
        (FINE, "", nothing, "没有写这张单的版本号"),
        (title(OLD, f"<div>{OTHER}</div>"), "h1", nothing, f"还写着别的版本号：{OTHER}"),
        (title(OLD, FRAME), "h1", nothing, "还写着别的版本号"),
        (title(OLD, "<iframe sandbox srcdoc=x></iframe>"), "h1", nothing, "嵌着别的网站"),
        (LEFT + table("-"), "li", nothing, "别的列表里的不算"),
        (table("-", more=f"<select><option>{OLD}</select>"), "select", nothing, "没有单独写着"),
        (table(OLD, OTHER), "#t td", nothing, "不是每一行"),
        (title(OLD + " 2026-12-24"), "h1", nothing, "还有别的数字"),
        (title(OLD + "-hotfix"), "h1", nothing, "不完全一样"),
        (search(""), "#e", type_it, "照抄你填的内容"),
    ],
    ids=(
        "no place|other beside|other in a frame|closed frame|in a list|only a choice|mixed column|"
        "other number|hotfix|echo"
    ).split("|"),
)
def test_a_page_that_does_not_tell_the_version_is_not_recorded(
    page: str, where: str, act: Callable[[Page], None], why: str, tmp_path: Path
) -> None:
    said: list[str] = []
    with pytest.raises(DemonstrationError) as caught:
        try_it(tmp_path, page, where=where, act=act, answer=slowly, asked_again=said)
    assert why in str(caught.value) + "".join(said)


def test_a_title_that_came_with_the_answer_is_no_echo(tmp_path: Path) -> None:
    page = search("$('b').insertAdjacentHTML('afterend', '<h1>' + $('q').value + '</h1>');")
    demo, result = try_it(tmp_path, page, page, act=type_it, answer=slowly)
    assert demo.flow["steps"][-1]["shows"]["text"] == "{input.version}"
    assert result.status == "passed", result.error


def test_the_way_must_use_the_version(tmp_path: Path) -> None:
    now = {"version": OLD, "system": "DEMO-SYSTEM"}
    with pytest.raises(DemonstrationError, match="没有用到这张单的版本号"):
        try_it(tmp_path, FINE, path="/?s=DEMO-SYSTEM", now=now)


def test_the_caller_has_to_say_which_inputs_are_versions(tmp_path: Path) -> None:
    now = {"version": OLD, "system": "DEMO-SYSTEM"}
    with pytest.raises(ValueError, match="versions"):
        try_it(tmp_path, FINE, now=now, versions=())
    with pytest.raises(DemonstrationError, match="一样"):
        try_it(tmp_path, FINE, now={"a": OLD, "b": OLD}, versions=("a", "b"))
    with pytest.raises(DemonstrationError, match="太短"):
        try_it(tmp_path, FINE, now={"a": "B44"}, versions=("a",))


def test_each_part_of_an_order_is_told_by_its_own_version(tmp_path: Path) -> None:
    def page(n: int, first: str) -> str:
        return title(f"{V}{n}{first}", f"<p>包含 {V}{n}Y、{V}{n}O</p>")

    def parts(n: int) -> dict[str, str]:
        return {"version": f"{V}{n}", "version_y": f"{V}{n}Y", "version_o": f"{V}{n}O"}

    def both(after: str) -> tuple[Demonstration, RunResult]:
        names = ("version", "version_y", "version_o")
        path = f"/?v={V}44Y"
        return try_it(
            tmp_path, page(44, "Y"), after, path=path, now=parts(44), then=parts(45), versions=names
        )

    demo, result = both(page(45, "Y"))
    shows = demo.flow["steps"][-1]["shows"]
    assert (shows["input"], shows["also"]) == ("version_y", ["version_o"])
    assert sorted(demo.flow["inputs"]) == ["version_o", "version_y"]
    assert result.status == "passed", result.error
    assert both(page(45, "O"))[1].reason == ReasonCode.INCOMPLETE


def test_which_words_are_versions() -> None:
    lines = [
        f"见{NEW}.zip",
        f"pkg-{OTHER}",
        "v2.3.1 2026-12-24 DEMO-APP",
        f"{NEW}{OTHER}",
        NEW + ".",
        f"1{V}47",  # the number of the row, and what is beside it
    ]
    found, others = named_versions(lines, {"version": NEW, "batch": "b1"})
    assert found == {"version"} and others == [OTHER, NEW + OTHER, V + "47"]
    assert written_as(f"单 {NEW}Y", {"a": NEW, "y": NEW + "Y"}) == ("y", "单 {input.y}")
    assert written_as(f"{NEW} {NEW}", {"a": NEW}) is None


@pytest.mark.parametrize(
    "shows",
    [
        {"input": "other", "column": "A"},
        {"input": "version", "at": "h1"},
        {"input": "version", "at": "h1", "text": "发版单"},
        {"input": "version", "at": "h1", "text": "{input.version}", "column": "A"},
    ],
)
def test_a_flow_file_with_a_useless_check_is_refused(shows: dict[str, str]) -> None:
    read = {"id": "r", "intent": "r", "action": "read_table", "shows": shows}
    flow = {"name": "d", "version": 1, "level": "readonly", "sites": ["127.0.0.1"]}
    with pytest.raises(FlowValidationError):
        validate_flow_data(flow | {"inputs": {"version": "v"}, "steps": [read]})
