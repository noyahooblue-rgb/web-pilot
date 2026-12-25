"""The workbench and the bar of the recorder, measured in a real browser.

The rules are in ReleasePilot's docs/design-system.md. Each check stands for something that went
wrong on the pages of VersionRelay before.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient
from playwright.sync_api import Browser, Page, Route, sync_playwright

from web_pilot.demonstrate_js import _WATCH_JS
from web_pilot.workbench import create_workbench_app

HOST = "http://workbench.test"
LONG = "demo-a-flow-with-a-very-long-name-that-does-not-fit-on-one-line-" * 2
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
    "0000000c49444154789c63a8a95a0f00029b0174c8c9f9e90000000049454e44ae426082"
)

MEASURE = """() => {
  const bad = [], css = (e) => getComputedStyle(e);
  const name = (e) => e.tagName + "." + e.className + " " + e.textContent.trim().slice(0, 30);
  for (const e of document.querySelectorAll("body *")) {
    const c = css(e);
    if (c.backdropFilter !== "none") bad.push("a blurred background: " + name(e));
    if (/inset|outset/.test(c.borderTopStyle) && parseFloat(c.borderTopWidth))
      bad.push("a box of the browser: " + name(e));
    if (e.scrollWidth > e.clientWidth + 1 && c.textOverflow === "ellipsis")
      bad.push("a name cut off: " + name(e));
    const box = e.getBoundingClientRect();
    if (box.width && (box.right > innerWidth + 1 || box.left < -13))
      bad.push("outside the window: " + name(e));
  }
  if (document.documentElement.scrollWidth > innerWidth) bad.push("wider than the window");
  if (document.querySelectorAll("h1").length !== 1) bad.push("not one main heading");
  const lefts = new Set([...document.querySelectorAll(".section-head h2")]
    .map((h) => h.getBoundingClientRect().left));
  if (lefts.size > 1) bad.push("sections that do not start on one line");
  return bad;
}"""


def flow(name: str, level: str = "readonly") -> str:
    step = {"id": "open", "intent": "打开", "action": "goto", "url": "https://demo.example.com/"}
    data = {"name": name, "version": 1, "level": level, "sites": ["demo.example.com"]}
    return yaml.safe_dump(data | {"inputs": {}, "steps": [step]}, allow_unicode=True)


def workbench(root: Path, *, live: bool = True) -> TestClient:
    """One of everything that the pages can show."""
    for name in ("flows", "runs", "proposals", "evidence"):
        (root / name).mkdir(parents=True)
    for name in ("before.png", "after.png"):
        (root / "evidence" / name).write_bytes(PNG)
    (root / "flows" / "a.yaml").write_text(flow("demo-list"), encoding="utf-8")
    (root / "flows" / "b.yaml").write_text(flow(LONG, "write"), encoding="utf-8")
    step: dict[str, Any] = {
        "step_id": "open_list",
        "action": "goto",
        "status": "passed",
        "reason": "OK",
        "duration_ms": 420,
        "screenshot_before": "before.png",
        "screenshot_after": "after.png",
        "snapshot_excerpt": "URL: https://demo.example.com/\n[1] 发版单列表",
        "error": "",
    }
    failed = step | {
        "step_id": LONG,
        "status": "failed",
        "reason": "PAGE_CHANGED",
        "error": "找不到按钮",
    }
    for rid, status, steps in (
        ("run-1-passed", "passed", [step]),
        ("run-2-failed", "failed", [step, failed]),
        ("run-3-person", "human_needed", [step | {"status": "human_needed"}]),
        ("run-4-marked", "human_marked", []),
    ):
        record = {
            "run_id": rid,
            "flow_name": LONG if status == "failed" else "demo-list",
            "status": status,
            "reason": {"passed": "OK", "failed": "PAGE_CHANGED"}.get(status, "HUMAN_NEEDED"),
            "error": "找不到按钮" if status == "failed" else "",
            "model_calls": 0,
            "steps": steps,
        }
        (root / "runs" / f"{rid}.json").write_text(json.dumps(record), encoding="utf-8")
    for pid, status, source in (("p-1", "pending", "heuristic"), ("p-2", "accepted", "model")):
        proposal = {
            "proposal_id": pid,
            "status": status,
            "flow_name": "demo-list",
            "original_version": 1,
            "proposed_version": 2,
            "original_sha256": "0" * 64,
            "failed_step_id": "open_list",
            "failure_reason": "PAGE_CHANGED",
            "rationale": "按钮改了名字，" * 20,
            "diff_added": ["wait_list"],
            "diff_removed": [],
            "diff_modified": [LONG],
            "screenshot_before": "before.png",
            "screenshot_after": "after.png",
            "verification_status": "passed",
            "verification_note": "重做一遍通过",
            "proposed_yaml": flow("demo-list"),
            "created_at": "2026-12-25T00:00:00Z",
            "source": source,
            "score": 0.91 if source == "heuristic" else None,
        }
        (root / "proposals" / f"{pid}.json").write_text(json.dumps(proposal), encoding="utf-8")
    app = create_workbench_app(
        flows_dir=root / "flows",
        runs_dir=root / "runs",
        proposals_dir=root / "proposals",
        evidence_dir=root / "evidence",
        on_human_continue=(lambda _rid: None) if live else None,
    )
    return TestClient(app)


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as p:
        chromium = p.chromium.launch()
        yield chromium
        chromium.close()


def look(page: Page, what: str) -> None:
    for scheme, width in (("light", 1280), ("light", 1024), ("dark", 1280)):
        page.emulate_media(color_scheme="dark" if scheme == "dark" else "light")
        page.set_viewport_size({"width": width, "height": 860})
        assert page.evaluate(MEASURE) == [], (what, scheme, width)


def test_every_page_of_the_workbench(tmp_path: Path, browser: Browser) -> None:
    client = workbench(tmp_path / "full")
    empty = TestClient(
        create_workbench_app(
            flows_dir=tmp_path / "f", runs_dir=tmp_path / "r", proposals_dir=tmp_path / "p"
        )
    )
    served = client

    def serve(route: Route) -> None:
        path = route.request.url.removeprefix(HOST)
        answer = served.get(path, headers={"accept": route.request.headers.get("accept", "")})
        kind = answer.headers["content-type"]
        route.fulfill(
            status=answer.status_code, headers={"content-type": kind}, body=answer.content
        )

    page = browser.new_page()
    page.route("**/*", serve)
    for what, path, says in (
        ("home", "/", "流程工作台"),
        ("passed", "/runs/run-1-passed", "每一步"),
        ("failed", "/runs/run-2-failed", "这次运行失败"),
        ("a person is needed", "/runs/run-3-person", "需要人处理"),
        ("marked", "/runs/run-4-marked", "已标记人工处理"),
        ("a proposal", "/proposals/p-1", "采纳提案"),
        ("an accepted proposal", "/proposals/p-2", "已采纳"),
        ("not found", "/runs/none", "没有这个页面"),
    ):
        page.goto(HOST + path)
        assert says in page.content(), what
        look(page, what)

    # The button for light and dark; the choice holds on the next page too.
    page.emulate_media(color_scheme="light")
    page.goto(HOST + "/")
    page.get_by_role("button", name="切换到深色模式").click()
    page.goto(HOST + "/proposals/p-1")
    assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == "dark"
    assert page.evaluate(MEASURE) == []
    page.get_by_role("button", name="切换到浅色模式").click()
    assert "source=" not in page.locator("body").inner_text()

    # The bar at the top stays; what a link leads to must not end up behind it.
    page.set_viewport_size({"width": 1280, "height": 400})
    page.goto(HOST + "/")
    page.get_by_role("link", name="修复提案").click()
    page.wait_for_function("scrollY > 0")
    under = "(e) => e.getBoundingClientRect().top - document.querySelector('.topbar').offsetHeight"
    assert page.locator("#proposals h2").evaluate(under) >= 0
    # The states of every list end where its buttons end.
    ends = page.locator(".lrow > :last-child").evaluate_all(
        "(all) => all.map((e) => Math.round(e.getBoundingClientRect().right))"
    )
    assert len(set(ends)) == 1, ends
    served = empty
    page.goto(HOST + "/")
    assert "还没有运行记录" in page.content()
    look(page, "nothing yet")
    page.close()

    # A program still gets what it got before.
    assert client.get("/runs/none").json() == {"detail": "run not found"}


def test_what_went_wrong_is_said_in_words(tmp_path: Path) -> None:
    root = tmp_path / "full"
    client = workbench(root)
    person = {"accept": "text/html", "origin": "http://testserver"}
    token = {"csrf_token": client.app.state.csrf_token}  # type: ignore[attr-defined]

    def press(proposal: str, action: str) -> str:
        return str(client.post(f"/proposals/{proposal}/{action}", headers=person, data=token).text)

    assert "流程文件又改过" in press("p-1", "accept")
    assert "已经处理过" in press("p-2", "reject")
    (root / "flows" / "a.yaml").unlink()
    gone = press("p-1", "accept")
    assert "流程文件已经不在" in gone and "网址可能抄错了" not in gone

    (root / "runs" / "run-1-passed.json").write_text("{", encoding="utf-8")
    broken = client.get("/runs/run-1-passed", headers=person)
    assert broken.status_code == 500 and "记录文件坏了" in broken.text


BAR = """([mode, extra]) => {
  window.__draw(mode, extra);
  const bar = document.documentElement.lastElementChild.shadowRoot.firstElementChild;
  const c = getComputedStyle(bar), box = bar.getBoundingClientRect(), bad = [];
  if (!/^rgb\\(/.test(c.backgroundColor)) bad.push("see-through");
  if (box.left < 0 || box.right > innerWidth || box.bottom > innerHeight || box.top < 0)
    bad.push("outside the window");
  for (const b of bar.querySelectorAll("button, input")) {
    const s = getComputedStyle(b), at = b.getBoundingClientRect();
    if (parseFloat(s.borderTopWidth)) bad.push("a box of the browser: " + b.textContent);
    if (b.type === "checkbox" && s.appearance !== "none")
      bad.push("a check box of the browser");
    if (b.tagName === "BUTTON" && (at.right > box.right || at.bottom > box.bottom
        || b.scrollWidth > b.clientWidth + 1))
      bad.push("a button cut off: " + b.textContent);
  }
  return bad;
}"""
MODES = ("signin", "walk", "table", "next", "shows", "posts", "check", "done")
POSTS = [
    {
        "no": 0,
        "address": "POST https://demo.example.com/api/" + "long-" * 40,
        "word": "save",
        "reason": "",
        "values": [
            {"no": 0, "text": '内容 "op" = "list"', "may": False},
            {"no": 1, "text": '内容 "time" = "1700000000"', "may": True},
        ],
    },
    {"no": 1, "address": "POST https://demo.example.com/x", "reason": "内容不是文字", "values": []},
]


def bar_page(browser: Browser, width: int = 1280) -> Page:
    """The bar alone, on a page that allows no style sheet of anybody else."""
    page = browser.new_page(viewport={"width": width, "height": 800})
    calm = "<meta http-equiv=Content-Security-Policy content=\"style-src 'none'\">"
    page.set_content(f"{calm}<h1>发版单 DEMO_B44</h1><p>演示网站</p>")
    end = "  const start = () => send({ kind: 'hello' });"
    assert end in _WATCH_JS
    hook = (
        "  window.__draw = (m, x) => { mode = m; written = x.written || []; posts = x.posts || [];"
        " draw(); };\n"
    )
    script = _WATCH_JS.replace(end, hook + end).replace("__VERSIONS__", "[]")
    page.evaluate("() => { window.__wpEvent = () => new Promise(() => {}); }")
    page.evaluate(script.replace("__LINES__", "() => ({})"))
    return page


@pytest.mark.parametrize("width", [1280, 700])
def test_the_bar_in_every_state(browser: Browser, width: int) -> None:
    page = bar_page(browser, width)
    lines = [f"{n}. 打开 https://demo.example.com/" + "long-" * 30 for n in range(40)]
    for mode in MODES:
        extra = {"written": lines if mode == "check" else [], "posts": POSTS}
        assert page.evaluate(BAR, [mode, extra]) == [], mode
    page.evaluate(BAR, ["posts", {"posts": POSTS}])
    box = page.get_by_label("只是查询 1")
    box.check()
    assert box.evaluate("(e) => getComputedStyle(e).backgroundColor") == "rgb(255, 255, 255)"
    page.close()
