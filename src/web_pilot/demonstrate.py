"""Record a readonly flow by watching a person do it once. No model, no password.

The person walks to a list in a visible browser, points at the table and at its "next page" button.
What comes out is an ordinary flow file; it still has to pass the flow checks and a replay
(:func:`verify`) before anybody relies on it.

Only public Playwright calls are used. The value of a password box is never read: touching one
voids the recording, because signing in belongs before it (:func:`sign_in`).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from playwright.sync_api import Browser, BrowserContext, Page, Request, sync_playwright

from web_pilot.credentials import EncryptedStorageStateVault
from web_pilot.demonstrate_js import WATCH_JS
from web_pilot.engine import RunResult, _launch_chromium, run
from web_pilot.flow import validate_flow_data
from web_pilot.live_page import Sent, Traffic
from web_pilot.load_proof import describe, templated
from web_pilot.net_guard import SAFE_METHODS, record_target

MAX_PAGES = 100
#: Parameters of an address that let whoever has them in.
_TICKET_RE = re.compile(
    r"ticket|token|session|secret|passw|^(sid|code|auth|sign|signature)$", re.IGNORECASE
)

#: Things a replay cannot do yet; the recording stops at once instead of failing later.
UNSUPPORTED = {
    "password": "录制中填了密码框，这次录制作废。请先登录，再录制",
    "iframe": "这一步在嵌套页面（iframe）里，目前还不能录制",
    "popup": "这一步打开了新窗口或新标签页，目前还不能录制。可以改用新窗口的网址作为起始网址",
    "file": "目前不能录制上传文件",
    "editor": "目前不能录制富文本编辑框",
}


class DemonstrationError(RuntimeError):
    """The recording cannot be used; the text is for the person who recorded it."""


@dataclass(frozen=True)
class Demonstration:
    flow: dict[str, Any]
    headers: list[str]
    #: The rows that were on the screen when the person pointed at the table.
    seen: list[dict[str, str]]
    #: Requests other than reads that the pages sent; a readonly replay blocks them.
    writes: list[str] = field(default_factory=list)


@dataclass
class _Session:
    mode: str  # signin | walk | table | next | done
    actions: list[dict[str, Any]] = field(default_factory=list)
    table: dict[str, Any] | None = None
    next_target: list[dict[str, Any]] = field(default_factory=list)
    acted: int = 0  # how many actions there were so far; a repeated one keeps its latest number
    picked_at: float = 0.0
    problem: str = ""

    def handle(self, event: dict[str, Any]) -> dict[str, Any]:
        """One event of the page; the answer is what the page's bar shows next."""
        self._take(event)
        if self.mode == "check" and not self.typed():
            self.mode = "done"
        return {"mode": self.mode, "typed": self.typed() if self.mode == "check" else []}

    def typed(self) -> list[str]:
        return [f"{a['label']}：{a['value']}" for a in self.actions if a["kind"] == "fill"]

    def _take(self, event: dict[str, Any]) -> None:
        kind = str(event.get("kind"))
        if kind in UNSUPPORTED:
            if self.mode != "signin":
                self.problem = UNSUPPORTED[kind]
                self.mode = "done"
        elif kind == "mode":
            self.mode = str(event["mode"])
        elif kind == "secret":
            self.problem = UNSUPPORTED["password"]
            self.mode = "done"
        elif kind == "table":
            self.table = event
            self.picked_at = time.monotonic()
            self.mode = "next"
        elif kind == "next":
            self.next_target = list(event["target"])
            self.mode = "check"
        elif kind in ("click", "fill", "select", "press") and self.mode == "walk":
            last = self.actions[-1] if self.actions else None
            if last and kind in ("fill", "select") and last["kind"] == kind:
                if last["target"] == event["target"]:
                    self.actions.pop()  # the same box filled again: only the last value counts
            self.acted += 1
            self.actions.append(event | {"no": self.acted})


def _open(browser: Browser, session: _Session, state: dict[str, Any] | None) -> BrowserContext:
    kwargs: dict[str, Any] = {"no_viewport": True}
    if state is not None:
        kwargs["storage_state"] = state
    context = browser.new_context(**kwargs)
    context.expose_binding("__wpEvent", lambda _source, event: session.handle(event))
    context.add_init_script(WATCH_JS)
    return context


def _go(page: Page, url: str) -> None:
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=60_000)
    except Exception:
        # Not the original text: it has the whole address, sign-in tickets included.
        raise DemonstrationError(f"打不开 {record_target(url)}，请检查网址和网络") from None


def _wait(page: Page, session: _Session, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while session.mode != "done":
        if page.is_closed():
            raise DemonstrationError("浏览器窗口被关掉了")
        if time.monotonic() > deadline:
            raise DemonstrationError("等太久了，请重新开始")
        try:
            page.wait_for_timeout(100)
        except Exception as exc:
            raise DemonstrationError("浏览器窗口被关掉了") from exc


def sign_in(
    url: str,
    vault: EncryptedStorageStateVault,
    *,
    headless: bool = False,
    timeout_s: float = 900.0,
    on_page: Callable[[Page], None] | None = None,
) -> None:
    """Let the person sign in by hand, then keep the session (never the password), encrypted."""
    session = _Session("signin")
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=headless)
        try:
            context = _open(browser, session, vault.load())
            page = context.new_page()
            _go(page, url)
            if on_page is not None:
                on_page(page)
            _wait(page, session, timeout_s)
            vault.save(dict(context.storage_state(indexed_db=True)))
        finally:
            browser.close()


def demonstrate(
    url: str,
    *,
    name: str,
    inputs: dict[str, str],
    vault: EncryptedStorageStateVault | None = None,
    headless: bool = False,
    timeout_s: float = 1800.0,
    on_page: Callable[[Page], None] | None = None,
) -> Demonstration:
    """Watch the person walk from ``url`` to a list.

    ``inputs`` are the values of this one run that change with every order, such as the version;
    wherever the person uses one of them, the flow refers to the input instead.
    """
    parts = urlsplit(url)
    if any(_TICKET_RE.search(k) for k, _ in parse_qsl(parts.query, keep_blank_values=True)) or (
        "jsessionid" in parts.path.lower()
    ):
        raise DemonstrationError("起始网址里带着登录票据。请先登录，再换成不带票据的网址")
    session = _Session("walk")
    hosts: dict[str, None] = {}
    writes: dict[str, None] = {}
    after: list[int] = []  # for every request in the log, the action before it

    def requested(request: Request) -> None:
        parts = urlsplit(request.url)
        if parts.scheme in ("http", "https") and parts.hostname:
            hosts[parts.hostname] = None
            if request.method.upper() not in SAFE_METHODS:
                writes[f"{request.method.upper()} {record_target(request.url)}"] = None

    def popped_up(_page: Page) -> None:
        session.handle({"kind": "popup"})

    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=headless)
        try:
            context = _open(browser, session, vault.load() if vault is not None else None)
            page = context.new_page()
            traffic = Traffic(page)

            def note(_request: Request) -> None:
                after.extend([session.acted] * (len(traffic.log) - len(after)))

            page.on("request", note)
            context.on("request", requested)
            context.on("page", popped_up)
            _go(page, url)
            if on_page is not None:
                on_page(page)
            _wait(page, session, timeout_s)
        finally:
            browser.close()
    if session.problem:
        raise DemonstrationError(session.problem)
    if session.table is None:
        raise DemonstrationError("还没有点选要读的表格")
    loaded_by = _loaded_by(session, list(zip(after, traffic.log, strict=False)), inputs)
    flow = build_flow(
        url,
        name,
        inputs,
        session.actions,
        session.table | {"loaded_by": loaded_by},
        session.next_target,
        hosts,
    )
    try:
        validate_flow_data(flow)
    except ValueError as exc:
        raise DemonstrationError(f"录下来的步骤不能用：{exc}") from exc
    return Demonstration(
        flow=flow,
        headers=[str(h) for h in session.table["headers"]],
        seen=[dict(r) for r in session.table["rows"]],
        writes=list(writes),
    )


def _loaded_by(
    session: _Session, log: list[tuple[int, Sent]], inputs: dict[str, str]
) -> dict[str, Any]:
    """What answered after the last action that loaded anything (see load_proof.py)."""
    numbers = [0, *(a["no"] for a in session.actions)]
    steps = ["open", *(f"s{i}" for i in range(1, len(numbers)))]
    good = [(no, s) for no, s in log if s.state == "ok" and s.done_at <= session.picked_at]
    if not good:
        return {"after": steps[-1], "answers": []}
    last = max(no for no, _ in good)
    group = [s for no, s in good if no == last]
    writes = sorted({s.address() for s in group if s.write})
    if writes:
        raise DemonstrationError(
            f"这个网页取清单时发出了 {'、'.join(writes)}。它可能就是查询，但助手目前不能放行，"
            "所以这个平台还不能录，请照常手工填写"
        )
    answers = {describe(s.request.url, s.type, inputs): None for s in group}
    # An action that was replaced by its repetition: count from the one before it.
    after = max(i for i, no in enumerate(numbers) if no <= last)
    return {"after": steps[after], "answers": [a.as_data() for a in answers]}


def _value(action: dict[str, Any], inputs: dict[str, str]) -> str:
    text = str(action["value"])
    kept = templated(text, inputs)
    if action["kind"] == "fill" and kept == text and text in inputs.values():
        raise DemonstrationError(
            f"填的“{text}”太短，分不清它是这张单的值还是固定的值。请换一张值更长的单来录"
        )
    return kept


def _target(raw: list[dict[str, Any]], inputs: dict[str, str]) -> list[dict[str, Any]]:
    target = []
    for cand in raw:
        new = dict(cand)
        if new["strategy"] != "css":
            for key in ("name", "value"):
                if key in new:
                    new[key] = templated(str(new[key]), inputs)
        target.append(new)
    varying = [c for c in target if "{input." in f"{c.get('name', '')}{c.get('value', '')}"]
    # An element named after this order must be found by that name: its place in the page would
    # be another order's next time.
    return varying or target


def build_flow(
    url: str,
    name: str,
    inputs: dict[str, str],
    actions: list[dict[str, Any]],
    table: dict[str, Any],
    next_target: list[dict[str, Any]],
    hosts: Iterable[str],
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = [
        {"id": "open", "intent": "打开起始页", "action": "goto", "url": templated(url, inputs)}
    ]
    verbs = {"click": "点击", "fill": "填写", "select": "选择", "press": "按键"}
    for no, action in enumerate(actions, start=1):
        kind = str(action["kind"])
        what = templated(str(action.get("label", "")), inputs)
        step: dict[str, Any] = {
            "id": f"s{no}",
            "intent": f"{verbs[kind]} {what}".strip(),
            "action": kind,
            "target": _target(action["target"], inputs),
        }
        if kind != "click":
            step["value"] = _value(action, inputs)
        steps.append(step)
    read: dict[str, Any] = {
        "id": "rows",
        "intent": "读取表格",
        "action": "read_table",
        "target": table["target"],
        "loaded_by": table["loaded_by"],
    }
    if next_target:
        read |= {"next": next_target, "max_pages": MAX_PAGES}
    steps.append(read)
    return {
        "name": name,
        "version": 1,
        "level": "readonly",
        "sites": sorted(hosts),
        # Only what the way needs: the next order may lack the others.
        "inputs": {
            key: "随发版单变化" for key in inputs if f"{{input.{key}}}" in json.dumps(steps)
        },
        "outputs": {"rows": "{steps.rows.out}"},
        "steps": steps,
    }


def verify(
    demo: Demonstration,
    inputs: dict[str, str],
    workdir: Path,
    *,
    vault_path: Path | None = None,
    vault_ttl_seconds: float = 3600.0,
    headless: bool = False,
) -> RunResult:
    """Replay the flow and compare it with what the person saw."""
    result = run(
        validate_flow_data(demo.flow),
        inputs,
        None,
        workdir,
        headless=headless,
        storage_state_path=vault_path,
        storage_state_ttl_seconds=vault_ttl_seconds,
    )
    if result.status != "passed":
        # Method and address only: a query string or a body may hold a secret.
        writes = "、".join(sorted({f"{b.method} {b.target}" for b in result.blocked_requests}))
        hint = f"。拦下了这些请求：{writes}" if writes else ""
        raise DemonstrationError(
            f"照录下来的步骤重做一遍，停在 {result.failed_step_id}：{result.error}{hint}"
        )
    if result.outputs["rows"][: len(demo.seen)] != demo.seen:
        raise DemonstrationError("照录下来的步骤重做一遍，读到的表格和刚才看到的不一样")
    return result
