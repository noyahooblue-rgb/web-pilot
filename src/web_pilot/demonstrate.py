"""Record a readonly flow by watching a person do it once. No model, no password.

The person walks to a list in a visible browser, points at the table, at its "next page" button and
at the place where the page names the version. A replay reads the table only while the same place
names the version of that run (see shown_version.py); a page without such a place is refused.
What comes out is an ordinary flow file; it still has to pass the flow checks and a replay
(:func:`verify`) before anybody relies on it.

Only public Playwright calls are used. The value of a password box is never read: touching one
voids the recording, because signing in belongs before it (:func:`sign_in`).
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from playwright.sync_api import Browser, BrowserContext, Page, Request, sync_playwright

from web_pilot.credentials import EncryptedStorageStateVault
from web_pilot.demonstrate_js import watch_js
from web_pilot.engine import RunResult, _launch_chromium, run
from web_pilot.flow import validate_flow_data
from web_pilot.live_page import Sent, Traffic, shown_address
from web_pilot.load_proof import (
    Answer,
    describe,
    identity,
    left_over,
    like_a_key,
    secret_name,
    split,
    templated,
)
from web_pilot.net_guard import SAFE_METHODS
from web_pilot.query_post import (
    Candidate,
    QueryPost,
    ShapeError,
    candidate,
    read_request,
    reminder,
    which,
)
from web_pilot.query_post import identity as query_identity
from web_pilot.shown_version import Shows, distinctive, named_versions, written_as

MAX_PAGES = 100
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


class _PickAnotherError(RuntimeError):
    """The place that the person pointed at does not name the version; another one may."""


@dataclass(frozen=True)
class Demonstration:
    flow: dict[str, Any]
    headers: list[str]
    #: The rows that were on the screen when the person pointed at the table.
    seen: list[dict[str, str]]
    #: How the page names the version: "column", "page" or "" (see RunResult.version_from).
    version_from: str = ""
    #: Requests other than reads that the pages sent and nobody confirmed; a replay blocks them.
    writes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Post:
    """A POST of the recording that the person is asked about."""

    address: str
    found: Candidate | None
    reason: str = ""  # why it cannot be confirmed

    def shown(self, no: int) -> dict[str, Any]:
        """For the bar in the page; what it says stays on this computer."""
        lines = self.found.entry.lines()[1:] if self.found else []
        may = self.found.may_differ if self.found else {}
        word = reminder(self.found.entry) if self.found else ""
        return {
            "no": no,
            "address": self.address,
            "reason": self.reason,
            "word": word,
            "values": [{"no": i, "text": t, "may": i in may} for i, t in enumerate(lines)],
        }


@dataclass
class _Session:
    mode: str  # signin | walk | table | next | shows | posts | check | done
    versions: dict[str, str] = field(default_factory=dict)
    actions: list[dict[str, Any]] = field(default_factory=list)
    table: dict[str, Any] | None = None
    next_target: list[dict[str, Any]] = field(default_factory=list)
    shows: Shows | None = None
    acted: int = 0  # how many actions there were so far; a repeated one keeps its latest number
    picked_at: float = 0.0
    problem: str = ""
    #: Called once the person has shown everything: what the flow will contain, line by line.
    review: Callable[[], list[str]] = list
    written: list[str] = field(default_factory=list)
    loading: Callable[[], bool] = bool
    #: The POST requests so far, and those that the person confirmed (None: not asked yet).
    posts: Callable[[], list[_Post]] = list
    asked: list[_Post] = field(default_factory=list)
    queries: tuple[QueryPost, ...] | None = None

    def handle(self, event: dict[str, Any]) -> dict[str, Any]:
        """One event of the page; the answer is what the page's bar shows next."""
        before = self.mode
        if event.get("kind") == "table" and self.loading():
            note = "网页还在加载，请等它显示完，再点一次表格里的任意一行"
            return {"mode": self.mode, "written": [], "note": note}
        try:
            self._take(event)
        except _PickAnotherError as exc:
            return {"mode": self.mode, "written": [], "note": str(exc)}
        except DemonstrationError as exc:
            self.problem, self.mode = str(exc), "done"
        if self.mode == "check" and before != "check":
            try:
                if self.queries is None:
                    self.asked = self.posts()
                if self.versions and self.shows is None:
                    self.mode = "shows"
                elif self.asked and self.queries is None:
                    self.mode = "posts"
                else:
                    self.written = self.review()
            except DemonstrationError as exc:
                self.problem, self.mode = str(exc), "done"
        answer: dict[str, Any] = {"mode": self.mode, "written": []}
        if self.mode == "check":
            answer["written"] = self.written
        if self.mode == "posts":
            answer["posts"] = [post.shown(no) for no, post in enumerate(self.asked)]
        return answer

    def _confirm(self, picks: list[dict[str, Any]]) -> None:
        entries: dict[str, QueryPost] = {}
        for pick in picks:
            found = self.asked[int(pick["no"])].found
            if found is None:
                raise DemonstrationError("这个请求不能放行，这次录制作废")
            try:
                entry = found.confirmed({int(n) for n in pick["differ"]})
            except ShapeError as exc:
                raise DemonstrationError(str(exc)) from exc
            entries[json.dumps(entry.as_data(), sort_keys=True)] = entry
        self.queries = tuple(entries.values())

    def _take(self, event: dict[str, Any]) -> None:
        kind = str(event.get("kind"))
        if kind in UNSUPPORTED:
            if self.mode != "signin":
                self.problem = UNSUPPORTED[kind]
                self.mode = "done"
        elif kind == "mode" and event["mode"] == "missing":
            raise DemonstrationError(
                "这个网页上没有写这张单的版本号，程序没法核对读到的是不是这张单，"
                "所以不能录。请照常手工填写"
            )
        elif kind == "mode" and event["mode"] == "changes":
            raise DemonstrationError(
                "这个网页发出的请求里有改动操作，或分不清是不是，所以不能录。请照常手工填写"
            )
        elif kind == "mode":
            self.mode = str(event["mode"])
        elif kind == "posts" and self.mode == "posts":
            self._confirm(event["picks"])
            self.mode = "check"
        elif kind == "secret":
            self.problem = (
                "你说要写进流程的内容里有密码或口令，这次录制作废。请先登录，再重新录制"
            )
            self.mode = "done"
        elif kind == "table":
            self.table = event
            self.picked_at = time.monotonic()
            self.mode = "next"
        elif kind == "next":
            self.next_target = list(event["target"])
            self.mode = "check"
        elif kind == "shows" and self.mode == "shows" and self.table is not None:
            self.shows = _shows(event, self.versions, self.table["rows"])
            self.mode = "check"
        elif kind in ("click", "fill", "select", "press") and self.mode == "walk":
            last = self.actions[-1] if self.actions else None
            if last and kind in ("fill", "select") and last["kind"] == kind:
                if last["target"] == event["target"]:
                    self.actions.pop()  # the same box filled again: only the last value counts
            self.acted += 1
            self.actions.append(event | {"no": self.acted})


def _shows(event: dict[str, Any], versions: dict[str, str], rows: list[dict[str, str]]) -> Shows:
    """The place that the person pointed at, if a replay can tell the version by it."""
    if "column" in event:
        column = str(event["column"])
        cells = {row.get(column, "") for row in rows}
        named = [name for name, version in versions.items() if cells == {version}]
        if not column or not named:
            raise _PickAnotherError(
                "这一列不是每一行都只写着这张单的版本号，不能用来核对，请换一处"
            )
        shows = Shows(named[0], column=column)
    else:
        found = written_as(str(event["text"]), versions)
        if found is None:
            raise _PickAnotherError(
                "这一处的版本号和这张单的不完全一样，或旁边还有别的数字，请点只写着版本号的地方"
            )
        shows = Shows(found[0], at=str(event["at"]), text=found[1])
    if event["blind"]:
        raise DemonstrationError(
            "网页里嵌着别的网站的页面，程序查不了里面有没有别的版本号，所以不能录。请照常手工填写"
        )
    also, others = named_versions(event["lines"], versions)
    if others:
        raise DemonstrationError(
            f"网页上除了要读的表格，还写着别的版本号：{'、'.join(others[:5])}。"
            "程序分不清读到的是哪一个，所以不能录。请换到只写着这张单的页面，或照常手工填写"
        )
    return replace(shows, also=tuple(sorted(also - {shows.input})))


def _open(browser: Browser, session: _Session, state: dict[str, Any] | None) -> BrowserContext:
    kwargs: dict[str, Any] = {"no_viewport": True}
    if state is not None:
        kwargs["storage_state"] = state
    context = browser.new_context(**kwargs)
    context.expose_binding("__wpEvent", lambda _source, event: session.handle(event))
    context.add_init_script(watch_js(session.versions.values()))
    return context


def _go(page: Page, url: str) -> None:
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=60_000)
    except Exception:
        # Not the original text: it has the whole address, sign-in tickets included.
        raise DemonstrationError(f"打不开 {shown_address(url)}，请检查网址和网络") from None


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
    versions: Sequence[str] = (),
    vault: EncryptedStorageStateVault | None = None,
    headless: bool = False,
    timeout_s: float = 1800.0,
    on_page: Callable[[Page], None] | None = None,
) -> Demonstration:
    """Watch the person walk from ``url`` to a list.

    ``inputs`` are the values of this one run that change with every order, such as the version;
    wherever the person uses one of them, the flow refers to the input instead. ``versions`` names
    those of them that are versions: the way has to use one, and the page has to show one.
    """
    if any(inputs.values()) and not any(inputs.get(name) for name in versions):
        raise ValueError("versions must name the inputs that hold the version")
    numbers = {name: inputs[name] for name in versions if inputs.get(name)}
    if len(set(numbers.values())) != len(numbers):
        raise DemonstrationError("这张单有两个版本号是一样的，程序分不清。请换一张各不相同的单来录")
    if not all(map(distinctive, numbers.values())):
        raise DemonstrationError("版本号太短，或不是字母加数字，程序没法拿它核对，请照常手工填写")
    parts = urlsplit(url)
    # The part behind "#" counts too: many pages keep their own address there.
    fields = re.findall(r"([^?&#;/=]+)=", f"{parts.path}?{parts.query}#{parts.fragment}")
    if parts.username or parts.password or any(secret_name(unquote(k)) for k in fields):
        raise DemonstrationError("起始网址里带着登录票据。请先登录，再换成不带票据的网址")
    session = _Session("walk", numbers)
    hosts: dict[str, None] = {}
    changes: list[Request] = []  # everything else than reads
    writes: list[str] = []
    answers: list[Answer] = []
    after: list[int] = []  # for every request in the log, the action before it

    def requested(request: Request) -> None:
        parts = urlsplit(request.url)
        if parts.scheme in ("http", "https") and parts.hostname:
            hosts[parts.hostname] = None
            if request.method.upper() not in SAFE_METHODS:
                changes.append(request)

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

            def review() -> list[str]:
                nonlocal answers
                sent = list(zip(after, traffic.log, strict=False))
                sent = sent[len(traffic.log) - len(traffic.document()) :]
                answers = _answers(session, sent, inputs)
                return _written(url, session, answers, inputs)

            def posts() -> list[_Post]:
                return _posts(page, session, traffic, inputs)

            session.review = review
            session.posts = posts
            session.loading = traffic.loading
            page.on("request", note)
            context.on("request", requested)
            context.on("page", popped_up)
            _go(page, url)
            if on_page is not None:
                on_page(page)
            _wait(page, session, timeout_s)
            left = [r for r in changes if which(session.queries or (), r, inputs) is None]
            writes = [f"{r.method.upper()} {shown_address(r.url)}" for r in left]
        finally:
            browser.close()
    if session.problem:
        raise DemonstrationError(session.problem)
    if session.table is None:
        raise DemonstrationError("还没有点选要读的表格")
    flow = build_flow(
        url,
        name,
        inputs,
        session.actions,
        session.table
        | {
            "loaded_by": {"answers": [a.as_data() for a in answers]},
            "shows": session.shows and session.shows.as_data(),
        },
        session.next_target,
        hosts,
        session.queries or (),
    )
    try:
        validate_flow_data(flow)
    except ValueError as exc:
        raise DemonstrationError(f"录下来的步骤不能用：{exc}") from exc
    ways = [[s.get("url"), s.get("value"), s.get("target")] for s in flow["steps"]]
    if numbers and not any(f"{{input.{name}}}" in json.dumps(ways) for name in numbers):
        raise DemonstrationError(
            "这次录制没有用到这张单的版本号，换一张单读到的还是同样的内容。请从搜索版本号开始重新录"
        )
    return Demonstration(
        flow=flow,
        headers=[str(h) for h in session.table["headers"]],
        seen=[dict(r) for r in session.table["rows"]],
        version_from="" if session.shows is None else "column" if session.shows.column else "page",
        writes=list(dict.fromkeys(writes)),
    )


def _written(
    url: str, session: _Session, answers: list[Answer], inputs: dict[str, str]
) -> list[str]:
    """What the flow will contain, for the person to look over: no secret, nothing of this order."""
    lines = [("起始网址", url)]
    for action in session.actions:
        value = str(action.get("choice") or action.get("value") or "")
        if action["kind"] in ("fill", "select"):
            if "choice" in action and action["value"] != value:
                value += f"（{action['value']}）"
            lines.append((str(action["label"]), value))
    if session.table is not None:
        lines.append(("表格的列", "、".join(h for h in session.table["headers"] if h)))
    shown = [f"{name}：{value}" for name, value in lines]
    varying = [s for s in shown if templated(s, inputs) != s]
    requests = [f"请求：{a.shown()}" for a in answers if a.post is None]
    varying += [r for r in requests if "{input." in r]
    fixed = [s for s in [*shown, *requests] if s not in varying]
    check = []
    if (at := session.shows) is not None:
        where = f"表格“{at.column}”列的每一格" if at.column else f"“{at.text}”"
        where = where.replace(f"{{input.{at.input}}}", inputs[at.input])
        check = ["【核对版本号】", f"每次都要写着这张单的 {at.input}：{where}"]
    posts = [line for query in session.queries or () for line in query.lines()]
    if posts:
        posts = ["【会放行的 POST 查询】", *posts]
    return [
        *(*check, "【随单变化】", *(varying or ["无"])),
        *("【每张单都一样】", *(fixed or ["无"]), *posts),
    ]


def _posts(page: Page, session: _Session, traffic: Traffic, inputs: dict[str, str]) -> list[_Post]:
    """What the pages asked with something else than GET, each request once."""
    found: dict[str, _Post] = {}
    here = traffic.document()
    for sent in traffic.log:
        # What a page that is gone asked may have been cut short by the next page. The way there
        # still needs it, whatever became of it.
        done = sent not in here or (sent.state == "ok" and sent.done_at <= session.picked_at)
        if not sent.write or not done or sent.sent_at > session.picked_at:
            continue
        address, request = sent.address(), sent.request
        try:
            if request.method.upper() != "POST":
                raise ShapeError("不是 POST")
            if request.frame != page.main_frame:
                raise ShapeError("它是网页里嵌着的页面发出的")
            raw = read_request(request.url, request.headers, request.post_data_buffer)
            post = _Post(address, candidate(raw, inputs))
        except ShapeError as exc:
            if sent in here:
                raise DemonstrationError(
                    f"这个网页发出了 {address}。它可能就是查询，但助手不能放行：{exc}。"
                    "所以这个网页还不能录，请照常手工填写"
                ) from None
            post = _Post(address, None, str(exc))
        key = post.found.entry.as_data() if post.found else [address, post.reason]
        found.setdefault(json.dumps(key, sort_keys=True), post)
    return list(found.values())


def _answers(
    session: _Session, log: list[tuple[int, Sent]], inputs: dict[str, str]
) -> list[Answer]:
    """What was answered in the page with the table, action by action (see load_proof.py)."""
    good = [(no, s) for no, s in log if s.state == "ok" and s.done_at <= session.picked_at]
    queries = session.queries or ()
    query = {i: which(queries, s.request, inputs) for i, (_, s) in enumerate(good) if s.write}
    writes = sorted({good[i][1].address() for i, at in query.items() if at is None})
    if writes:
        raise DemonstrationError(
            f"显示表格的网页发出了 {'、'.join(writes)}，没有确认它只是查询。"
            "它可能就是查出这张表的请求，拦住它就读不到，所以不能录。请照常手工填写"
        )

    def same_as(sent: Sent) -> str:
        at = which(queries, sent.request, inputs) if sent.write else None
        if at is None:
            return identity(sent.request.url)
        return query_identity(queries[at], sent.request)

    good = _without_half_typed(session, good)
    numbers = [0, *(a["no"] for a in session.actions)]
    # An action that was replaced by its repetition will not be done again.
    lasting = {split(s.request.url)[0] for no, s in good if no in numbers}
    good = [(no, s) for no, s in good if no in numbers or split(s.request.url)[0] not in lasting]
    # The same request twice after one action is a page that keeps asking. Once is enough then, but
    # after the last action: an earlier answer may be older than what that action changed.
    times = Counter((no, same_as(s)) for no, s in good)
    polled = {same for (_, same), n in times.items() if n > 1}
    last = {same_as(s): i for i, (_, s) in enumerate(good)}
    answers = []
    for i, (no, s) in enumerate(good):
        same = same_as(s)
        if same in polled and i != last[same]:
            continue
        step = max(i for i, number in enumerate(numbers) if number <= no)
        after = f"s{step}" if step else "open"
        at = which(queries, s.request, inputs) if s.write else None
        if at is None:
            answers.append(describe(after, s.request.url, s.type, inputs))
        else:
            answers.append(Answer(after, queries[at].url, (), s.type, at))
    return answers


def _asked(sent: Sent) -> tuple[str, list[tuple[Any, str]]]:
    """The address of a request, and every value it sent."""
    if not sent.write:
        target, query = split(sent.request.url)
        return target, list(query)
    request = sent.request
    seen = read_request(request.url, request.headers, request.post_data_buffer)
    return f"{request.method} {seen.url}", [(place, str(v)) for place, v in seen.leaves()]


def _without_half_typed(session: _Session, good: list[tuple[int, Sent]]) -> list[tuple[int, Sent]]:
    """Without the searches that a page made while the person was typing; a replay types at once."""
    typed = {str(a["value"]) for a in session.actions if a["kind"] == "fill"}
    asked = [_asked(s) for _, s in good]

    def half(i: int) -> bool:
        target, query = asked[i]
        for later, full in asked[i + 1 :]:
            if later == target and [k for k, _ in full] == [k for k, _ in query]:
                other = [(v, w) for (_, v), (_, w) in zip(query, full, strict=True) if v != w]
                if len(other) == 1 and other[0][1] in typed:
                    if other[0][0] and other[0][1].startswith(other[0][0]):
                        return True
        return False

    return [pair for i, pair in enumerate(good) if not half(i)]


def _fixed(text: str, inputs: dict[str, str]) -> str:
    """``text`` for the flow, with inputs in it; refused when it may belong to this order only."""
    if value := left_over(text, inputs):
        raise DemonstrationError(
            f"“{text}”里有这张单的“{value}”，程序分不清它会不会随单变化。"
            "请换一张值更长、更特别的单来录，或照常手工填写"
        )
    return templated(text, inputs)


def _value(action: dict[str, Any], inputs: dict[str, str]) -> str:
    text = str(action["value"])
    # The value of a choice may be a number that says nothing; what the person saw says more.
    shown = str(action.get("choice", ""))
    if shown and _fixed(shown, inputs) != shown:
        return templated(shown, inputs)
    kept = _fixed(text, inputs)
    if action["kind"] == "fill" and like_a_key(kept):
        raise DemonstrationError(
            f"“{str(action.get('label', ''))[:40]}”里填的内容像密钥，不能写进流程，这次录制作废。"
            "如果是单号或日期这类每张单不同的内容，也不能录，请照常手工填写"
        )
    return kept


def _column(name: str, inputs: dict[str, str]) -> str:
    if _fixed(name, inputs) != name:
        raise DemonstrationError(
            f"表格的列名“{name[:40]}”里有这张单的内容，换一张单就对不上，不能录。请照常手工填写"
        )
    return name


#: A place in the page is a number too, but not the value of an input.
_PLACE_RE = re.compile(r":nth-child\(\d+\)")


def _target(raw: list[dict[str, Any]], inputs: dict[str, str]) -> list[dict[str, Any]]:
    target = []
    for cand in raw:
        new = dict(cand)
        if new["strategy"] == "css":
            rest = _PLACE_RE.sub("", str(new["value"]))
            if left_over(rest, inputs) or templated(rest, inputs) != rest:
                continue
        else:
            for key in ("name", "value"):
                if key in new:
                    new[key] = _fixed(str(new[key]), inputs)
        target.append(new)
    varying = [c for c in target if "{input." in f"{c.get('name', '')}{c.get('value', '')}"]
    # An element named after this order must be found by that name: its place in the page would
    # be another order's next time.
    if not target:
        raise DemonstrationError(
            "有一步点的东西只能按它在网页上的位置，或按这张单的编号找到，换一张单会点错，不能录。"
            "请改点写着版本号的链接，或照常手工填写"
        )
    return varying or target


def build_flow(
    url: str,
    name: str,
    inputs: dict[str, str],
    actions: list[dict[str, Any]],
    table: dict[str, Any],
    next_target: list[dict[str, Any]],
    hosts: Iterable[str],
    queries: Iterable[QueryPost] = (),
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = [
        {"id": "open", "intent": "打开起始页", "action": "goto", "url": _fixed(url, inputs)}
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
        if what != str(action.get("label", "")) and "{input." not in json.dumps(step["target"]):
            raise DemonstrationError(
                f"点的“{str(action['label'])[:40]}”是按它在网页上的位置记下的，换一张单会点错，"
                "不能录。请改点只写着版本号的链接，或照常手工填写"
            )
        if kind != "click":
            step["value"] = _value(action, inputs)
        steps.append(step)
    read: dict[str, Any] = {
        "id": "rows",
        "intent": "读取表格",
        "action": "read_table",
        "target": _target(table["target"], inputs),
        "columns": [_column(str(h), inputs) for h in table["headers"]],
        "loaded_by": table["loaded_by"],
    }
    shows = table["shows"]
    if shows:
        read["shows"] = shows
    if next_target:
        read |= {"next": _target(next_target, inputs), "max_pages": MAX_PAGES}
    steps.append(read)
    posts = [query.as_data() for query in queries]
    return {
        "name": name,
        "version": 1,
        "level": "readonly",
        "sites": sorted(hosts),
        **({"query_posts": posts} if posts else {}),
        # Only what the way needs: the next order may lack the others.
        "inputs": {
            key: "随发版单变化"
            for key in inputs
            if f"{{input.{key}}}" in json.dumps([steps, posts])
            or (shows and key in [shows["input"], *shows["also"]])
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
        blocked = {f"{b.method} {shown_address(b.target)}" for b in result.blocked_requests}
        writes = "、".join(sorted(blocked))
        hint = f"。拦下了这些请求：{writes}" if writes else ""
        raise DemonstrationError(
            f"照录下来的步骤重做一遍，停在 {result.failed_step_id}：{result.error}{hint}"
        )
    if result.outputs["rows"][: len(demo.seen)] != demo.seen:
        raise DemonstrationError("照录下来的步骤重做一遍，读到的表格和刚才看到的不一样")
    return result
