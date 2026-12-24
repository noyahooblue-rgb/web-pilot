"""Pages that load their content by script: wait for it, never take a part for the whole."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from playwright.sync_api import Frame, Locator, Page, Request, Response

from web_pilot.load_proof import (
    Answer,
    Evidence,
    identity,
    is_for,
    media_type,
    same_address,
    unmatched,
)
from web_pilot.net_guard import SAFE_METHODS, record_target
from web_pilot.query_post import QueryPost, which
from web_pilot.query_post import identity as query_identity
from web_pilot.sanitize import public_address

#: No request in flight and none started for this long: the page has loaded what it wanted to.
QUIET_SECONDS = 0.5
_POLL_MS = 50
#: A request that is open for longer is one of those that wait for news.
OPEN_SECONDS = 20.0
#: How long a pager may wait before it asks for the next page.
PAGER_SECONDS = 1.5
#: Kinds of request that stay open for as long as the page does, or that say nothing about a list.
_IGNORED = frozenset({"eventsource", "websocket", "media", "ping", "image", "font"})
_DATA = frozenset({"xhr", "fetch", "document"})

#: A pager's button at the last page: disabled itself, or by a class on it or on its list item.
_AT_END_JS = """el => {
  const marked = e => !!e && (e.disabled === true || e.getAttribute('aria-disabled') === 'true'
    || /(^|[\\s_-])disabled(\\s|$)/.test(e.getAttribute('class') || ''));
  return marked(el) || marked(el.closest('button, a, li')) || marked(el.closest('li'));
}"""

Rows = list[dict[str, str]]


class IncompleteError(RuntimeError):
    """Rows are, or may be, missing."""


class OtherVersionError(IncompleteError):
    """The page does not show, or does not show yet, that these rows are the ones asked for."""


def shown_address(url: str) -> str:
    """For messages: no query string, no ";jsessionid=...", no part that looks like a token."""
    return public_address(record_target(url))


@dataclass
class Sent:
    """One request for data and what became of it."""

    request: Request
    state: str = "open"  # open | ok | failed
    type: str = ""
    status: int = 0
    done_at: float = 0.0
    sent_at: float = field(default_factory=time.monotonic)

    @property
    def write(self) -> bool:
        return self.request.method.upper() not in SAFE_METHODS

    def address(self) -> str:
        """For messages: neither query string nor body, they may hold secrets."""
        return f"{self.request.method} {shown_address(self.request.url)}"

    def key(self) -> str:
        body = hashlib.sha256(self.request.post_data_buffer or b"").hexdigest()
        return f"{self.request.method} {identity(self.request.url)} {body}"


class Traffic:
    """The requests of one page, in the order in which they were sent."""

    def __init__(self, page: Page) -> None:
        self._page = page
        self._open: set[Request] = set()
        self._last = time.monotonic()
        self.log: list[Sent] = []
        self._by_request: dict[Request, Sent] = {}
        self._gone = 0  # what was sent before this position belongs to a document that is gone
        self._marks: dict[str, int] = {}
        page.on("request", self._begin)
        page.on("requestfinished", self._end)
        page.on("requestfailed", self._lost)
        page.on("response", self._answer)
        page.on("framenavigated", self._moved)

    # ---- events ----

    def _begin(self, request: Request) -> None:
        if request.resource_type in _IGNORED:
            return
        self._last = time.monotonic()
        self._open.add(request)
        if request.resource_type in _DATA:
            sent = Sent(request)
            self.log.append(sent)
            self._by_request[request] = sent

    def _answer(self, response: Response) -> None:
        sent = self._by_request.get(response.request)
        if sent is not None:
            sent.status = response.status
            sent.type = media_type(response.headers.get("content-type", ""))

    def _end(self, request: Request) -> None:
        self._last = time.monotonic()
        self._open.discard(request)
        sent = self._by_request.get(request)
        if sent is not None:
            sent.done_at = self._last
            if 300 <= sent.status < 400 and sent.status != 304:
                sent.state = "moved"  # the next hop is a request of its own
            else:
                sent.state = "ok" if 200 <= sent.status < 400 else "failed"

    def _lost(self, request: Request) -> None:
        """Blocked, broken off or given up by the page itself, e.g. after its own time limit."""
        self._last = time.monotonic()
        self._open.discard(request)
        sent = self._by_request.get(request)
        if sent is not None:
            sent.state = "failed"

    def _moved(self, frame: Frame) -> None:
        """The address changed. Only a document that was really loaded ends the old one."""
        if frame != self._page.main_frame:
            return
        for at in range(len(self.log) - 1, self._gone - 1, -1):
            request = self.log[at].request
            if request.is_navigation_request() and request.frame == frame:
                if request.url.split("#")[0] == frame.url.split("#")[0]:
                    self._gone = at
                    old = {s.request for s in self.log[:at]}
                    self._open -= old
                return

    # ---- questions ----

    def begin(self, step_id: str) -> None:
        """A step is about to act on the page."""
        self._marks[step_id] = len(self.log)
        self.touch()

    def mark(self, step_id: str) -> int:
        return self._marks.get(step_id, len(self.log))

    def document(self) -> list[Sent]:
        """The requests of the document that is showing, its own first."""
        return self.log[self._gone :]

    def failures(self) -> list[Sent]:
        """Failed requests of this document that were not repeated successfully since."""
        bad: dict[str, Sent] = {}
        for sent in self.document():
            if sent.state == "failed":
                bad[sent.key()] = sent
            elif sent.state == "ok":
                bad.pop(sent.key(), None)
        return list(bad.values())

    def loading(self) -> bool:
        """Whether data is on its way. What takes this long is a line kept open, not a list."""
        now = time.monotonic()
        return any(s.state == "open" and now - s.sent_at < OPEN_SECONDS for s in self.document())

    def quiet(self) -> bool:
        return not self._open and time.monotonic() - self._last >= QUIET_SECONDS

    def wait(self, deadline: float, done: Callable[[], bool]) -> bool:
        """Until ``done``; False once the page is quiet without it, or at the deadline."""
        while True:
            quiet = self.quiet()  # what arrived before this moment counts, so ask it first
            if done():
                return True
            # Asked again: a busy page may have started a request while it was looked at.
            if (quiet and self.quiet()) or time.monotonic() >= deadline:
                return False
            self.pause()

    def pause(self) -> None:
        self._page.wait_for_timeout(_POLL_MS)

    def touch(self) -> None:
        """Start a new quiet period."""
        self._last = time.monotonic()


class Loaded:
    """Whether what the table shows is the answer to the last query."""

    def __init__(
        self,
        traffic: Traffic,
        evidence: Evidence | None,
        queries: tuple[QueryPost, ...] = (),
        inputs: Mapping[str, Any] | None = None,
    ) -> None:
        self._traffic = traffic
        self._queries = queries
        self._inputs = inputs or {}
        self._known: dict[Request, int | None] = {}
        self._answers = evidence.answers if evidence is not None else ()
        self.strict = evidence is not None

    def _query(self, sent: Sent) -> int | None:
        """Which confirmed query a write is."""
        if sent.request not in self._known:
            self._known[sent.request] = which(self._queries, sent.request, self._inputs)
        return self._known[sent.request]

    def _identity(self, sent: Sent) -> str:
        at = self._query(sent) if sent.write else None
        if at is None:
            return f"{sent.write} {identity(sent.request.url)}"
        return query_identity(self._queries[at], sent.request)

    def missing(self) -> list[Answer]:
        """The recorded answers that did not come again since the step they came after."""
        log = self._traffic.log

        def fits(answer: Answer, i: int) -> bool:
            sent = log[i]
            return (
                i >= self._traffic.mark(answer.after)
                and sent.state == "ok"
                and (sent.type == answer.type or (sent.status == 304 and not sent.type))
                and (
                    not sent.write and is_for(answer, sent.request.url)
                    if answer.post is None
                    else sent.write and self._query(sent) == answer.post
                )
            )

        return unmatched(self._answers, len(log), fits)

    def asked(self, since: int, *, counted: bool) -> bool:
        """Whether the page asked for another part of the list since then.

        A request that was made before, or while recording the first page, is a page that keeps a
        running state up to date.
        """
        log = self._traffic.log
        if not self.strict:
            return len(log) > since
        before = {self._identity(s) for s in log[:since]}
        # A list that came with the document itself has no address of its own yet. Any request may
        # be for its next page then, which is safe only when a total tells whether all was read.
        in_document = counted and all(a.type == "text/html" for a in self._answers)

        def another(sent: Sent) -> bool:
            url = sent.request.url
            if self._identity(sent) in before:
                return False
            if sent.write:
                at = self._query(sent)
                return at is not None and any(a.post == at for a in self._answers)
            if any(a.post is None and is_for(a, url) for a in self._answers):
                return False
            return (
                not self._answers
                or in_document
                or sent.request.is_navigation_request()
                or any(a.post is None and same_address(a, url) for a in self._answers)
            )

        return any(map(another, log[since:]))

    def answered(self, since: float) -> bool:
        """Whether anything at all was answered since that moment."""
        return any(s.done_at >= since for s in self._traffic.document())

    def _broken(self) -> list[str]:
        # An address that never answered while recording (a counter, a picture of the day) says
        # nothing about the list. A blocked write may well be the query itself.
        return sorted(
            {
                s.address()
                for s in self._traffic.failures()
                if not self._answers
                or s.write
                or any(same_address(a, s.request.url) for a in self._answers)
            }
        )

    def settle(self, deadline: float, *, all_answers: bool = True) -> None:
        """Until the page has loaded what it should, or an IncompleteError."""
        while True:
            missing = self.missing() if all_answers else []
            if self._traffic.quiet() and not missing:
                break
            if broken := self._broken_for_good():
                raise IncompleteError(f"a request failed or was blocked: {', '.join(broken)}")
            if time.monotonic() >= deadline:
                if missing:
                    urls = sorted({a.url for a in missing})
                    raise IncompleteError(f"no good answer from {', '.join(urls)}")
                raise IncompleteError("the page is still loading")
            self._traffic.pause()
        if broken := self._broken():
            raise IncompleteError(f"a request failed or was blocked: {', '.join(broken)}")

    def _broken_for_good(self) -> list[str]:
        # While the page is busy a failed request may still be repeated.
        return self._broken() if self._traffic.quiet() else []


def at_end(next_button: Locator) -> bool:
    return bool(next_button.evaluate(_AT_END_JS))


def settled_rows(loaded: Loaded, traffic: Traffic, read: Callable[[], Rows], limit: float) -> Rows:
    """The rows of the page that is showing, once it has finished loading."""
    deadline = time.monotonic() + limit
    while True:
        loaded.settle(deadline)
        # No row can mean "none", "not yet" or "something went wrong", and nothing tells them apart.
        problem = IncompleteError("the table has no rows")
        try:
            if rows := read():
                return rows
        except OtherVersionError as exc:
            problem = exc
        if time.monotonic() >= deadline:
            raise problem
        traffic.pause()


def repeats(before: Rows, more: Rows) -> bool:
    """Whether the next page has a row of an earlier one again, perhaps with another row number."""

    def number(column: str) -> bool:
        cells = [row.get(column) for row in more]
        return before[0].get(column) == "1" and any(
            cells == [str(first + i) for i in range(len(more))] for first in (1, len(before) + 1)
        )

    kept = [c for c in more[0] if not number(c)] or list(more[0])
    earlier = [[row.get(c) for c in kept] for row in before]
    return any([row[c] for c in kept] in earlier for row in more)


def rows_after_click(
    loaded: Loaded,
    traffic: Traffic,
    click: Callable[[], Any],
    read: Callable[[], Rows],
    before: Rows,
    page_no: int,
    total: int | None,
    limit: float,
) -> Rows | None:
    """The rows of the next page; None when the button did nothing, which is how some pagers end."""
    started = len(traffic.log)
    clicked = time.monotonic()
    click()
    deadline = clicked + limit
    traffic.touch()
    while True:
        asked = loaded.asked(started, counted=total is not None)
        loaded.settle(deadline, all_answers=False)
        try:
            rows = read()
        except OtherVersionError:
            if time.monotonic() >= deadline:
                raise
            traffic.pause()
            continue
        if not asked and loaded.asked(started, counted=total is not None):
            continue  # just now: these rows are older than the answer
        now = time.monotonic()
        # Rows also change by themselves, e.g. a running state. So a pager gets its time to ask.
        waited = now - clicked >= min(PAGER_SECONDS, limit)
        if waited and rows and not asked and loaded.strict and total is None:
            raise IncompleteError("the next page was not asked for, and no total tells the end")
        # Something else was answered meanwhile, so nobody knows what changed the rows.
        unsure = loaded.strict and not asked and loaded.answered(clicked)
        if rows and rows != before and (waited or (asked and not loaded.strict)) and not unsure:
            return rows
        if waited and rows == before and not asked:
            return None
        if now >= deadline:
            raise IncompleteError(f"page {page_no} did not load")
        traffic.pause()


#: The number in "共 25 条" or "Total 25" closest around the table; null when there is none or when
#: several say different things.
_TOTAL_JS = r"""el => {
  const says = /共\s*([\d,]+)\s*(?:条|行|项)|\btotal:?\s*([\d,]+)/gi;
  for (let e = el; e; e = e.parentElement) {
    const found = new Set([...(e.innerText || '').matchAll(says)]
      .map(m => Number((m[1] || m[2]).replaceAll(',', ''))));
    if (found.size) return found.size === 1 ? [...found][0] : null;
  }
  return null;
}"""


def stated_total(table: Locator) -> int | None:
    """How many rows the page itself says the list has."""
    total = table.evaluate(_TOTAL_JS)
    return None if total is None else int(total)
