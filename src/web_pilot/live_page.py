"""Pages that load their content by script: wait for it, never take a part for the whole."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from playwright.sync_api import Locator, Page, Request, Response

#: No request in flight and none started for this long: the page has loaded what it wanted to.
QUIET_SECONDS = 0.5
_POLL_MS = 50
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


class Traffic:
    """The requests of one page."""

    def __init__(self, page: Page) -> None:
        self._page = page
        self._open: set[Request] = set()
        self._last = time.monotonic()
        self.started = 0
        #: Addresses that failed or were blocked and have not answered well since.
        self.failed: set[str] = set()
        page.on("request", self._begin)
        page.on("requestfinished", self._end)
        page.on("requestfailed", self._lost)
        page.on("response", self._answer)

    def _begin(self, request: Request) -> None:
        if request.resource_type in _IGNORED:
            return
        self._last = time.monotonic()
        if request.is_navigation_request() and request.frame == self._page.main_frame:
            self.failed.clear()  # another document: nothing of the old one will show
            self._open.clear()
        self._open.add(request)
        if request.resource_type in _DATA:
            self.started += 1

    def _end(self, request: Request) -> None:
        self._last = time.monotonic()
        self._open.discard(request)

    def _lost(self, request: Request) -> None:
        self._end(request)
        # ERR_ABORTED: the page itself gave it up, for a newer query or by moving on.
        if request.resource_type in _DATA and "ERR_ABORTED" not in (request.failure or ""):
            self.failed.add(_address(request))

    def _answer(self, response: Response) -> None:
        if response.request.resource_type not in _DATA:
            return
        if response.status >= 400:
            self.failed.add(_address(response.request))
        else:
            self.failed.discard(_address(response.request))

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

    def settle(self, deadline: float) -> None:
        """Until the page is quiet with everything it asked for, or an IncompleteError."""
        self.wait(deadline, lambda: False)
        if not self.quiet():
            raise IncompleteError("the page is still loading")
        if self.failed:
            # What shows may be empty or left over from before the last action.
            raise IncompleteError(
                f"a request of the page failed or was blocked: {', '.join(sorted(self.failed))}"
            )


def _address(request: Request) -> str:
    return f"{request.method} {request.url.split('?')[0]}"


def at_end(next_button: Locator) -> bool:
    return bool(next_button.evaluate(_AT_END_JS))


def settled_rows(traffic: Traffic, read: Callable[[], Rows], timeout_s: float) -> Rows:
    """The rows of the page that is showing, once it has finished loading."""
    deadline = time.monotonic() + timeout_s
    traffic.settle(deadline)
    while not (rows := read()):
        # No row can mean "none", "not yet" or "something went wrong", and nothing tells them apart.
        if time.monotonic() >= deadline:
            raise IncompleteError("the table has no rows")
        traffic.pause()
        traffic.settle(deadline)
    return rows


def rows_after_click(
    traffic: Traffic,
    click: Callable[[], Any],
    read: Callable[[], Rows],
    before: Rows,
    page_no: int,
    timeout_s: float,
) -> Rows | None:
    """The rows of the next page; None when the button did nothing, which is how some pagers end."""
    started = traffic.started
    click()
    clicked = time.monotonic()
    deadline = clicked + timeout_s
    traffic.touch()
    traffic.settle(deadline)
    while (rows := read()) == before or not rows:
        now = time.monotonic()
        if rows and traffic.started == started and now - clicked >= min(PAGER_SECONDS, timeout_s):
            return None
        if now >= deadline:
            raise IncompleteError(f"page {page_no} did not load")
        traffic.pause()
        traffic.settle(deadline)
    return rows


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
