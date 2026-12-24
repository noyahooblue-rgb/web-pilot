"""Pages that load their content by script: wait for it, never take a part for the whole."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from playwright.sync_api import Locator, Page, Request, Response

#: No request in flight and none started for this long: the page has loaded what it wanted to.
QUIET_SECONDS = 0.5
_POLL_MS = 50
#: Kinds of request that stay open for as long as the page does.
_ENDLESS = frozenset({"eventsource", "websocket", "media", "ping"})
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
        self.failed = 0
        page.on("request", self._begin)
        page.on("requestfinished", self._end)
        page.on("requestfailed", self._lost)
        page.on("response", self._answer)

    def _begin(self, request: Request) -> None:
        if request.resource_type in _ENDLESS:
            return
        self._last = time.monotonic()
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
            self.failed += 1

    def _answer(self, response: Response) -> None:
        if response.status >= 400 and response.request.resource_type in _DATA:
            self.failed += 1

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

    def begin(self) -> None:
        """Something is about to be done to the page; what failed before it no longer matters."""
        self.failed = 0
        self.touch()

    def settle(self, deadline: float) -> None:
        self.wait(deadline, lambda: False)


def at_end(next_button: Locator) -> bool:
    return bool(next_button.evaluate(_AT_END_JS))


def settled_rows(traffic: Traffic, read: Callable[[], Rows], timeout_s: float) -> Rows:
    """The rows of the page that is showing, once it has finished loading."""
    traffic.settle(time.monotonic() + timeout_s)
    if traffic.failed:
        # What shows may be empty or left over from before the last action.
        raise IncompleteError("a request of the page failed or was blocked, the table may be old")
    return read()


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
    deadline = time.monotonic() + timeout_s
    traffic.touch()  # some pagers wait a moment before they ask
    traffic.settle(deadline)
    while (rows := read()) == before:
        if traffic.started == started:
            return None
        if time.monotonic() >= deadline:
            raise IncompleteError(f"page {page_no} did not load, the one before it still shows")
        traffic.pause()
    return rows
