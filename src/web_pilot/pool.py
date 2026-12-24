"""Resident headless browser (WP-O1, WQ5).

What is shared and what is not
------------------------------
The pool keeps ONE browser process. Everything that carries state or security lives on the
BrowserContext that the engine creates for each run and closes when the run ends: cookies, the
storageState, the network guard, the login and human allowances. Nothing in this module touches
them, so a run cannot see or inherit anything from the previous one.

Limits
------
* ``max_contexts``: how many runs may hold the browser at once. One more fails at once with
  PoolBusyError instead of queueing.
* ``idle_ttl_seconds``: an unused browser is closed by :meth:`BrowserPool.reap` (and on the next
  lease). There is no background thread: Playwright's sync API belongs to the thread that
  started it, so the owner calls ``reap()`` from its own loop.
* A dead browser (``is_connected()`` is false) is dropped and replaced on the next lease.
* ``atexit`` closes an owned browser.

Headless only. A run that needs a person at the window (second factor, QR, debug) starts its own
visible browser, see :func:`web_pilot.engine._select_pool`.

External browser
----------------
``browser_source`` is called whenever the pool needs a browser. It can return a browser the
pool did not start (for example one living in the operator's desktop session). The pool then
never closes it; it only asks the source again when the browser it got has disconnected.
Start it for the flows alone and with the arguments ``engine._BROWSER_ARGS``: without them a page
in Chrome 128 can send a write past the readonly guard.
"""

from __future__ import annotations

import atexit
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from playwright.sync_api import Browser, Playwright, sync_playwright

BrowserSource = Callable[[], Browser]


class PoolError(RuntimeError):
    """Base class of pool failures."""


class PoolClosedError(PoolError):
    """The pool was closed."""


class PoolBusyError(PoolError):
    """All context slots are taken."""


class PoolThreadError(PoolError):
    """Playwright's sync API cannot be used from a thread other than the one that started it."""


class BrowserPool:
    def __init__(
        self,
        *,
        headless: bool = True,
        max_contexts: int = 2,
        idle_ttl_seconds: float = 600.0,
        browser_source: BrowserSource | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_contexts < 1:
            raise ValueError("max_contexts must be at least 1")
        self.headless = headless
        self.launches = 0  # browsers this pool started itself
        self._max = max_contexts
        self._ttl = idle_ttl_seconds
        self._source = browser_source
        self._clock = clock
        self._lock = threading.RLock()
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self._active = 0
        self._last_used = clock()
        self._closed = False
        self._owner: int | None = None
        self._atexit_registered = False

    # -- state --------------------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._browser is not None and self._browser.is_connected()

    def usable_for(self, headless: bool) -> bool:
        """A pool only serves runs of its own kind (headless or headed)."""
        return (not self._closed) and headless == self.headless

    # -- leasing ------------------------------------------------------------------------------
    @contextmanager
    def lease(self) -> Iterator[Browser]:
        """Hold the browser for one run. The caller creates and closes its own context."""
        with self._lock:
            if self._closed:
                raise PoolClosedError("browser pool is closed")
            self._check_thread()
            if self._active >= self._max:
                raise PoolBusyError(f"all {self._max} browser slots are in use")
            self._expire_if_idle()
            browser = self._ensure_browser()
            self._active += 1
        try:
            yield browser
        finally:
            with self._lock:
                self._active -= 1
                self._last_used = self._clock()

    def reap(self) -> bool:
        """Close an owned browser that has been idle for the TTL. True if one was closed."""
        with self._lock:
            return self._expire_if_idle()

    def close(self) -> None:
        """Close what the pool owns (an external browser is left alone). Safe to repeat."""
        with self._lock:
            self._closed = True
            self._drop_browser()
            if self._atexit_registered:
                atexit.unregister(self.close)
                self._atexit_registered = False

    # -- internals ----------------------------------------------------------------------------
    def _check_thread(self) -> None:
        me = threading.get_ident()
        if self._owner is None:
            self._owner = me
        elif self._owner != me:
            raise PoolThreadError(
                "the browser pool belongs to the thread that first used it; "
                "Playwright's sync API cannot cross threads"
            )

    def _expire_if_idle(self) -> bool:
        if self._source is not None or self._browser is None or self._active > 0:
            return False
        if self._clock() - self._last_used <= self._ttl:
            return False
        self._drop_browser()
        return True

    def _ensure_browser(self) -> Browser:
        if self._browser is not None and not self._browser.is_connected():
            self._drop_browser()
        if self._browser is None:
            if self._source is not None:
                self._browser = self._source()
            else:
                from web_pilot.engine import _launch_chromium

                if self._pw is None:
                    self._pw = sync_playwright().start()
                self._browser = _launch_chromium(self._pw, headless=self.headless)
                self.launches += 1
            if not self._atexit_registered:
                atexit.register(self.close)
                self._atexit_registered = True
        return self._browser

    def _drop_browser(self) -> None:
        browser, self._browser = self._browser, None
        owned = self._source is None
        if browser is not None and owned:
            try:
                browser.close()
            except Exception:
                pass
        if owned and self._pw is not None:
            pw, self._pw = self._pw, None
            try:
                pw.stop()
            except Exception:
                pass

