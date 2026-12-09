"""Browser pool (WB3b). Stub: behaviour comes with the fix."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

BrowserSource = Callable[[], Any]


class PoolError(RuntimeError):
    pass


class PoolClosedError(PoolError):
    pass


class PoolBusyError(PoolError):
    pass


class PoolThreadError(PoolError):
    pass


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
        self.headless = headless
        self.launches = 0

    @property
    def is_running(self) -> bool:
        return False

    def usable_for(self, headless: bool) -> bool:
        raise NotImplementedError

    @contextmanager
    def lease(self) -> Iterator[Any]:
        raise NotImplementedError
        yield

    def reap(self) -> bool:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError
