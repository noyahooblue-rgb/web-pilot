"""HTTP fast path for readonly flows (WB5). Stub: behaviour comes with the fix."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

MAX_REDIRECTS = 5
MAX_BODY_BYTES = 5 * 1024 * 1024


class FastPathBlocked(RuntimeError):
    """The request must not be made at all."""


class FastPathFallback(RuntimeError):
    """The fast path cannot answer this faithfully: run the flow in the browser instead."""


@dataclass(frozen=True)
class FastResponse:
    url: str
    status: int
    content_type: str
    body: bytes


def fast_path_available() -> bool:
    raise NotImplementedError


def cookie_header_for(
    url: str, cookies: list[dict[str, Any]], *, now: float | None = None
) -> str:
    raise NotImplementedError


class FastHttpClient:
    def __init__(
        self,
        allowed_sites: tuple[str, ...],
        *,
        cookies: list[dict[str, Any]] | None = None,
        danger_keywords: tuple[str, ...] = (),
        timeout: float = 10.0,
        clock: Any = time.time,
    ) -> None:
        raise NotImplementedError

    def get(self, url: str) -> FastResponse:
        raise NotImplementedError
