"""Evidence screenshot policy and masked screenshots (WB2b). Stub: behaviour comes with the fix."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

SCREENSHOT_MODES = ("all", "key", "none")


def resolve_screenshot_mode(level: str, configured: str | None, *, debug: bool = False) -> str:
    raise NotImplementedError


def take_screenshot(page: Any, path: Path, *, secrets: Iterable[str] = ()) -> None:
    page.screenshot(path=str(path))
