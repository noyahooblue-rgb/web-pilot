"""Evidence screenshot policy and masked screenshots (WQ1, P2-WP1).

Policy
------
``all``   before and after screenshot of every step.
``key``   readonly default. Steps that change the page (navigation, clicks, form input), the last
          step, and every step that did not pass get an "after" screenshot. In a write-level flow
          the write steps also get a "before" screenshot. A successful read step is recorded as a
          scrubbed text excerpt plus its SHA-256 instead of a picture.
``none``  benchmarks only. Refused for write-level flows, loud warning otherwise.

Write flows default to ``all``, and so does any headed (debug) run.

Masking
-------
Every screenshot goes through :func:`take_screenshot`, which paints password inputs, inputs
whose value contains a known secret and contenteditable areas whose text contains one solid
black before the picture is taken, in the page and in every frame of it. The marks that
select them are removed again in a ``finally`` block.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from pathlib import Path
from typing import Any

logger = logging.getLogger("web_pilot.evidence")

SCREENSHOT_MODES: tuple[str, ...] = ("all", "key", "none")

#: Actions that only read the page. Their success is evidenced by a text digest in key mode.
READ_ONLY_ACTIONS: frozenset[str] = frozenset({"read_text", "read_table", "assert", "wait_for"})

MASK_ATTR = "data-wp-mask"
MASK_COLOR = "#000000"

_MARK_JS = """(secrets) => {
  const hasSecret = (text) => !!text && secrets.some(s => text.includes(s));
  for (const el of document.querySelectorAll('input, textarea')) {
    const v = typeof el.value === 'string' ? el.value : '';
    if (el.type === 'password' || hasSecret(v)) el.setAttribute('data-wp-mask', '1');
  }
  for (const el of document.querySelectorAll('[contenteditable]')) {
    if (el.isContentEditable && hasSecret(el.innerText)) el.setAttribute('data-wp-mask', '1');
  }
}"""

_UNMARK_JS = """() => {
  for (const el of document.querySelectorAll('[data-wp-mask]')) {
    el.removeAttribute('data-wp-mask');
  }
}"""


def resolve_screenshot_mode(level: str, configured: str | None, *, debug: bool = False) -> str:
    """Effective evidence mode for a run.

    ``configured`` is the flow's (or caller's) explicit choice. ``debug`` is a headed run.
    Raises ValueError for an unknown mode and for ``none`` on a write-level flow.
    """
    if configured is not None and configured not in SCREENSHOT_MODES:
        raise ValueError(f"unknown evidence_screenshots mode: {configured!r}")
    if level == "write" and configured == "none":
        raise ValueError("evidence_screenshots 'none' is not allowed for write-level flows")
    if debug:
        return "all"
    mode = configured or ("all" if level == "write" else "key")
    if mode == "none":
        logger.warning(
            "evidence_screenshots is 'none': no screenshots will be kept. "
            "This setting is for benchmarks only."
        )
    return mode


def wants_before(mode: str, level: str, action: str) -> bool:
    """Should a screenshot be taken before the step runs?"""
    if mode == "all":
        return True
    return mode == "key" and level == "write" and action not in READ_ONLY_ACTIONS


def wants_after(mode: str, action: str, *, passed: bool, is_last: bool) -> bool:
    """Should a screenshot be taken once the step has finished?"""
    if mode == "all":
        return True
    if mode == "none":
        return False
    return (not passed) or is_last or action not in READ_ONLY_ACTIONS


def take_screenshot(
    page: Any,
    path: Path,
    *,
    secrets: Iterable[str] = (),
    full_page: bool = False,
) -> None:
    """Screenshot ``page`` to ``path`` with credential inputs painted over.

    Fails closed: if the masking marks cannot be placed, no picture is taken and the error
    propagates. The marks are removed again whatever happens.
    """
    secret_list = sorted({s for s in secrets if s and len(s) >= 2})
    frames = list(page.frames)  # the main frame and every (i)frame, same-origin or not
    marked: list[Any] = []
    try:
        for frame in frames:
            try:
                frame.evaluate(_MARK_JS, secret_list)
            except Exception:
                if frame is page.main_frame:
                    raise  # fail closed: no marks on the page itself, no picture
                continue  # a detached or not yet loaded child frame has nothing to show
            marked.append(frame)
        page.screenshot(
            path=str(path),
            full_page=full_page,
            mask=[frame.locator(f"[{MASK_ATTR}]") for frame in marked],
            mask_color=MASK_COLOR,
        )
    finally:
        for frame in marked:
            try:
                frame.evaluate(_UNMARK_JS)
            except Exception:
                pass
