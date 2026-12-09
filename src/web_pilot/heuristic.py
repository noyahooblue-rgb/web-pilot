"""Deterministic locator pre-match for healing (WP-O2, WQ3).

Before the model is asked, a readonly flow whose failed step names its target by role and
accessible name gets one cheap attempt: is there exactly one element of the SAME role whose
name is nearly the old name? If so, the heal continues with that element as the new locator,
through the very same checks, verification run and pending file as a model proposal. A person
still has to adopt it.

Rules, none of them configurable downwards:
* the role must be identical, otherwise the element is not a candidate;
* the best normalised-name similarity must reach ``DEFAULT_MIN_SCORE`` and lead the runner-up by
  ``DEFAULT_MIN_MARGIN``; thresholds can be raised, never lowered;
* a best match whose name contains a danger word is dropped, not replaced by the runner-up;
* only the locator candidates of the failed step may change (the caller enforces this by
  building a patch that carries nothing else).

The snapshot has no landmark or original-position information, so unlike the design sketch the
score is name similarity only; the ambiguity margin is what protects against look-alikes.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from difflib import SequenceMatcher

from web_pilot.flow import FlowStep, matches_danger_keyword
from web_pilot.snapshot import InteractiveElement, PageSnapshot

DEFAULT_MIN_SCORE = 0.85
DEFAULT_MIN_MARGIN = 0.10


@dataclass(frozen=True)
class HeuristicMatch:
    element: InteractiveElement
    score: float
    runner_up: float


def check_thresholds(min_score: float, min_margin: float) -> None:
    """Thresholds may be raised, never lowered below the defaults."""
    if min_score < DEFAULT_MIN_SCORE or min_margin < DEFAULT_MIN_MARGIN:
        raise ValueError(
            f"heuristic thresholds may not go below the defaults "
            f"(score >= {DEFAULT_MIN_SCORE}, margin >= {DEFAULT_MIN_MARGIN})"
        )
    if min_score > 1.0:
        raise ValueError("heuristic min_score cannot exceed 1.0")


def _normalise(text: str) -> str:
    """Case-folded text without spaces, punctuation, symbols and control characters."""
    kept = [ch for ch in text.casefold() if unicodedata.category(ch)[0] not in "PSZC"]
    return "".join(kept)


def _similarity(a: str, b: str) -> float:
    left, right = _normalise(a), _normalise(b)
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right).ratio()


def _expected_role_and_name(step: FlowStep) -> tuple[str, str] | None:
    for cand in step.target:
        if cand.strategy == "role" and cand.role and cand.name:
            return cand.role, cand.name
    return None


def propose_locator(
    step: FlowStep,
    snapshot: PageSnapshot,
    danger_keywords: tuple[str, ...],
    *,
    min_score: float = DEFAULT_MIN_SCORE,
    min_margin: float = DEFAULT_MIN_MARGIN,
) -> HeuristicMatch | None:
    """The one element that very probably is the renamed target of ``step``, or None."""
    check_thresholds(min_score, min_margin)
    expected = _expected_role_and_name(step)
    if expected is None:
        return None
    role, name = expected
    scored = sorted(
        (
            (_similarity(name, el.name), el)
            for el in snapshot.elements
            if el.role == role and not el.disabled
        ),
        key=lambda pair: pair[0],
        reverse=True,
    )
    if not scored:
        return None
    best_score, best = scored[0]
    runner_up = scored[1][0] if len(scored) > 1 else 0.0
    if best_score < min_score or best_score - runner_up < min_margin:
        return None
    if matches_danger_keyword(best.name, danger_keywords) is not None:
        return None  # dropped whole, never "the next best"
    return HeuristicMatch(element=best, score=round(best_score, 4), runner_up=round(runner_up, 4))
