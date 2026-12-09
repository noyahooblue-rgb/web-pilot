"""Deterministic locator pre-match for healing (WB4). Stub: behaviour comes with the fix."""

from __future__ import annotations

from dataclasses import dataclass

from web_pilot.flow import FlowStep
from web_pilot.snapshot import InteractiveElement, PageSnapshot

DEFAULT_MIN_SCORE = 0.85
DEFAULT_MIN_MARGIN = 0.10


@dataclass(frozen=True)
class HeuristicMatch:
    element: InteractiveElement
    score: float
    runner_up: float


def propose_locator(
    step: FlowStep,
    snapshot: PageSnapshot,
    danger_keywords: tuple[str, ...],
    *,
    min_score: float = DEFAULT_MIN_SCORE,
    min_margin: float = DEFAULT_MIN_MARGIN,
) -> HeuristicMatch | None:
    raise NotImplementedError
