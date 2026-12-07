"""Minimal sequential flow chain: feed outputs of flow A into inputs of flow B (W-08).

Per spec §0 & §5: strictly sequential execution (no branching, no parallelism, no scheduling).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from web_pilot.credentials import CredentialProvider
from web_pilot.engine import ReasonCode, RunResult, run
from web_pilot.flow import load_flow

_CHAIN_EXPR_RE = re.compile(r"\{([a-zA-Z0-9_.-]+(?:\[\d+\])?(?:\.[a-zA-Z0-9_\u4e00-\u9fff-]+)*)\}")


@dataclass(frozen=True)
class ChainStepSpec:
    id: str
    flow: str
    inputs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ChainDefinition:
    name: str
    steps: tuple[ChainStepSpec, ...]


@dataclass
class ChainStepResult:
    step_id: str
    flow_name: str
    run_result: RunResult


@dataclass
class ChainResult:
    status: str  # passed | failed | blocked | human_needed
    reason: ReasonCode
    steps: list[ChainStepResult] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)
    failed_step_id: str | None = None
    error: str = ""


def load_chain(path: Path | str) -> ChainDefinition:
    p = Path(path)
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("chain YAML root must be a mapping")
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError("chain YAML requires non-empty 'name'")
    raw_steps = raw.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("chain YAML requires non-empty 'steps' list")

    seen: set[str] = set()
    steps: list[ChainStepSpec] = []
    for idx, item in enumerate(raw_steps):
        if not isinstance(item, dict):
            raise ValueError(f"chain step[{idx}] must be a mapping")
        sid = str(item.get("id", "")).strip()
        fpath = str(item.get("flow", "")).strip()
        if not sid or not fpath:
            raise ValueError(f"chain step[{idx}] requires 'id' and 'flow'")
        if sid in seen:
            raise ValueError(f"duplicate chain step id: '{sid}'")
        seen.add(sid)
        raw_inputs = item.get("inputs") or {}
        if not isinstance(raw_inputs, dict):
            raise ValueError(f"chain step '{sid}' inputs must be a mapping")
        inputs = {str(k): str(v) for k, v in raw_inputs.items()}
        steps.append(ChainStepSpec(id=sid, flow=fpath, inputs=inputs))

    return ChainDefinition(name=name, steps=tuple(steps))


def _lookup_path(root: dict[str, Any], expr: str) -> Any:
    """Resolve dotted + indexed path like 'step_list.rows[0].名称'."""
    parts = expr.split(".")
    cur: Any = root
    for part in parts:
        m = re.fullmatch(r"([a-zA-Z0-9_\u4e00-\u9fff-]+)(?:\[(\d+)\])?", part)
        if not m:
            raise KeyError(f"invalid chain reference '{expr}'")
        key, idx_str = m.group(1), m.group(2)
        if not isinstance(cur, dict) or key not in cur:
            raise KeyError(f"missing key '{key}' in chain reference '{expr}'")
        cur = cur[key]
        if idx_str is not None:
            idx = int(idx_str)
            if not isinstance(cur, list) or idx >= len(cur):
                raise KeyError(f"index [{idx}] out of range in chain reference '{expr}'")
            cur = cur[idx]
    return cur


def _resolve_chain_template(
    template: str,
    *,
    chain_inputs: dict[str, Any],
    step_outputs: dict[str, dict[str, Any]],
) -> Any:
    context: dict[str, Any] = dict(chain_inputs)
    context.update(step_outputs)

    # Full-string reference preserves raw type (or converts cleanly to str)
    full = _CHAIN_EXPR_RE.fullmatch(template.strip())
    if full is not None:
        return _lookup_path(context, full.group(1))

    def _repl(match: re.Match[str]) -> str:
        val = _lookup_path(context, match.group(1))
        return str(val)

    return _CHAIN_EXPR_RE.sub(_repl, template)


def run_chain(
    chain_path: Path | str,
    *,
    inputs: dict[str, Any] | None = None,
    creds: CredentialProvider | None = None,
    workdir: Path | str,
    headless: bool = True,
    timeout_ms: int = 8000,
    confirm_hook: Callable[[str, str, str], bool] | None = None,
) -> ChainResult:
    """Execute a ChainDefinition strictly sequentially, feeding outputs forward."""
    cp = Path(chain_path)
    chain = load_chain(cp)
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    base_inputs = dict(inputs or {})
    collected_outputs: dict[str, dict[str, Any]] = {}
    step_results: list[ChainStepResult] = []

    for cstep in chain.steps:
        flow_file = Path(cstep.flow)
        if not flow_file.is_absolute():
            flow_file = (cp.parent / flow_file).resolve()
        flow = load_flow(flow_file)

        resolved_inputs: dict[str, Any] = {}
        try:
            for k, tmpl in cstep.inputs.items():
                resolved_inputs[k] = _resolve_chain_template(
                    tmpl,
                    chain_inputs=base_inputs,
                    step_outputs=collected_outputs,
                )
        except KeyError as exc:
            return ChainResult(
                status="failed",
                reason=ReasonCode.INVALID_FLOW,
                steps=step_results,
                outputs=dict(collected_outputs),
                failed_step_id=cstep.id,
                error=f"chain input mapping failed at '{cstep.id}': {exc}",
            )

        step_wd = wd / cstep.id
        res = run(
            flow,
            resolved_inputs,
            creds,
            step_wd,
            headless=headless,
            timeout_ms=timeout_ms,
            confirm_hook=confirm_hook,
        )
        step_results.append(ChainStepResult(step_id=cstep.id, flow_name=flow.name, run_result=res))
        if res.status != "passed":
            return ChainResult(
                status=res.status,
                reason=res.reason,
                steps=step_results,
                outputs=dict(collected_outputs),
                failed_step_id=cstep.id,
                error=res.error,
            )
        collected_outputs[cstep.id] = dict(res.outputs)

    return ChainResult(
        status="passed",
        reason=ReasonCode.OK,
        steps=step_results,
        outputs=dict(collected_outputs),
    )
