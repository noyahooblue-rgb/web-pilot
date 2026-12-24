"""AI-assisted self-healing for failed flows with human-in-the-loop proposal adoption (W-07)."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from playwright.sync_api import BrowserContext, Page

from web_pilot.credentials import CredentialProvider, collect_secrets
from web_pilot.engine import (
    ReasonCode,
    RunResult,
    _execute_step,
    _is_site_allowed,
    _resolve_locator,
    browser_session,
    run,
)
from web_pilot.evidence import take_screenshot
from web_pilot.flow import (
    FlowDefinition,
    FlowStep,
    FlowValidationError,
    LocatorCandidate,
    diff_flows,
    load_flow,
    matches_danger_keyword,
    validate_flow_data,
)
from web_pilot.heuristic import check_thresholds, propose_locator
from web_pilot.live_page import Traffic
from web_pilot.llm import (
    ModelAuditEntry,
    ModelCallError,
    ModelConfig,
    ModelNotConfiguredError,
    OpenAICompatClient,
)
from web_pilot.net_guard import install_readonly_guard
from web_pilot.sanitize import sanitize_error, scrub_secrets
from web_pilot.site_gate import close_gated, new_gated_context
from web_pilot.snapshot import PageSnapshot, capture_page_snapshot

_HEAL_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "propose_patch",
            "description": (
                "Propose a minimal flow patch for the failed step (and optional pre-step "
                "such as closing a modal, or necessary follow-up step adjustments)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "element_id": {
                        "type": "integer",
                        "description": "Numbered element id from the current snapshot.",
                    },
                    "target": {
                        "type": "array",
                        "description": "Explicit locator candidate dicts for the failed step.",
                        "items": {"type": "object"},
                    },
                    "expect": {
                        "type": "object",
                        "description": "Updated expect object for the failed step.",
                    },
                    "insert_before_steps": {
                        "type": "array",
                        "description": (
                            "Optional steps to insert immediately before the failed step "
                            "(e.g. closing an overlay modal)."
                        ),
                        "items": {"type": "object"},
                    },
                    "updated_following_steps": {
                        "type": "array",
                        "description": (
                            "Optional minimal patches to steps strictly after the failed step; "
                            "each item must include 'id' and updated fields."
                        ),
                        "items": {"type": "object"},
                    },
                    "rationale": {
                        "type": "string",
                        "description": "Short explanation of the UI change and patch.",
                    },
                },
                "required": ["rationale"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_feature_removed",
            "description": (
                "Report that the target feature no longer exists on the page "
                "(no patch proposal will be generated)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "reason": {
                        "type": "string",
                        "description": "Explanation of why the feature is considered removed.",
                    },
                },
                "required": ["reason"],
            },
        },
    },
]


@dataclass
class HealProposal:
    proposal_id: str
    status: str  # pending | accepted | rejected
    flow_name: str
    original_version: int
    proposed_version: int
    original_sha256: str
    failed_step_id: str
    failure_reason: str
    rationale: str
    diff_added: list[str]
    diff_removed: list[str]
    diff_modified: list[str]
    screenshot_before: str | None
    screenshot_after: str | None
    verification_status: str  # passed | failed
    verification_note: str
    proposed_yaml: str
    created_at: str
    proposal_path: str | None = None
    reject_reason: str = ""
    source: str = "model"
    score: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "status": self.status,
            "flow_name": self.flow_name,
            "original_version": self.original_version,
            "proposed_version": self.proposed_version,
            "original_sha256": self.original_sha256,
            "failed_step_id": self.failed_step_id,
            "failure_reason": self.failure_reason,
            "rationale": self.rationale,
            "diff_added": list(self.diff_added),
            "diff_removed": list(self.diff_removed),
            "diff_modified": list(self.diff_modified),
            "screenshot_before": self.screenshot_before,
            "screenshot_after": self.screenshot_after,
            "verification_status": self.verification_status,
            "verification_note": self.verification_note,
            "proposed_yaml": self.proposed_yaml,
            "created_at": self.created_at,
            "reject_reason": self.reject_reason,
            "source": self.source,
            "score": self.score,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, proposal_path: str | None = None) -> HealProposal:
        return cls(
            proposal_id=str(data["proposal_id"]),
            status=str(data["status"]),
            flow_name=str(data["flow_name"]),
            original_version=int(data["original_version"]),
            proposed_version=int(data["proposed_version"]),
            original_sha256=str(data["original_sha256"]),
            failed_step_id=str(data["failed_step_id"]),
            failure_reason=str(data["failure_reason"]),
            rationale=str(data.get("rationale", "")),
            diff_added=[str(x) for x in data.get("diff_added", [])],
            diff_removed=[str(x) for x in data.get("diff_removed", [])],
            diff_modified=[str(x) for x in data.get("diff_modified", [])],
            screenshot_before=(
                str(data["screenshot_before"]) if data.get("screenshot_before") else None
            ),
            screenshot_after=(
                str(data["screenshot_after"]) if data.get("screenshot_after") else None
            ),
            verification_status=str(data["verification_status"]),
            verification_note=str(data.get("verification_note", "")),
            proposed_yaml=str(data["proposed_yaml"]),
            created_at=str(data.get("created_at", "")),
            proposal_path=proposal_path,
            reject_reason=str(data.get("reject_reason", "")),
            source=str(data.get("source", "model")),
            score=float(data["score"]) if data.get("score") is not None else None,
        )


@dataclass
class HealResult:
    status: str  # proposal_ready | feature_removed | failed | blocked | no_heal_needed
    reason: ReasonCode
    message: str
    proposal: HealProposal | None = None
    model_calls: int = 0
    attempts: int = 0
    audits: list[ModelAuditEntry] = field(default_factory=list)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _candidates_to_dicts(cands: tuple[LocatorCandidate, ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for c in cands:
        d: dict[str, Any] = {"strategy": c.strategy}
        if c.role is not None:
            d["role"] = c.role
        if c.name is not None:
            d["name"] = c.name
        if c.value is not None:
            d["value"] = c.value
        if c.exact:
            d["exact"] = True
        if c.row:
            d["row"] = c.row
        out.append(d)
    return out


def _is_write_step(step: FlowStep, danger_keywords: tuple[str, ...]) -> bool:
    if step.confirm == "human":
        return True
    if step.action == "click":
        for cand in step.target:
            if matches_danger_keyword(cand.display_text(), danger_keywords) is not None:
                return True
    return False


def _install_no_write_route_guard(context: BrowserContext, in_login_step: list[bool]) -> None:
    """Block all non-GET/HEAD/OPTIONS requests outside the login allowance during healing."""
    install_readonly_guard(context, in_login_step)


def _capture_failure_state(
    *,
    flow: FlowDefinition,
    failed_step_id: str,
    inputs: dict[str, Any],
    creds: CredentialProvider | None,
    workdir: Path,
    headless: bool,
    timeout_ms: int,
    max_snapshot_chars: int,
    secrets: list[str],
    pool: Any = None,
) -> tuple[PageSnapshot | None, str | None, str]:
    """Replay strictly read-only up to failed_step_id and capture snapshot + numbered screenshot."""
    ev_dir = workdir / "evidence"
    dl_dir = workdir / "downloads"
    ev_dir.mkdir(parents=True, exist_ok=True)
    dl_dir.mkdir(parents=True, exist_ok=True)

    step_outputs: dict[str, Any] = {}
    with browser_session(pool, headless=headless) as browser:
        context: BrowserContext = new_gated_context(browser, flow.sites, accept_downloads=True)
        in_login_step = [False]
        _install_no_write_route_guard(context, in_login_step)
        page: Page = context.new_page()
        traffic = Traffic(page)
        try:
            for step in flow.steps:
                if step.id == failed_step_id:
                    break
                if _is_write_step(step, flow.danger_keywords):
                    break
                in_login_step[0] = step.action == "login"
                try:
                    ev = _execute_step(
                        page=page,
                        context=context,
                        traffic=traffic,
                        flow=flow,
                        step=step,
                        inputs=inputs,
                        step_outputs=step_outputs,
                        creds=creds,
                        secrets=secrets,
                        ev_dir=ev_dir,
                        dl_dir=dl_dir,
                        default_timeout_ms=timeout_ms,
                        vault=None,
                        has_loaded_state=False,
                        now_fn=None,
                        human_continue_hook=None,
                        confirm_hook=None,
                        stop_before_confirm=True,
                    )
                finally:
                    in_login_step[0] = False
                if ev.status not in {"passed", "stopped_before_confirm"}:
                    return (
                        None,
                        None,
                        f"pre-step '{step.id}' failed during heal capture: {ev.error}",
                    )

            before_path = ev_dir / f"heal_{failed_step_id}_before.png"
            try:
                take_screenshot(page, before_path, secrets=secrets)
                before_name: str | None = before_path.name
            except Exception:
                before_name = None

            numbered_path = ev_dir / f"heal_{failed_step_id}_numbered.png"
            snap = capture_page_snapshot(
                page,
                secrets=secrets,
                max_chars=max_snapshot_chars,
                annotate_screenshot_path=numbered_path,
            )
            return snap, before_name, ""
        finally:
            close_gated(context)


def _verify_write_flow_safe(
    *,
    patched_flow: FlowDefinition,
    inputs: dict[str, Any],
    creds: CredentialProvider | None,
    workdir: Path,
    headless: bool,
    timeout_ms: int,
    secrets: list[str],
    healed_step_id: str,
    pool: Any = None,
) -> tuple[bool, str, str | None]:
    """Verify a patched write flow up to the first write step without executing any write step."""
    ev_dir = workdir / "evidence"
    dl_dir = workdir / "downloads"
    ev_dir.mkdir(parents=True, exist_ok=True)
    dl_dir.mkdir(parents=True, exist_ok=True)

    step_outputs: dict[str, Any] = {}
    with browser_session(pool, headless=headless) as browser:
        context: BrowserContext = new_gated_context(
            browser, patched_flow.sites, accept_downloads=True
        )
        in_login_step = [False]
        _install_no_write_route_guard(context, in_login_step)
        page: Page = context.new_page()
        traffic = Traffic(page)
        try:
            for step in patched_flow.steps:
                if _is_write_step(step, patched_flow.danger_keywords):
                    # Verify locator resolution if this write step was the healed target,
                    # without clicking or submitting anything.
                    if step.id == healed_step_id and step.target:
                        loc, _idx = _resolve_locator(page, step.target)
                        err = "no candidate matched"
                        if loc is None:
                            return (
                                False,
                                f"healed write step '{step.id}' locator still not found: {err}",
                                None,
                            )
                        # Ensure element is visible and not obscured by an overlay
                        box = loc.bounding_box()
                        if box is None:
                            return (
                                False,
                                f"healed write step '{step.id}' has no visible bounding box",
                                None,
                            )
                    after_path = ev_dir / f"heal_{healed_step_id}_after.png"
                    try:
                        take_screenshot(page, after_path, secrets=secrets)
                        after_name: str | None = after_path.name
                    except Exception:
                        after_name = None
                    return (
                        True,
                        f"write flow verified up to first write step '{step.id}' "
                        "(0 write steps executed)",
                        after_name,
                    )

                in_login_step[0] = step.action == "login"
                try:
                    ev = _execute_step(
                        page=page,
                        context=context,
                        traffic=traffic,
                        flow=patched_flow,
                        step=step,
                        inputs=inputs,
                        step_outputs=step_outputs,
                        creds=creds,
                        secrets=secrets,
                        ev_dir=ev_dir,
                        dl_dir=dl_dir,
                        default_timeout_ms=timeout_ms,
                        vault=None,
                        has_loaded_state=False,
                        now_fn=None,
                        human_continue_hook=None,
                        confirm_hook=None,
                        stop_before_confirm=True,
                    )
                finally:
                    in_login_step[0] = False

                if ev.status not in {"passed", "stopped_before_confirm"}:
                    return False, f"verification failed at step '{step.id}': {ev.error}", None

            after_path = ev_dir / f"heal_{healed_step_id}_after.png"
            try:
                take_screenshot(page, after_path, secrets=secrets)
                after_name = after_path.name
            except Exception:
                after_name = None
            return True, "write flow verified cleanly (no write step reached)", after_name
        finally:
            close_gated(context)


def _build_step_context(flow: FlowDefinition, failed_step_id: str) -> dict[str, Any]:
    ids = [s.id for s in flow.steps]
    idx = ids.index(failed_step_id)
    step = flow.steps[idx]
    prev_step = flow.steps[idx - 1] if idx > 0 else None
    next_step = flow.steps[idx + 1] if idx + 1 < len(flow.steps) else None

    def _brief(s: FlowStep | None) -> dict[str, Any] | None:
        if s is None:
            return None
        return {
            "id": s.id,
            "intent": s.intent,
            "action": s.action,
            "target": _candidates_to_dicts(s.target),
        }

    return {
        "flow_name": flow.name,
        "level": flow.level,
        "failed_step": {
            "id": step.id,
            "intent": step.intent,
            "action": step.action,
            "target": _candidates_to_dicts(step.target),
            "expect": (
                {
                    "url_contains": step.expect.url_contains,
                    "text_contains": step.expect.text_contains,
                }
                if step.expect is not None
                else None
            ),
        },
        "prev_step": _brief(prev_step),
        "next_step": _brief(next_step),
    }


def _danger_candidate_reason(
    original_step: dict[str, Any],
    new_target: list[Any],
    danger_keywords: tuple[str, ...],
) -> str | None:
    """Refusal text if a click candidate names a danger word and no human confirms the step.

    Applies to every flow level: a heal must never turn a harmless click into a dangerous
    one. A step that already carries confirm: human keeps being reviewed by a person.
    """
    if original_step.get("action") != "click" or original_step.get("confirm") == "human":
        return None
    for cand in new_target:
        if not isinstance(cand, dict):
            continue
        for field_name in ("name", "value"):
            val = cand.get(field_name)
            if isinstance(val, str):
                hit = matches_danger_keyword(val, danger_keywords)
                if hit is not None:
                    return f"heal blocked danger target '{val}' (keyword '{hit}')"
    return None


#: What a heal may insert before the failed step: things that dismiss an obstacle, nothing that
#: enters data or goes somewhere. Everything else is refused, not "checked for danger words".
_INSERT_ACTIONS = frozenset({"click", "wait_for", "press"})
_INSERT_FIELDS = frozenset(
    {"id", "intent", "action", "element_id", "target", "value", "timeout_ms"}
)
_INSERT_PRESS_KEYS = frozenset({"Escape"})


def _check_inserted_step_shape(step: dict[str, Any], level: str) -> str | None:
    """Reason the inserted pre-step is not acceptable, or None."""
    action = step.get("action")
    if action not in _INSERT_ACTIONS:
        return f"inserted pre-step action '{action}' is not allowed (click, wait_for, press Escape)"
    extra = sorted(set(step) - _INSERT_FIELDS)
    if extra:
        return f"inserted pre-step has fields that are not allowed: {', '.join(extra)}"
    if action == "press" and step.get("value") not in _INSERT_PRESS_KEYS:
        return "inserted press may only send Escape"
    if action != "press" and "value" in step:
        return "inserted pre-step may not carry a value"
    if level == "write" and action in {"click", "wait_for"} and "element_id" not in step:
        return "in a write flow an inserted pre-step must point at an element of the page snapshot"
    return None


def _apply_patch_to_raw(
    raw_flow: dict[str, Any],
    flow: FlowDefinition,
    failed_step_id: str,
    patch_args: dict[str, Any],
    snapshot: PageSnapshot,
) -> tuple[dict[str, Any] | None, ReasonCode, str]:
    """Apply minimal model patch to raw YAML dict with strict R1/scope guards."""
    patched: dict[str, Any] = json.loads(json.dumps(raw_flow))
    steps_raw: list[dict[str, Any]] = list(patched["steps"])
    step_ids = [str(s["id"]) for s in steps_raw]
    if failed_step_id not in step_ids:
        return None, ReasonCode.INVALID_FLOW, f"failed_step_id '{failed_step_id}' not in flow"
    failed_idx = step_ids.index(failed_step_id)
    failed_raw = dict(steps_raw[failed_idx])

    # Resolve target from element_id or explicit target
    new_target: list[dict[str, Any]] | None = None
    if "element_id" in patch_args and patch_args["element_id"] is not None:
        raw_eid = patch_args["element_id"]
        if isinstance(raw_eid, bool) or not isinstance(raw_eid, int):
            return None, ReasonCode.INVALID_FLOW, "element_id must be an integer"
        el = snapshot.get_element(raw_eid)
        if el is None:
            return None, ReasonCode.PAGE_CHANGED, f"element_id {raw_eid} not in snapshot"
        if flow.level == "readonly" and failed_raw.get("action") == "click":
            hit = matches_danger_keyword(el.name, flow.danger_keywords)
            if hit is not None:
                return (
                    None,
                    ReasonCode.DANGER_BLOCKED,
                    f"readonly heal blocked danger element '{el.name}' (keyword '{hit}')",
                )
        new_target = _candidates_to_dicts(el.candidates)
    elif "target" in patch_args and patch_args["target"] is not None:
        if not isinstance(patch_args["target"], list) or not patch_args["target"]:
            return None, ReasonCode.INVALID_FLOW, "target must be a non-empty list"
        new_target = patch_args["target"]

    if new_target is not None:
        if flow.level == "readonly" and failed_raw.get("action") == "click":
            for cand in new_target:
                for field_name in ("name", "value"):
                    val = cand.get(field_name)
                    if isinstance(val, str):
                        hit = matches_danger_keyword(val, flow.danger_keywords)
                        if hit is not None:
                            return (
                                None,
                                ReasonCode.DANGER_BLOCKED,
                                f"readonly heal blocked danger target '{val}' (keyword '{hit}')",
                            )
        danger_reason = _danger_candidate_reason(failed_raw, new_target, flow.danger_keywords)
        if danger_reason is not None:
            return None, ReasonCode.DANGER_BLOCKED, danger_reason
        failed_raw["target"] = new_target

    if "expect" in patch_args and patch_args["expect"] is not None:
        if not isinstance(patch_args["expect"], dict):
            return None, ReasonCode.INVALID_FLOW, "expect must be an object"
        failed_raw["expect"] = patch_args["expect"]

    steps_raw[failed_idx] = failed_raw

    # Optional pre-steps (e.g., dismiss modal overlay)
    inserted_steps: list[dict[str, Any]] = []
    raw_inserts = patch_args.get("insert_before_steps")
    if raw_inserts:
        if not isinstance(raw_inserts, list):
            return None, ReasonCode.INVALID_FLOW, "insert_before_steps must be a list"
        for item in raw_inserts:
            if not isinstance(item, dict):
                return None, ReasonCode.INVALID_FLOW, "inserted step must be an object"
            step_copy = dict(item)
            invalid = _check_inserted_step_shape(step_copy, flow.level)
            if invalid is not None:
                return None, ReasonCode.INVALID_FLOW, invalid
            if "element_id" in step_copy:
                raw_ieid = step_copy.pop("element_id")
                if isinstance(raw_ieid, bool) or not isinstance(raw_ieid, int):
                    return None, ReasonCode.INVALID_FLOW, "inserted element_id must be int"
                iel = snapshot.get_element(raw_ieid)
                if iel is None:
                    return (
                        None,
                        ReasonCode.PAGE_CHANGED,
                        f"inserted element_id {raw_ieid} not in snapshot",
                    )
                hit = matches_danger_keyword(iel.name, flow.danger_keywords)
                if hit is not None:
                    return (
                        None,
                        ReasonCode.DANGER_BLOCKED,
                        f"heal blocked danger pre-step element '{iel.name}' (keyword '{hit}')",
                    )
                step_copy["target"] = _candidates_to_dicts(iel.candidates)
            # Even in write flows, inserted pre-steps during heal must never be danger clicks
            if step_copy.get("action") == "click":
                for cand in step_copy.get("target", []):
                    if isinstance(cand, dict):
                        for fn in ("name", "value"):
                            v = cand.get(fn)
                            if isinstance(v, str):
                                hit = matches_danger_keyword(v, flow.danger_keywords)
                                if hit is not None:
                                    return (
                                        None,
                                        ReasonCode.DANGER_BLOCKED,
                                        f"heal blocked danger pre-step target '{v}' ('{hit}')",
                                    )
            inserted_steps.append(step_copy)

    # Optional minimal patches to following steps (strictly after failed_idx)
    raw_following = patch_args.get("updated_following_steps")
    if raw_following:
        if not isinstance(raw_following, list):
            return None, ReasonCode.INVALID_FLOW, "updated_following_steps must be a list"
        allowed_after_ids = set(step_ids[failed_idx + 1 :])
        for upd in raw_following:
            if not isinstance(upd, dict) or "id" not in upd:
                return None, ReasonCode.INVALID_FLOW, "following step patch requires 'id'"
            uid = str(upd["id"])
            if uid not in allowed_after_ids:
                return (
                    None,
                    ReasonCode.INVALID_FLOW,
                    f"cannot patch non-following step '{uid}'",
                )
            u_idx = step_ids.index(uid)
            original = steps_raw[u_idx]
            # A patch to a step after the failed one may re-aim it (target) and re-state what
            # it expects. Any other field that is not exactly what it already is: refuse.
            for k, v in upd.items():
                if k in {"id", "target", "expect"}:
                    continue
                if k not in original or original[k] != v:
                    return (
                        None,
                        ReasonCode.INVALID_FLOW,
                        f"patch to following step '{uid}' may only change target/expect, not '{k}'",
                    )
            merged = dict(original)
            if "target" in upd:
                new_following_target = upd["target"]
                if not isinstance(new_following_target, list) or not new_following_target:
                    return None, ReasonCode.INVALID_FLOW, "target must be a non-empty list"
                danger_reason = _danger_candidate_reason(
                    original, new_following_target, flow.danger_keywords
                )
                if danger_reason is not None:
                    return None, ReasonCode.DANGER_BLOCKED, danger_reason
                merged["target"] = new_following_target
            if "expect" in upd:
                if not isinstance(upd["expect"], dict):
                    return None, ReasonCode.INVALID_FLOW, "expect must be an object"
                merged["expect"] = upd["expect"]
            steps_raw[u_idx] = merged

    if inserted_steps:
        steps_raw = steps_raw[:failed_idx] + inserted_steps + steps_raw[failed_idx:]

    patched["steps"] = steps_raw
    patched["version"] = int(raw_flow["version"]) + 1
    # Never allow patch to escalate level or alter sites allowlist
    patched["level"] = raw_flow["level"]
    patched["sites"] = list(raw_flow["sites"])

    return patched, ReasonCode.OK, ""


def heal_flow(
    *,
    flow_path: Path | str,
    inputs: dict[str, Any] | None,
    creds: CredentialProvider | None,
    model_config: ModelConfig | None,
    workdir: Path | str,
    proposals_dir: Path | str | None = None,
    failed_run: RunResult | None = None,
    headless: bool = True,
    timeout_ms: int = 8000,
    max_heal_attempts: int = 2,
    max_model_calls: int = 4,
    now_fn: Callable[[], datetime] | None = None,
    pool: Any = None,
    heuristic: bool = True,
    heuristic_min_score: float = 0.85,
    heuristic_min_margin: float = 0.10,
) -> HealResult:
    """Trigger AI self-healing for a failed flow and emit a pending HealProposal (W-07).

    Never auto-adopts changes and never executes any write step during healing.
    """
    if model_config is None:
        raise ModelNotConfiguredError(
            "Model is not configured: healing requires a ModelConfig "
            "(replay still works without it)."
        )
    if max_heal_attempts < 1 or max_model_calls < 1:
        raise ValueError("max_heal_attempts and max_model_calls must be >= 1")
    check_thresholds(heuristic_min_score, heuristic_min_margin)

    fp = Path(flow_path)
    original_sha = _sha256_file(fp)
    raw_loaded = yaml.safe_load(fp.read_text(encoding="utf-8"))
    if not isinstance(raw_loaded, dict):
        return HealResult(
            status="failed",
            reason=ReasonCode.INVALID_FLOW,
            message="flow YAML root must be a mapping",
        )
    flow = validate_flow_data(raw_loaded)
    run_inputs = dict(inputs or {})
    secrets = collect_secrets(creds)
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    pdir = Path(proposals_dir) if proposals_dir is not None else (wd / "proposals")
    pdir.mkdir(parents=True, exist_ok=True)

    # Determine failed step & reason
    if failed_run is None:
        pre_dir = wd / "pre_heal_run"
        if flow.level == "readonly":
            failed_run = run(
                flow,
                run_inputs,
                creds,
                pre_dir,
                headless=headless,
                timeout_ms=timeout_ms,
                evidence_screenshots="all",
                pool=pool,
            )
        else:
            # For write flows without a prior failed_run, run safe check stopping before writes
            failed_run = run(
                flow,
                run_inputs,
                creds,
                pre_dir,
                headless=headless,
                timeout_ms=timeout_ms,
                stop_before_confirm=True,
                evidence_screenshots="all",
                pool=pool,
            )

    if failed_run.status == "passed":
        return HealResult(
            status="no_heal_needed",
            reason=ReasonCode.OK,
            message="flow replay passed; no healing needed",
        )

    if failed_run.reason not in {ReasonCode.PAGE_CHANGED, ReasonCode.EXPECT_FAILED}:
        return HealResult(
            status="failed",
            reason=failed_run.reason,
            message=(
                f"healing only triggers on PAGE_CHANGED or EXPECT_FAILED, "
                f"got {failed_run.reason.value}"
            ),
        )

    failed_step_id = failed_run.failed_step_id
    if not failed_step_id:
        return HealResult(
            status="failed",
            reason=ReasonCode.INVALID_FLOW,
            message="failed_run is missing failed_step_id",
        )

    # Capture current sanitized snapshot & screenshot strictly read-only
    snap, before_img, cap_err = _capture_failure_state(
        flow=flow,
        failed_step_id=failed_step_id,
        inputs=run_inputs,
        creds=creds,
        workdir=wd,
        headless=headless,
        timeout_ms=timeout_ms,
        max_snapshot_chars=model_config.max_snapshot_chars,
        secrets=secrets,
        pool=pool,
    )
    if snap is None:
        return HealResult(
            status="failed",
            reason=ReasonCode.PAGE_CHANGED,
            message=sanitize_error(cap_err or "failed to capture page snapshot", secrets),
        )
    if not _is_site_allowed(snap.url, flow.sites):
        return HealResult(
            status="blocked",
            reason=ReasonCode.SITE_BLOCKED,
            message=f"page URL outside sites allowlist during heal: {snap.url}",
        )

    def _verify_and_propose(
        patch_args: dict[str, Any],
        *,
        attempt: int,
        model_calls: int,
        audits: list[ModelAuditEntry],
        source: str,
        score: float | None,
    ) -> tuple[HealResult | None, str]:
        """Apply a patch, verify it without any write, and write the pending proposal.

        Shared by the model path and the heuristic path, so both go through the same field
        whitelist, danger checks, verification run and pending file. Returns (result, "") when
        the heal is over (proposal or block) and (None, reason) when this patch did not hold up.
        """
        patched_raw, patch_rc, patch_err = _apply_patch_to_raw(
            raw_loaded, flow, failed_step_id, patch_args, snap
        )
        if patched_raw is None:
            if patch_rc == ReasonCode.DANGER_BLOCKED:
                return (
                    HealResult(
                        status="blocked",
                        reason=ReasonCode.DANGER_BLOCKED,
                        message=sanitize_error(patch_err, secrets),
                        proposal=None,
                        model_calls=model_calls,
                        attempts=attempt,
                        audits=audits,
                    ),
                    "",
                )
            return None, patch_err

        try:
            patched_flow = validate_flow_data(patched_raw)
        except FlowValidationError as exc:
            return None, f"patched flow failed validation: {exc}"

        # Auto-verify without ever executing a write step
        verify_dir = wd / f"verify_attempt_{attempt}"
        if patched_flow.level == "readonly":
            v_res = run(
                patched_flow,
                run_inputs,
                creds,
                verify_dir,
                headless=headless,
                timeout_ms=timeout_ms,
                context_setup_hook=_install_no_write_route_guard,
                evidence_screenshots="all",
                pool=pool,
            )
            verified = v_res.status == "passed"
            v_note = (
                "readonly full replay verification passed (0 model calls)"
                if verified
                else f"readonly verification failed at {v_res.failed_step_id}: {v_res.error}"
            )
            after_img: str | None = None
            if v_res.steps:
                last_s = v_res.steps[-1]
                if last_s.screenshot_after:
                    after_src = verify_dir / "evidence" / last_s.screenshot_after
                    if after_src.exists():
                        after_dst = wd / "evidence" / f"heal_{failed_step_id}_after.png"
                        after_dst.write_bytes(after_src.read_bytes())
                        after_img = after_dst.name
        else:
            verified, v_note, after_img = _verify_write_flow_safe(
                patched_flow=patched_flow,
                inputs=run_inputs,
                creds=creds,
                workdir=wd,
                headless=headless,
                timeout_ms=timeout_ms,
                secrets=secrets,
                healed_step_id=failed_step_id,
                pool=pool,
            )

        if not verified:
            return None, v_note

        flow_diff = diff_flows(flow, patched_flow)
        proposed_yaml = yaml.safe_dump(patched_raw, allow_unicode=True, sort_keys=False)
        proposal_id = f"heal-{uuid.uuid4().hex[:10]}"
        created_dt = now_fn() if now_fn is not None else datetime.now(UTC)
        proposal_file = pdir / f"{proposal_id}.json"
        proposal = HealProposal(
            proposal_id=proposal_id,
            status="pending",
            flow_name=flow.name,
            original_version=flow.version,
            proposed_version=patched_flow.version,
            original_sha256=original_sha,
            failed_step_id=failed_step_id,
            failure_reason=failed_run.reason.value,
            rationale=sanitize_error(str(patch_args.get("rationale", "")), secrets),
            diff_added=[c.step_id for c in flow_diff.added],
            diff_removed=[c.step_id for c in flow_diff.removed],
            diff_modified=[c.step_id for c in flow_diff.modified],
            screenshot_before=before_img,
            screenshot_after=after_img,
            verification_status="passed",
            verification_note=sanitize_error(v_note, secrets),
            proposed_yaml=proposed_yaml,
            created_at=created_dt.isoformat(),
            proposal_path=str(proposal_file),
            source=source,
            score=score,
        )
        proposal_file.write_text(
            json.dumps(proposal.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return (
            HealResult(
                status="proposal_ready",
                reason=ReasonCode.OK,
                message=f"heal proposal '{proposal_id}' ready for human adoption",
                proposal=proposal,
                model_calls=model_calls,
                attempts=attempt,
                audits=audits,
            ),
            "",
        )

    client = OpenAICompatClient(model_config)
    audits: list[ModelAuditEntry] = []
    model_calls = 0
    step_ctx = _build_step_context(flow, failed_step_id)
    last_err = ""

    if heuristic and flow.level == "readonly":
        failed_step = next((st for st in flow.steps if st.id == failed_step_id), None)
        if failed_step is not None and failed_step.confirm != "human":
            match = propose_locator(
                failed_step,
                snap,
                flow.danger_keywords,
                min_score=heuristic_min_score,
                min_margin=heuristic_min_margin,
            )
            if match is not None:
                # A patch that carries a locator and nothing else, through the shared path.
                found, err = _verify_and_propose(
                    {
                        "target": _candidates_to_dicts(match.element.candidates),
                        "rationale": (
                            f"heuristic: same role '{match.element.role}', "
                            f"name now '{match.element.name}' (score {match.score:.2f})"
                        ),
                    },
                    attempt=1,
                    model_calls=0,
                    audits=[],
                    source="heuristic",
                    score=match.score,
                )
                if found is not None:
                    return found
                last_err = f"heuristic proposal did not verify: {err}"

    for attempt in range(1, max_heal_attempts + 1):
        if model_calls >= max_model_calls:
            break

        user_payload = {
            "attempt": attempt,
            "failure_reason": failed_run.reason.value,
            "failure_error": sanitize_error(failed_run.error, secrets),
            "context": step_ctx,
            "snapshot": snap.text_summary,
            "previous_verification_error": last_err,
        }
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are a safe browser flow healer. Inspect the failed step, surrounding "
                    "context, and current sanitized page snapshot. Either call propose_patch "
                    "to minimally update the failed step (and optional non-destructive pre-step "
                    "or follow-up adjustment), or call report_feature_removed if the feature "
                    "no longer exists."
                ),
            },
            {
                "role": "user",
                "content": scrub_secrets(json.dumps(user_payload, ensure_ascii=False), secrets),
            },
        ]
        image_path = (
            Path(snap.annotated_screenshot)
            if (model_config.send_screenshot and snap.annotated_screenshot)
            else None
        )
        try:
            resp = client.chat(
                mode="heal",
                step_id=failed_step_id,
                messages=messages,
                tools=_HEAL_TOOLS,
                image_path=image_path,
                secrets=secrets,
            )
        except ModelCallError as exc:
            return HealResult(
                status="failed",
                reason=ReasonCode.PAGE_CHANGED,
                message=sanitize_error(str(exc), secrets),
                model_calls=model_calls,
                attempts=attempt,
                audits=audits,
            )
        model_calls += 1
        audits.append(resp.audit)

        if not resp.tool_calls:
            last_err = "model returned no tool call"
            continue

        tc = resp.tool_calls[0]
        if tc.name == "report_feature_removed":
            reason_txt = str(tc.arguments.get("reason", "目标功能已下线"))
            return HealResult(
                status="feature_removed",
                reason=ReasonCode.PAGE_CHANGED,
                message=f"功能已不存在：{sanitize_error(reason_txt, secrets)}",
                proposal=None,
                model_calls=model_calls,
                attempts=attempt,
                audits=audits,
            )

        if tc.name != "propose_patch":
            last_err = f"unexpected tool call: {tc.name}"
            continue

        result, err = _verify_and_propose(
            tc.arguments,
            attempt=attempt,
            model_calls=model_calls,
            audits=audits,
            source="model",
            score=None,
        )
        if result is not None:
            return result
        last_err = err

    return HealResult(
        status="failed",
        reason=ReasonCode.PAGE_CHANGED,
        message=sanitize_error(
            f"healing did not produce a verified proposal: {last_err or 'limit reached'}",
            secrets,
        ),
        proposal=None,
        model_calls=model_calls,
        attempts=min(max_heal_attempts, model_calls),
        audits=audits,
    )


def load_proposal(path: Path | str) -> HealProposal:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("proposal JSON must be an object")
    return HealProposal.from_dict(data, proposal_path=str(p))


def accept_proposal(
    proposal_path: Path | str,
    flow_path: Path | str,
    *,
    archive_dir: Path | str | None = None,
) -> tuple[FlowDefinition, Path]:
    """Adopt a pending HealProposal: archive old version and bump flow version +1."""
    pp = Path(proposal_path)
    fp = Path(flow_path)
    proposal = load_proposal(pp)
    if proposal.status != "pending":
        raise ValueError(
            f"proposal '{proposal.proposal_id}' is not pending (status={proposal.status})"
        )

    current_sha = _sha256_file(fp)
    if current_sha != proposal.original_sha256:
        raise ValueError("flow file changed since proposal was created; refusing to overwrite")

    old_flow = load_flow(fp)
    proposed_raw = yaml.safe_load(proposal.proposed_yaml)
    if not isinstance(proposed_raw, dict):
        raise FlowValidationError("proposed_yaml is not a mapping")
    new_flow = validate_flow_data(proposed_raw)
    if new_flow.version != old_flow.version + 1:
        raise FlowValidationError(
            f"proposed version {new_flow.version} must equal "
            f"old version + 1 ({old_flow.version + 1})"
        )

    arch = Path(archive_dir) if archive_dir is not None else (fp.parent / ".versions")
    arch.mkdir(parents=True, exist_ok=True)
    backup_path = arch / f"{fp.stem}.v{old_flow.version}{fp.suffix}"
    backup_path.write_bytes(fp.read_bytes())

    fp.write_text(proposal.proposed_yaml, encoding="utf-8")

    proposal.status = "accepted"
    pp.write_text(json.dumps(proposal.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return new_flow, backup_path


def reject_proposal(proposal_path: Path | str, *, reason: str = "") -> HealProposal:
    """Reject a pending HealProposal without touching the flow file."""
    pp = Path(proposal_path)
    proposal = load_proposal(pp)
    if proposal.status != "pending":
        raise ValueError(
            f"proposal '{proposal.proposal_id}' is not pending (status={proposal.status})"
        )
    proposal.status = "rejected"
    proposal.reject_reason = sanitize_error(reason)
    pp.write_text(json.dumps(proposal.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return proposal
