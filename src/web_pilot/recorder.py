"""AI-assisted browser flow recorder with R1 danger guard, HITL, and replay verification."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from playwright.sync_api import Page, sync_playwright

from web_pilot.credentials import CredentialProvider, collect_secrets
from web_pilot.engine import (
    ReasonCode,
    RunResult,
    _check_danger_element,
    _is_site_allowed,
    _launch_chromium,
    run,
)
from web_pilot.flow import (
    DEFAULT_DANGER_KEYWORDS,
    FlowDefinition,
    LocatorCandidate,
    matches_danger_keyword,
    validate_flow_data,
)
from web_pilot.hitl import detect_human_needed
from web_pilot.llm import ModelNotConfiguredError, OpenAICompatClient
from web_pilot.net_guard import (
    arm_login,
    close_policy,
    install_readonly_guard,
    open_login_window,
    policy_for,
)
from web_pilot.sanitize import sanitize_error, scrub_secrets
from web_pilot.site_gate import close_gated, new_gated_context
from web_pilot.snapshot import InteractiveElement, capture_page_snapshot

RECORDER_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "click",
            "description": "Click an interactive element by its snapshot ref_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref_id": {"type": "integer"},
                    "intent": {"type": "string"},
                    "expect_text": {"type": "string"},
                },
                "required": ["ref_id", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fill",
            "description": "Fill an input/textarea by ref_id using an input variable or cred ref.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref_id": {"type": "integer"},
                    "value_expr": {"type": "string"},
                    "intent": {"type": "string"},
                },
                "required": ["ref_id", "value_expr", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "select",
            "description": "Select an option on a <select> element by ref_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref_id": {"type": "integer"},
                    "value": {"type": "string"},
                    "intent": {"type": "string"},
                },
                "required": ["ref_id", "value", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check",
            "description": "Check a checkbox element by ref_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref_id": {"type": "integer"},
                    "intent": {"type": "string"},
                },
                "required": ["ref_id", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_table",
            "description": "Read a table (with optional pagination next link ref_id).",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref_id": {"type": "integer"},
                    "next_ref_id": {"type": "integer"},
                    "max_pages": {"type": "integer"},
                    "intent": {"type": "string"},
                },
                "required": ["ref_id", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "wait_for",
            "description": "Wait for a CSS selector or text to appear.",
            "parameters": {
                "type": "object",
                "properties": {
                    "css": {"type": "string"},
                    "expect_text": {"type": "string"},
                    "intent": {"type": "string"},
                },
                "required": ["css", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "download",
            "description": "Click a download link by ref_id and verify sha256.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref_id": {"type": "integer"},
                    "intent": {"type": "string"},
                },
                "required": ["ref_id", "intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Finish recording and export flow outputs mapping.",
            "parameters": {
                "type": "object",
                "properties": {
                    "outputs": {"type": "object"},
                },
            },
        },
    },
]


@dataclass
class RecordResult:
    status: str  # "saved" | "blocked" | "human_needed" | "stopped" | "failed"
    reason: ReasonCode
    flow: FlowDefinition | None = None
    flow_yaml_path: str | None = None
    replay_result: RunResult | None = None
    step_screenshots: list[str] = field(default_factory=list)
    model_calls: int = 0
    error: str = ""


_CRED_ALLOWED_FIELD_RE = re.compile(
    r"(?:password|passwd|pwd|口令|密码|user|username|account|login|账号|用户名)",
    re.IGNORECASE,
)


def _parse_int_arg(args: dict[str, Any], key: str) -> tuple[int | None, str | None]:
    raw = args.get(key)
    if raw is None or isinstance(raw, bool):
        return None, f"missing or invalid integer argument: {key}"
    try:
        return int(raw), None
    except (TypeError, ValueError):
        return None, f"invalid integer argument: {key}"


def _parse_str_arg(args: dict[str, Any], key: str) -> tuple[str | None, str | None]:
    raw = args.get(key)
    if raw is None or not str(raw).strip():
        return None, f"missing required string argument: {key}"
    return str(raw), None


def _is_cred_allowed_element(el: InteractiveElement, loc: Any) -> bool:
    try:
        itype = str(loc.get_attribute("type", timeout=500) or "").lower()
        if itype == "password":
            return True
    except Exception:
        pass
    haystack = " ".join([el.name, *(c.display_text() for c in el.candidates)])
    return bool(_CRED_ALLOWED_FIELD_RE.search(haystack))


def _candidates_to_dicts(cands: tuple[LocatorCandidate, ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for c in cands:
        d: dict[str, Any] = {"strategy": c.strategy}
        if c.strategy == "role":
            d["role"] = c.role
            if c.name:
                d["name"] = c.name
        else:
            d["value"] = c.value
        out.append(d)
    return out


def _resolve_value_for_live_exec(
    expr: str,
    sample_inputs: dict[str, Any],
    creds: CredentialProvider | None,
) -> str:
    if expr.startswith("{input.") and expr.endswith("}"):
        key = expr[7:-1]
        return str(sample_inputs.get(key, ""))
    if expr.startswith("{cred:") and expr.endswith("}"):
        key = expr[6:-1]
        return creds.get(key) if creds is not None else ""
    return expr


def _find_live_locator(page: Page, el: InteractiveElement) -> Any:
    for c in el.candidates:
        try:
            if c.strategy == "role" and c.role:
                loc = page.get_by_role(c.role, name=c.name)  # type: ignore[arg-type]
            elif c.strategy == "label" and c.value:
                loc = page.get_by_label(c.value)
            elif c.strategy == "test_id" and c.value:
                loc = page.get_by_test_id(c.value)
            elif c.strategy == "text" and c.value:
                loc = page.get_by_text(c.value)
            elif c.strategy == "css" and c.value:
                loc = page.locator(c.value)
            else:
                continue
            if loc.count() > 0:
                return loc.first
        except Exception:
            continue
    return None


def _in_same_form(target: Any, password_box: Any) -> bool:
    """True when `target` belongs to the same <form> as the armed password box."""
    try:
        handle = password_box.element_handle(timeout=1000)
        return bool(
            target.evaluate(
                "(el, box) => !!(box && box.form) && (el.form === box.form"
                " || box.form.contains(el))",
                handle,
            )
        )
    except Exception:
        return False  # fail closed: no window


def record_flow(
    task_description: str,
    *,
    flow_name: str,
    start_url_expr: str,
    sites: list[str],
    level: str,
    inputs_schema: dict[str, str],
    sample_inputs: dict[str, Any],
    workdir: Path,
    model_client: OpenAICompatClient | None,
    creds: CredentialProvider | None = None,
    output_flow_path: Path | None = None,
    extra_danger_keywords: tuple[str, ...] = (),
    max_steps: int = 20,
    max_model_calls: int = 25,
    headless: bool = True,
    confirm_hook: Callable[[str, str, str], bool] | None = None,
    human_continue_hook: Callable[[Page, str], None] | None = None,
    stop_event: threading.Event | None = None,
) -> RecordResult:
    """Record a FlowDefinition with an OpenAI-compatible model, then replay-verify."""
    if model_client is None:
        raise ModelNotConfiguredError(
            "未配置模型（ModelConfig），无法使用 AI 录制；确定性回放不受影响。"
        )

    workdir.mkdir(parents=True, exist_ok=True)
    rec_dir = workdir / "record_evidence"
    rec_dir.mkdir(parents=True, exist_ok=True)

    secrets = collect_secrets(creds)
    danger_keywords = tuple(dict.fromkeys((*DEFAULT_DANGER_KEYWORDS, *extra_danger_keywords)))
    sites_tuple = tuple(sites)

    resolved_start_url = start_url_expr
    for k, v in sample_inputs.items():
        resolved_start_url = resolved_start_url.replace(f"{{input.{k}}}", str(v))

    if not _is_site_allowed(resolved_start_url, sites_tuple):
        return RecordResult(
            status="blocked",
            reason=ReasonCode.SITE_BLOCKED,
            error=f"start url outside allowlist: {resolved_start_url}",
        )

    steps_draft: list[dict[str, Any]] = [
        {
            "id": "step_01_goto",
            "intent": "打开目标起始页",
            "action": "goto",
            "url": start_url_expr,
        }
    ]
    screenshots: list[str] = []
    outputs_mapping: dict[str, str] = {}
    model_calls = 0

    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=headless)
        context: Any = None
        try:
            # WB6: the allowlist holds before any request (redirect hops, subresources).
            context = new_gated_context(browser, sites_tuple, accept_downloads=True)
            # P1-WP2: a readonly recording reaches the target site with zero write requests;
            # the only exception is the credential form's own login POST (see net_guard).
            in_login = [False]
            login_armed = False
            armed_box: Any = None
            if level == "readonly":
                install_readonly_guard(context, in_login)
            page = context.new_page()
            page.goto(resolved_start_url, wait_until="domcontentloaded", timeout=10000)
            if not _is_site_allowed(page.url, sites_tuple):
                return RecordResult(
                    status="blocked",
                    reason=ReasonCode.SITE_BLOCKED,
                    step_screenshots=screenshots,
                    model_calls=model_calls,
                    error=f"start page redirected outside allowlist: {page.url}",
                )

            for step_idx in range(2, max_steps + 2):
                if stop_event is not None and stop_event.is_set():
                    return RecordResult(
                        status="stopped",
                        reason=ReasonCode.OK,
                        step_screenshots=screenshots,
                        model_calls=model_calls,
                        error="recording stopped by user",
                    )

                hitl = detect_human_needed(page)
                if hitl is not None:
                    if human_continue_hook is None:
                        return RecordResult(
                            status="human_needed",
                            reason=ReasonCode.HUMAN_NEEDED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"human intervention required ({hitl.kind})",
                        )
                    human_continue_hook(page, hitl.kind)

                # M7: always verify current page URL is inside sites allowlist before snapshotting
                if not _is_site_allowed(page.url, sites_tuple):
                    return RecordResult(
                        status="blocked",
                        reason=ReasonCode.SITE_BLOCKED,
                        step_screenshots=screenshots,
                        model_calls=model_calls,
                        error=f"current page outside allowlist: {page.url}",
                    )

                if model_calls >= max_model_calls:
                    return RecordResult(
                        status="failed",
                        reason=ReasonCode.TIMEOUT,
                        step_screenshots=screenshots,
                        model_calls=model_calls,
                        error="exceeded max_model_calls",
                    )

                som_path = rec_dir / f"step_{step_idx:02d}_som.png"
                snap = capture_page_snapshot(
                    page,
                    secrets=secrets,
                    max_chars=model_client.config.max_snapshot_chars,
                    annotate_screenshot_path=som_path,
                )
                if snap.annotated_screenshot:
                    screenshots.append(snap.annotated_screenshot)

                step_id = f"step_{step_idx:02d}"
                prompt_text = (
                    f"任务：{task_description}\n"
                    f"流程等级：{level}\n"
                    f"可用输入变量：{list(inputs_schema.keys())}\n"
                    f"已录制步骤数：{len(steps_draft)}\n\n"
                    f"{snap.text_summary}"
                )
                resp = model_client.chat(
                    mode="record",
                    step_id=step_id,
                    messages=[
                        {
                            "role": "system",
                            "content": "你是严谨的浏览器流程录制助手，通过工具调用逐步操作。",
                        },
                        {"role": "user", "content": prompt_text},
                    ],
                    tools=RECORDER_TOOLS,
                    image_path=som_path if model_client.config.send_screenshot else None,
                    secrets=secrets,
                )
                model_calls += 1

                if not resp.tool_calls:
                    break

                tc = resp.tool_calls[0]
                args = tc.arguments
                if tc.name == "finish":
                    raw_out = args.get("outputs")
                    if isinstance(raw_out, dict):
                        outputs_mapping = {str(k): str(v) for k, v in raw_out.items()}
                    break

                intent = scrub_secrets(str(args.get("intent") or tc.name), secrets)

                if tc.name == "click":
                    ref_id, arg_err = _parse_int_arg(args, "ref_id")
                    if arg_err is not None or ref_id is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=arg_err or "invalid ref_id",
                        )
                    el = snap.get_element(ref_id)
                    if el is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"unknown element ref_id={ref_id}",
                        )
                    hit_kw = matches_danger_keyword(el.name, danger_keywords)
                    if hit_kw is None:
                        for c in el.candidates:
                            hit_kw = matches_danger_keyword(c.display_text(), danger_keywords)
                            if hit_kw is not None:
                                break
                    loc = _find_live_locator(page, el)
                    if loc is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"cannot locate element ref_id={ref_id}",
                        )
                    if hit_kw is None:
                        hit_kw = _check_danger_element(loc, el.candidates, danger_keywords)
                    if hit_kw is not None:
                        if level == "readonly":
                            return RecordResult(
                                status="blocked",
                                reason=ReasonCode.DANGER_BLOCKED,
                                step_screenshots=screenshots,
                                model_calls=model_calls,
                                error=f"该流程只读，已拦截危险动作（命中词：{hit_kw}）",
                            )
                        # M5: write-mode danger click MUST stop when confirm_hook is None
                        if confirm_hook is None:
                            return RecordResult(
                                status="human_needed",
                                reason=ReasonCode.HUMAN_NEEDED,
                                step_screenshots=screenshots,
                                model_calls=model_calls,
                                error=(
                                    f"写模式危险点击（命中词：{hit_kw}）需要人工确认，"
                                    "未提供 confirm_hook 已停下"
                                ),
                            )
                        if not confirm_hook(step_id, intent, hit_kw):
                            return RecordResult(
                                status="stopped",
                                reason=ReasonCode.DANGER_BLOCKED,
                                step_screenshots=screenshots,
                                model_calls=model_calls,
                                error="human rejected write confirmation",
                            )
                    # The login window opens only for a click inside the armed credential form
                    # (its submit button); any other click leaves the login armed but closed.
                    opening = (
                        login_armed and armed_box is not None and _in_same_form(loc, armed_box)
                    )
                    if opening:
                        in_login[0] = True
                        open_login_window(context)
                    try:
                        loc.click(timeout=5000)
                        page.wait_for_load_state("domcontentloaded", timeout=5000)
                    finally:
                        if opening:
                            in_login[0] = False
                            close_policy(context)
                            login_armed = False
                            armed_box = None
                    # M7: re-verify page.url immediately after click
                    if not _is_site_allowed(page.url, sites_tuple):
                        return RecordResult(
                            status="blocked",
                            reason=ReasonCode.SITE_BLOCKED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"click navigated outside allowlist: {page.url}",
                        )
                    step_dict: dict[str, Any] = {
                        "id": step_id,
                        "intent": intent,
                        "action": "click",
                        "target": _candidates_to_dicts(el.candidates),
                    }
                    if hit_kw is not None:
                        step_dict["confirm"] = "human"
                    if args.get("expect_text"):
                        step_dict["expect"] = {"text_contains": str(args["expect_text"])}
                    steps_draft.append(step_dict)

                elif tc.name == "fill":
                    ref_id, arg_err = _parse_int_arg(args, "ref_id")
                    val_expr, val_err = _parse_str_arg(args, "value_expr")
                    if arg_err or val_err or ref_id is None or val_expr is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=arg_err or val_err or "invalid fill arguments",
                        )
                    el = snap.get_element(ref_id)
                    if el is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"unknown element ref_id={ref_id}",
                        )
                    loc = _find_live_locator(page, el)
                    if loc is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"cannot locate fill element ref_id={ref_id}",
                        )
                    # S6: {cred:...} may only be filled into password or login account fields
                    if "{cred:" in val_expr and not _is_cred_allowed_element(el, loc):
                        return RecordResult(
                            status="blocked",
                            reason=ReasonCode.CREDENTIAL_ERROR,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error="凭据引用 {cred:...} 仅允许填入密码框或登录账号框",
                        )
                    live_val = _resolve_value_for_live_exec(val_expr, sample_inputs, creds)
                    loc.fill(live_val, timeout=5000)
                    if "{cred:" in val_expr and policy_for(context) is not None:
                        # Only a password box of a form with its own target arms the login POST.
                        if arm_login(context, page, loc, danger_keywords) is None:
                            login_armed = True
                            armed_box = loc
                    if not _is_site_allowed(page.url, sites_tuple):
                        return RecordResult(
                            status="blocked",
                            reason=ReasonCode.SITE_BLOCKED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"fill navigated outside allowlist: {page.url}",
                        )
                    steps_draft.append(
                        {
                            "id": step_id,
                            "intent": intent,
                            "action": "fill",
                            "target": _candidates_to_dicts(el.candidates),
                            "value": val_expr,
                        }
                    )

                elif tc.name == "select":
                    ref_id, arg_err = _parse_int_arg(args, "ref_id")
                    val, val_err = _parse_str_arg(args, "value")
                    if arg_err or val_err or ref_id is None or val is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=arg_err or val_err or "invalid select arguments",
                        )
                    el = snap.get_element(ref_id)
                    if el is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"unknown select ref_id={ref_id}",
                        )
                    loc = _find_live_locator(page, el)
                    if loc is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"cannot locate select ref_id={ref_id}",
                        )
                    loc.select_option(val, timeout=5000)
                    if not _is_site_allowed(page.url, sites_tuple):
                        return RecordResult(
                            status="blocked",
                            reason=ReasonCode.SITE_BLOCKED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"select navigated outside allowlist: {page.url}",
                        )
                    steps_draft.append(
                        {
                            "id": step_id,
                            "intent": intent,
                            "action": "select",
                            "target": _candidates_to_dicts(el.candidates),
                            "value": val,
                        }
                    )

                elif tc.name == "check":
                    ref_id, arg_err = _parse_int_arg(args, "ref_id")
                    if arg_err or ref_id is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=arg_err or "invalid check ref_id",
                        )
                    el = snap.get_element(ref_id)
                    if el is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"unknown checkbox ref_id={ref_id}",
                        )
                    loc = _find_live_locator(page, el)
                    if loc is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"cannot locate checkbox ref_id={ref_id}",
                        )
                    loc.check(timeout=5000)
                    if not _is_site_allowed(page.url, sites_tuple):
                        return RecordResult(
                            status="blocked",
                            reason=ReasonCode.SITE_BLOCKED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"check navigated outside allowlist: {page.url}",
                        )
                    steps_draft.append(
                        {
                            "id": step_id,
                            "intent": intent,
                            "action": "check",
                            "target": _candidates_to_dicts(el.candidates),
                        }
                    )

                elif tc.name == "read_table":
                    ref_id, arg_err = _parse_int_arg(args, "ref_id")
                    if arg_err or ref_id is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=arg_err or "invalid read_table ref_id",
                        )
                    el = snap.get_element(ref_id)
                    if el is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"unknown table ref_id={ref_id}",
                        )
                    max_p = 5
                    if args.get("max_pages") is not None:
                        parsed_mp, mp_err = _parse_int_arg(args, "max_pages")
                        if mp_err or parsed_mp is None:
                            return RecordResult(
                                status="failed",
                                reason=ReasonCode.INVALID_FLOW,
                                step_screenshots=screenshots,
                                model_calls=model_calls,
                                error=mp_err or "invalid max_pages",
                            )
                        max_p = parsed_mp
                    step_dict = {
                        "id": step_id,
                        "intent": intent,
                        "action": "read_table",
                        "target": _candidates_to_dicts(el.candidates),
                        "max_pages": max_p,
                    }
                    if args.get("next_ref_id") is not None:
                        next_ref_id, n_err = _parse_int_arg(args, "next_ref_id")
                        if n_err or next_ref_id is None:
                            return RecordResult(
                                status="failed",
                                reason=ReasonCode.INVALID_FLOW,
                                step_screenshots=screenshots,
                                model_calls=model_calls,
                                error=n_err or "invalid next_ref_id",
                            )
                        next_el = snap.get_element(next_ref_id)
                        if next_el is None:
                            return RecordResult(
                                status="failed",
                                reason=ReasonCode.PAGE_CHANGED,
                                step_screenshots=screenshots,
                                model_calls=model_calls,
                                error=f"unknown next_ref_id={next_ref_id}",
                            )
                        # M4: check read_table pagination next button against danger keywords
                        next_hit = matches_danger_keyword(next_el.name, danger_keywords)
                        if next_hit is None:
                            for nc in next_el.candidates:
                                next_hit = matches_danger_keyword(
                                    nc.display_text(), danger_keywords
                                )
                                if next_hit is not None:
                                    break
                        next_loc = _find_live_locator(page, next_el)
                        if next_hit is None and next_loc is not None:
                            next_hit = _check_danger_element(
                                next_loc, next_el.candidates, danger_keywords
                            )
                        if next_hit is not None:
                            if level == "readonly":
                                return RecordResult(
                                    status="blocked",
                                    reason=ReasonCode.DANGER_BLOCKED,
                                    step_screenshots=screenshots,
                                    model_calls=model_calls,
                                    error=(f"该流程只读，已拦截危险翻页动作（命中词：{next_hit}）"),
                                )
                            if confirm_hook is None:
                                return RecordResult(
                                    status="human_needed",
                                    reason=ReasonCode.HUMAN_NEEDED,
                                    step_screenshots=screenshots,
                                    model_calls=model_calls,
                                    error=(
                                        f"写模式危险翻页（命中词：{next_hit}）需要人工确认，"
                                        "未提供 confirm_hook 已停下"
                                    ),
                                )
                            if not confirm_hook(step_id, intent, next_hit):
                                return RecordResult(
                                    status="stopped",
                                    reason=ReasonCode.DANGER_BLOCKED,
                                    step_screenshots=screenshots,
                                    model_calls=model_calls,
                                    error="human rejected write pagination confirmation",
                                )
                            step_dict["confirm"] = "human"
                        step_dict["next"] = _candidates_to_dicts(next_el.candidates)
                    steps_draft.append(step_dict)

                elif tc.name == "wait_for":
                    css_val, css_err = _parse_str_arg(args, "css")
                    if css_err or css_val is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=css_err or "missing css for wait_for",
                        )
                    expect_text = str(args.get("expect_text") or "")
                    page.locator(css_val).first.wait_for(state="visible", timeout=5000)
                    if expect_text:
                        page.wait_for_function(
                            "([s, t]) => { const e = document.querySelector(s); "
                            "const txt = e ? (e.innerText || e.textContent || '') : ''; "
                            "return txt.includes(t); }",
                            arg=[css_val, expect_text],
                            timeout=5000,
                        )
                    if not _is_site_allowed(page.url, sites_tuple):
                        return RecordResult(
                            status="blocked",
                            reason=ReasonCode.SITE_BLOCKED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"wait_for observed page outside allowlist: {page.url}",
                        )
                    w_step: dict[str, Any] = {
                        "id": step_id,
                        "intent": intent,
                        "action": "wait_for",
                        "target": [{"strategy": "css", "value": css_val}],
                    }
                    if expect_text:
                        w_step["expect"] = {"text_contains": expect_text}
                    steps_draft.append(w_step)

                elif tc.name == "download":
                    ref_id, arg_err = _parse_int_arg(args, "ref_id")
                    if arg_err or ref_id is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.INVALID_FLOW,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=arg_err or "invalid download ref_id",
                        )
                    el = snap.get_element(ref_id)
                    if el is None:
                        return RecordResult(
                            status="failed",
                            reason=ReasonCode.PAGE_CHANGED,
                            step_screenshots=screenshots,
                            model_calls=model_calls,
                            error=f"unknown download ref_id={ref_id}",
                        )
                    steps_draft.append(
                        {
                            "id": step_id,
                            "intent": intent,
                            "action": "download",
                            "target": _candidates_to_dicts(el.candidates),
                        }
                    )

        finally:
            if context is not None:
                close_gated(context)
            browser.close()

    flow_data: dict[str, Any] = {
        "name": flow_name,
        "version": 1,
        "level": level,
        "sites": list(sites_tuple),
        "inputs": dict(inputs_schema),
        "outputs": outputs_mapping,
        "steps": steps_draft,
    }
    try:
        flow_def = validate_flow_data(flow_data)
    except Exception as exc:
        return RecordResult(
            status="failed",
            reason=ReasonCode.PAGE_CHANGED,
            step_screenshots=screenshots,
            model_calls=model_calls,
            error=sanitize_error(f"recorded flow failed validation: {exc}", secrets),
        )

    # W-06 / M6 mandatory gate: verify deterministically with ZERO model calls.
    # For write flows containing confirm:human steps, stop cleanly before the first confirm:human
    # step so recording never replays a write action a second time without human confirmation.
    has_confirm_step = any(s.confirm == "human" for s in flow_def.steps)
    replay_res = run(
        flow_def,
        sample_inputs,
        creds,
        workdir / "verify_replay",
        headless=headless,
        stop_before_confirm=(level == "write" and has_confirm_step),
        evidence_screenshots="all",
    )
    if replay_res.status != "passed":
        return RecordResult(
            status="failed",
            reason=replay_res.reason,
            flow=flow_def,
            replay_result=replay_res,
            step_screenshots=screenshots,
            model_calls=model_calls,
            error=f"zero-model replay verification failed: {replay_res.error}",
        )

    saved_path = (
        output_flow_path if output_flow_path is not None else (workdir / f"{flow_name}.yaml")
    )
    saved_path.parent.mkdir(parents=True, exist_ok=True)
    saved_path.write_text(
        yaml.safe_dump(flow_data, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    return RecordResult(
        status="saved",
        reason=ReasonCode.OK,
        flow=flow_def,
        flow_yaml_path=saved_path.name,
        replay_result=replay_res,
        step_screenshots=screenshots,
        model_calls=model_calls,
    )
