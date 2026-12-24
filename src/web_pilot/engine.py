"""Deterministic Playwright replay engine with evidence, allowlist, danger guard, and HITL."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
import urllib.parse
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, cast

from playwright.sync_api import Browser, BrowserContext, Locator, Page, sync_playwright

from web_pilot.credentials import (
    CredentialError,
    CredentialProvider,
    EncryptedStorageStateVault,
    collect_secrets,
)
from web_pilot.evidence import (
    resolve_screenshot_mode,
    take_screenshot,
    wants_after,
    wants_before,
)
from web_pilot.fastpath import FastPathBlocked, FastPathFallback, run_fast
from web_pilot.flow import (
    FlowDefinition,
    FlowStep,
    LocatorCandidate,
    StepExpect,
    matches_danger_keyword,
)
from web_pilot.hitl import detect_human_needed
from web_pilot.live_page import (
    IncompleteError,
    Loaded,
    OtherVersionError,
    Traffic,
    at_end,
    repeats,
    rows_after_click,
    settled_rows,
    stated_total,
)
from web_pilot.net_guard import (
    BlockedRequest,
    allow_queries,
    arm_login,
    close_policy,
    install_readonly_guard,
    open_human_window,
    open_login_window,
    policy_for,
)
from web_pilot.sanitize import sanitize_error, scrub_secrets
from web_pilot.shown_version import LINES_JS, Shows
from web_pilot.site_gate import close_gated, gate_for, is_site_allowed, new_gated_context

_VAR_TOKEN_RE = re.compile(r"\{([a-zA-Z0-9_.:-]+)\}")

_INPUT_REF_RE = re.compile(r"\{input\.([a-zA-Z0-9_-]+)\}")

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)
_DOWNLOAD_BAD_CHARS = frozenset('<>:"|?*')


def safe_download_name(suggested: str) -> str | None:
    """File name to store a download under, or None when the site's suggestion is unusable.

    Only the last path segment counts. A name that is empty, '.'/'..', has control characters,
    a drive/stream colon or other characters Windows forbids, a reserved device name, or ends in
    a dot or space is refused instead of being 'repaired' into something the site chose.
    """
    name = suggested.replace("\\", "/").rsplit("/", 1)[-1]
    if not name or name in {".", ".."} or len(name) > 200:
        return None
    if any(ord(ch) < 32 or ch in _DOWNLOAD_BAD_CHARS for ch in name):
        return None
    if name.endswith((".", " ")):
        return None
    if name.split(".", 1)[0].strip().lower() in _WINDOWS_RESERVED_NAMES:
        return None
    return name


def sha256_file(path: Path, *, chunk_size: int = 1 << 20) -> str:
    """SHA-256 of a file without ever holding it in memory."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _free_download_path(dl_dir: Path, name: str) -> Path:
    """dl_dir/name, or dl_dir/stem-N.ext when taken; always inside dl_dir."""
    root = dl_dir.resolve()
    candidate = dl_dir / name
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    counter = 2
    while candidate.exists():
        candidate = dl_dir / (f"{stem}-{counter}" + (f".{ext}" if ext else ""))
        counter += 1
    if not candidate.resolve().is_relative_to(root):
        raise ValueError("download path escapes the download directory")
    return candidate


class ReasonCode(StrEnum):
    OK = "OK"
    PAGE_CHANGED = "PAGE_CHANGED"
    EXPECT_FAILED = "EXPECT_FAILED"
    SITE_BLOCKED = "SITE_BLOCKED"
    DANGER_BLOCKED = "DANGER_BLOCKED"
    HUMAN_NEEDED = "HUMAN_NEEDED"
    TIMEOUT = "TIMEOUT"
    INVALID_FLOW = "INVALID_FLOW"
    CREDENTIAL_ERROR = "CREDENTIAL_ERROR"
    INCOMPLETE = "INCOMPLETE"  # a list was read, but rows are or may be missing


@dataclass
class StepEvidence:
    step_id: str
    action: str
    status: str  # passed | failed | human_needed | blocked
    reason: ReasonCode
    duration_ms: int
    screenshot_before: str | None = None
    screenshot_after: str | None = None
    snapshot_excerpt: str = ""
    locator_degraded: bool = False
    degraded_index: int = 0
    error: str = ""
    output: Any = None
    text_digest: str = ""
    screenshot_before_step: str = ""


@dataclass
class RunResult:
    status: str  # passed | failed | human_needed | blocked
    reason: ReasonCode
    outputs: dict[str, Any] = field(default_factory=dict)
    steps: list[StepEvidence] = field(default_factory=list)
    failed_step_id: str | None = None
    error: str = ""
    model_calls: int = 0
    fast_path: str = "off"  # off | http | fallback | blocked
    fast_path_fallback_reason: str = ""
    # every request the network guards refused (method, origin + path, reason), in order
    blocked_requests: list[BlockedRequest] = field(default_factory=list)
    #: Where the pages of the tables named the version: "" (not checked), "column" (in every row)
    #: or "page" (beside the table, whose rows a person should compare with the website).
    version_from: str = ""


# One definition, shared with the site gate (WB6).
_is_site_allowed = is_site_allowed


def _refused(context: BrowserContext) -> list[BlockedRequest]:
    """What the guards of `context` refused: write requests (readonly guard), then sites."""
    out: list[BlockedRequest] = []
    policy = policy_for(context)
    if policy is not None:
        out.extend(policy.blocked)
    gate = gate_for(context)
    if gate is not None:
        out.extend(gate.since(0))
    return out


def _resolve_value(
    template: str,
    *,
    inputs: dict[str, Any],
    step_outputs: dict[str, Any],
    creds: CredentialProvider | None,
) -> tuple[str, bool]:
    """Resolve {input.*}, {steps.*.out}, and {cred:*} templates.

    Returns (resolved_string, contained_credential).
    """
    used_cred = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal used_cred
        expr = m.group(1)
        if expr.startswith("cred:"):
            used_cred = True
            if creds is None:
                raise CredentialError(f"no credential provider for {expr}")
            return creds.get(expr[5:])
        if expr.startswith("input."):
            key = expr[6:]
            if key not in inputs:
                raise ValueError(f"missing runtime input: {key}")
            return str(inputs[key])
        if expr.startswith("steps."):
            parts = expr.split(".")
            if len(parts) >= 3 and parts[2] == "out":
                sid = parts[1]
                val = step_outputs.get(sid)
                if len(parts) == 3:
                    return str(val)
                if isinstance(val, dict):
                    return str(val.get(parts[3], ""))
        raise ValueError(f"unresolved template expression: {{{expr}}}")

    return _VAR_TOKEN_RE.sub(_repl, template), used_cred


def _build_locator(page: Page, cand: LocatorCandidate) -> Locator:
    st = cand.strategy
    if st == "role":
        if cand.name:
            return page.get_by_role(cand.role, name=cand.name, exact=cand.exact)  # type: ignore[arg-type]
        return page.get_by_role(cand.role)  # type: ignore[arg-type]
    if st == "label":
        return page.get_by_label(cand.value or cand.name, exact=cand.exact)
    if st == "text":
        return page.get_by_text(cand.value or cand.name, exact=cand.exact)
    if st == "test_id":
        return page.get_by_test_id(cand.value or cand.name)
    if st == "css":
        return page.locator(cand.value)
    raise ValueError(f"unsupported locator strategy: {st}")


def _fill_in(
    candidates: tuple[LocatorCandidate, ...], inputs: dict[str, Any]
) -> tuple[LocatorCandidate, ...]:
    """Candidates whose text names an input, such as the link that is called like the version."""

    def text(raw: str) -> str:
        return _INPUT_REF_RE.sub(lambda m: str(inputs.get(m.group(1), m.group(0))), raw)

    return tuple(
        c if c.strategy == "css" else replace(c, name=text(c.name), value=text(c.value))
        for c in candidates
    )


def _resolve_locator(
    page: Page,
    candidates: tuple[LocatorCandidate, ...],
) -> tuple[Locator | None, int]:
    """Try locator candidates in order; return first unique visible match and its index."""
    for idx, cand in enumerate(candidates):
        try:
            loc = _build_locator(page, cand)
            if loc.count() == 1 and loc.first.is_visible():
                return loc.first, idx
        except Exception:
            continue
    return None, -1


def _capture_snapshot_excerpt(page: Page, secrets: list[str], limit: int = 1200) -> str:
    """Capture a scrubbed text excerpt of the current page, masking password inputs."""
    try:
        # Mask any password input values before reading DOM text.
        body_text = str(
            page.evaluate(
                """() => {
                    const clone = document.body ? document.body.cloneNode(true) : null;
                    if (!clone) return "";
                    clone.querySelectorAll("input[type='password']").forEach(el => {
                        el.setAttribute("value", "***");
                    });
                    return (clone.innerText || "").trim();
                }"""
            )
        )
    except Exception:
        body_text = ""
    scrubbed = scrub_secrets(body_text, secrets)
    return scrubbed[:limit]


_ELEMENT_TEXTS_JS = """(el) => [
  typeof el.innerText === 'string' ? el.innerText : '',
  el.getAttribute('aria-label'),
  el.getAttribute('value'),
  el.getAttribute('title'),
  el.getAttribute('name'),
]"""


def _check_danger_element(
    loc: Locator,
    candidates: tuple[LocatorCandidate, ...],
    danger_keywords: tuple[str, ...],
) -> str | None:
    """Check declared locator text and live DOM text/attributes against danger keywords.

    Fail-closed (S4): if neither inner_text nor identifying attributes can be read from
    the live element, return '<unreadable_element>' rather than allowing the click.
    """
    for cand in candidates:
        hit = matches_danger_keyword(cand.display_text(), danger_keywords)
        if hit is not None:
            return hit
    # One round trip: visible text plus the four identifying attributes (was five).
    snippets: list[str] = []
    try:
        raw = loc.evaluate(_ELEMENT_TEXTS_JS, timeout=1500)
    except Exception:
        raw = None
    if isinstance(raw, list):
        snippets = [str(t).strip() for t in raw if t is not None and str(t).strip()]
    if not snippets:
        return "<unreadable_element>"
    for text in snippets:
        hit = matches_danger_keyword(text, danger_keywords)
        if hit is not None:
            return hit
    return None


def _check_expect(page: Page, expect: StepExpect, timeout_ms: int) -> str | None:
    """Verify step completion expectations; return failure description or None if satisfied."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    last_err = ""
    while time.monotonic() <= deadline:
        ok = True
        if expect.url_contains and expect.url_contains not in page.url:
            ok = False
            last_err = f"expected url containing '{expect.url_contains}', got '{page.url}'"
        if ok and expect.text_contains:
            try:
                body = str(page.locator("body").inner_text(timeout=1000))
            except Exception:
                body = ""
            if expect.text_contains not in body:
                ok = False
                last_err = f"expected page text containing '{expect.text_contains}'"
        if ok and expect.visible:
            loc, _ = _resolve_locator(page, expect.visible)
            if loc is None:
                ok = False
                last_err = "expected element to be visible"
        if ok and expect.hidden:
            loc, _ = _resolve_locator(page, expect.hidden)
            if loc is not None:
                ok = False
                last_err = "expected element to be hidden"
        if ok:
            return None
        time.sleep(0.05)
    return last_err or "expectation not satisfied"


#: Requests that a recording could not show: those of a SharedWorker belong to no page, and a
#: background fetch is sent by the browser itself, past both gates of net_guard. In Chrome 128 it
#: does not go through the proxy of its context either: only this argument stops it.
_BROWSER_ARGS = ("--disable-shared-workers", "--disable-blink-features=BackgroundFetch")


def _launch_chromium(pw: Any, *, headless: bool) -> Browser:
    def launch(**kwargs: Any) -> Browser:
        return cast(Browser, pw.chromium.launch(headless=headless, args=_BROWSER_ARGS, **kwargs))

    env_bin = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", "").strip()
    if env_bin:
        return launch(executable_path=env_bin)
    try:
        return launch()
    except Exception:
        for candidate in (
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
        ):
            if shutil.which(candidate) or Path(candidate).exists():
                return launch(executable_path=candidate)
        raise


_TABLE_JS = """(table, at) => ({
  // a "gutter" is the header's filler above the scroll bar, not a column
  headers: [...table.querySelectorAll('thead th:not(.gutter)')].map(e => e.innerText),
  rows: [...table.querySelectorAll('tbody tr')].map(
    tr => [...tr.querySelectorAll('td')].map(e => e.innerText)
  ),
  // at: nothing, or where the page names the version ("" for a column); see shown_version.py
  view: at == null ? null : {
    ...LINES([table]),
    spots: (at ? [...document.querySelectorAll(at)] : []).filter(e => {
      const box = e.getBoundingClientRect();
      return box.width > 0 && box.height > 0 && getComputedStyle(e).visibility === 'visible';
    }).map(e => e.innerText.replace(/\\s+/g, ' ').trim()),
  },
})""".replace("LINES", f"({LINES_JS})")


def _scrub_rows(rows: list[dict[str, str]], secrets: list[str]) -> list[dict[str, str]]:
    """Table cells (and headers) with known secrets masked, like every other read output."""
    return [
        {scrub_secrets(k, secrets): scrub_secrets(v, secrets) for k, v in r.items()} for r in rows
    ]


def _read_table_rows(
    page: Page,
    table_loc: Locator,
    *,
    strict: bool = False,
    shows: Shows | None = None,
    inputs: dict[str, Any] | None = None,
    columns: Sequence[str] = (),
) -> list[dict[str, str]]:
    """Read a table with a single round trip, and what the page says about the version with it."""
    data = table_loc.evaluate(_TABLE_JS, *([] if shows is None else [shows.at]))
    headers = [str(h).strip() for h in data["headers"]]
    if columns and headers != list(columns):
        raise OtherVersionError("the table has other columns than the one that was recorded")
    named = [h for h in headers if h]
    if len(set(named)) != len(named):
        raise IncompleteError("two columns of the table have the same name")
    rows_out: list[dict[str, str]] = []
    for raw_cells in data["rows"]:
        cells = [str(c).strip() for c in raw_cells]
        if headers and len(headers) == len(cells):
            rows_out.append(dict(zip(headers, cells, strict=False)))
        elif strict:
            raise IncompleteError("a row has not as many cells as the header")
        else:
            rows_out.append({f"col_{i}": v for i, v in enumerate(cells)})
    if shows is not None and (problem := shows.problem(inputs or {}, data["view"], rows_out)):
        raise OtherVersionError(problem)
    return rows_out


def _select_pool(pool: Any, *, headless: bool) -> Any:
    """The pool to use for this run, or None for a cold start.

    A pool only serves runs of its own kind: a visible window (a person at a second factor, QR
    code or debug session) never comes out of the headless pool.
    """
    if pool is not None and pool.usable_for(headless):
        return pool
    return None


@contextmanager
def browser_session(pool: Any, *, headless: bool) -> Iterator[Browser]:
    """A browser for one run: from the pool when it fits, otherwise started (and closed) here.

    The browser is shared, the context is not: callers create their own context from it and
    close it in their own ``finally``.
    """
    chosen = _select_pool(pool, headless=headless)
    if chosen is not None:
        with chosen.lease() as browser:
            yield browser
        return
    with sync_playwright() as pw:
        browser = _launch_chromium(pw, headless=headless)
        try:
            yield browser
        finally:
            browser.close()


def run(
    flow: FlowDefinition,
    inputs: dict[str, Any] | None,
    creds: CredentialProvider | None,
    workdir: Path | str,
    *,
    headless: bool = True,
    timeout_ms: int = 8000,
    start_step_id: str | None = None,
    initial_outputs: dict[str, Any] | None = None,
    storage_state_path: Path | None = None,
    storage_state_ttl_seconds: float = 3600.0,
    now_fn: Callable[[], float] | None = None,
    human_continue_hook: Callable[[Page, str], None] | None = None,
    confirm_hook: Callable[[str, str, str], bool] | None = None,
    stop_before_confirm: bool = False,
    context_setup_hook: Callable[[BrowserContext, list[bool]], None] | None = None,
    evidence_screenshots: str | None = None,
    pool: Any = None,
) -> RunResult:
    """Execute a validated FlowDefinition deterministically with zero model calls (W-03/W-04)."""
    shot_mode = resolve_screenshot_mode(
        flow.level,
        evidence_screenshots or flow.evidence_screenshots,
        debug=not headless,
    )
    wd = Path(workdir)
    ev_dir = wd / "evidence"
    dl_dir = wd / "downloads"
    ev_dir.mkdir(parents=True, exist_ok=True)
    dl_dir.mkdir(parents=True, exist_ok=True)

    run_inputs = dict(inputs or {})
    step_outputs: dict[str, Any] = dict(initial_outputs or {})
    secrets = collect_secrets(creds)
    evidence_list: list[StepEvidence] = []

    vault: EncryptedStorageStateVault | None = None
    loaded_state: dict[str, Any] | None = None
    if storage_state_path is not None:
        vault = EncryptedStorageStateVault(
            storage_state_path,
            ttl_seconds=storage_state_ttl_seconds,
        )
        ts = now_fn() if now_fn is not None else time.time()
        loaded_state = vault.load(now=ts)

    steps_to_run = list(flow.steps)
    if start_step_id is not None:
        ids = [s.id for s in steps_to_run]
        if start_step_id not in ids:
            return RunResult(
                status="failed",
                reason=ReasonCode.INVALID_FLOW,
                error=f"start_step_id not found: {start_step_id}",
                model_calls=0,
            )
        steps_to_run = steps_to_run[ids.index(start_step_id) :]

    # Opt-in HTTP fast path: readonly flows only (checked when the flow was loaded). Whatever it
    # cannot answer exactly as the browser would sends the WHOLE flow to the browser below.
    fast_state = "off"
    fast_reason = ""
    if (
        flow.fast_path == "http"
        and flow.level == "readonly"
        and start_step_id is None
        and not stop_before_confirm
    ):
        cookies = list((loaded_state or {}).get("cookies") or [])
        try:
            fast_evidence, fast_outputs = run_fast(
                flow, steps_to_run, run_inputs, step_outputs, creds, secrets, cookies
            )
        except FastPathBlocked as blocked:
            # Final: the request must not be made at all, so the browser does not get to try it.
            return RunResult(
                status="blocked",
                reason=ReasonCode(blocked.reason),
                failed_step_id=blocked.step_id or None,
                error=sanitize_error(str(blocked), secrets),
                model_calls=0,
                fast_path="blocked",
                fast_path_fallback_reason="",
            )
        except FastPathFallback as exc:
            fast_state, fast_reason = "fallback", sanitize_error(str(exc), secrets)
        else:
            return RunResult(
                status="passed",
                reason=ReasonCode.OK,
                outputs=_collect_flow_outputs(flow, run_inputs, fast_outputs, creds),
                steps=fast_evidence,
                model_calls=0,
                fast_path="http",
            )

    with browser_session(pool, headless=headless) as browser:
        ctx_kwargs: dict[str, Any] = {"accept_downloads": True}
        if loaded_state is not None:
            ctx_kwargs["storage_state"] = loaded_state
        # WB6: every request of this context goes through its own site gate (all levels).
        context: BrowserContext = new_gated_context(browser, flow.sites, **ctx_kwargs)
        in_login_step = [False]
        if flow.level == "readonly":
            # S4 network-level readonly fallback (shared implementation, see net_guard).
            try:
                install_readonly_guard(context, in_login_step)
            except BaseException:
                close_gated(context)
                raise
            if policy_for(context) is None:
                close_gated(context)
                raise RuntimeError("network guard is not installed on the run's context")
        if context_setup_hook is not None:
            context_setup_hook(context, in_login_step)

        page: Page = context.new_page()
        page.set_default_timeout(timeout_ms)
        traffic = Traffic(page)
        allow_queries(page, flow.query_posts, run_inputs)

        last_shot: list[str | None] = [None]
        try:
            for step in steps_to_run:
                # M6: verification replay stops cleanly before the first confirm:human step
                if stop_before_confirm and step.confirm == "human":
                    break
                attempts = step.retries + 1
                step_ev: StepEvidence | None = None
                for _attempt in range(attempts):
                    in_login_step[0] = step.action == "login"
                    try:
                        step_ev = _execute_step(
                            page=page,
                            context=context,
                            flow=flow,
                            step=step,
                            inputs=run_inputs,
                            step_outputs=step_outputs,
                            creds=creds,
                            secrets=secrets,
                            ev_dir=ev_dir,
                            dl_dir=dl_dir,
                            default_timeout_ms=timeout_ms,
                            vault=vault,
                            has_loaded_state=loaded_state is not None,
                            now_fn=now_fn,
                            human_continue_hook=human_continue_hook,
                            confirm_hook=confirm_hook,
                            stop_before_confirm=stop_before_confirm,
                            shot_mode=shot_mode,
                            is_last=step is steps_to_run[-1],
                            last_shot=last_shot,
                            traffic=traffic,
                        )
                    finally:
                        in_login_step[0] = False
                    if step_ev.status in {"passed", "stopped_before_confirm"}:
                        break
                    # Never retry security blocks or HITL stops
                    if step_ev.reason in {
                        ReasonCode.DANGER_BLOCKED,
                        ReasonCode.SITE_BLOCKED,
                        ReasonCode.HUMAN_NEEDED,
                        ReasonCode.CREDENTIAL_ERROR,
                        # The list may stand at a later page now: a retry would lose the first.
                        ReasonCode.INCOMPLETE,
                    }:
                        break
                assert step_ev is not None
                if step_ev.status == "stopped_before_confirm":
                    break
                evidence_list.append(step_ev)
                if step_ev.status != "passed":
                    return RunResult(
                        status=step_ev.status,
                        reason=step_ev.reason,
                        outputs=_collect_flow_outputs(flow, run_inputs, step_outputs, creds),
                        steps=evidence_list,
                        failed_step_id=step.id,
                        error=step_ev.error,
                        model_calls=0,
                        fast_path=fast_state,
                        fast_path_fallback_reason=fast_reason,
                        blocked_requests=_refused(context),
                    )
                if step_ev.output is not None:
                    step_outputs[step.id] = step_ev.output
                    if step.output_key:
                        step_outputs[step.output_key] = step_ev.output
            refused = _refused(context)
        finally:
            # a browser that died under the run: the run's own error is the one to report
            close_gated(context)

    return RunResult(
        status="passed",
        reason=ReasonCode.OK,
        outputs=_collect_flow_outputs(flow, run_inputs, step_outputs, creds),
        steps=evidence_list,
        model_calls=0,
        blocked_requests=refused,
        fast_path=fast_state,
        fast_path_fallback_reason=fast_reason,
        version_from=_version_from(flow),
    )


def _version_from(flow: FlowDefinition) -> str:
    shows = [s.shows for s in flow.steps if s.shows is not None]
    return "" if not shows else "column" if all(s.column for s in shows) else "page"


def _collect_flow_outputs(
    flow: FlowDefinition,
    inputs: dict[str, Any],
    step_outputs: dict[str, Any],
    creds: CredentialProvider | None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, expr in flow.outputs.items():
        if expr.startswith("{steps.") and expr.endswith(".out}"):
            sid = expr[len("{steps.") : -len(".out}")]
            if sid in step_outputs:
                out[k] = step_outputs[sid]
            continue
        try:
            val, _ = _resolve_value(expr, inputs=inputs, step_outputs=step_outputs, creds=creds)
            out[k] = val
        except Exception:
            continue
    return out


def _execute_step(
    *,
    page: Page,
    context: BrowserContext,
    traffic: Traffic,
    flow: FlowDefinition,
    step: FlowStep,
    inputs: dict[str, Any],
    step_outputs: dict[str, Any],
    creds: CredentialProvider | None,
    secrets: list[str],
    ev_dir: Path,
    dl_dir: Path,
    default_timeout_ms: int,
    vault: EncryptedStorageStateVault | None,
    has_loaded_state: bool,
    now_fn: Callable[[], float] | None,
    human_continue_hook: Callable[[Page, str], None] | None,
    confirm_hook: Callable[[str, str, str], bool] | None,
    stop_before_confirm: bool,
    shot_mode: str = "all",
    is_last: bool = False,
    last_shot: list[str | None] | None = None,
) -> StepEvidence:
    t0 = time.monotonic()
    step_timeout = step.timeout_ms or default_timeout_ms
    step = replace(step, target=_fill_in(step.target, inputs))
    before_path = ev_dir / f"{step.id}_before.png"
    after_path = ev_dir / f"{step.id}_after.png"
    retained: list[str | None] = last_shot if last_shot is not None else [None]
    before_str: str | None = None
    if wants_before(shot_mode, flow.level, step.action):
        try:
            take_screenshot(page, before_path, secrets=secrets)
            before_str = before_path.name
            retained[0] = before_str
        except Exception:
            before_str = None

    retained_before = retained[0] if before_str is None else None
    degraded = False
    degraded_idx = 0
    step_output: Any = None

    def _finish(
        status: str,
        reason: ReasonCode,
        error: str = "",
        out_val: Any = None,
    ) -> StepEvidence:
        after_str: str | None = None
        passed = status in {"passed", "stopped_before_confirm"}
        if wants_after(shot_mode, step.action, passed=passed, is_last=is_last):
            try:
                take_screenshot(page, after_path, secrets=secrets)
                after_str = after_path.name
                retained[0] = after_str
            except Exception:
                after_str = None
        # A failed step with no "before" picture of its own points at the state it started from.
        shown_before = before_str if (before_str or passed) else retained_before
        borrowed_from = ""
        if shown_before is not None and shown_before != before_str:
            # a failed step without its own "before" picture shows the last kept one: say whose
            borrowed_from = shown_before.rsplit("_", 1)[0]
        excerpt = _capture_snapshot_excerpt(page, secrets)
        dur = int((time.monotonic() - t0) * 1000)
        return StepEvidence(
            step_id=step.id,
            action=step.action,
            status=status,
            reason=reason,
            duration_ms=dur,
            screenshot_before=shown_before,
            screenshot_before_step=borrowed_from,
            screenshot_after=after_str,
            snapshot_excerpt=excerpt,
            text_digest=hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
            locator_degraded=degraded,
            degraded_index=degraded_idx,
            error=sanitize_error(error, secrets) if error else "",
            output=out_val,
        )

    def _find(candidates: tuple[LocatorCandidate, ...]) -> tuple[Locator | None, int]:
        """Like _resolve_locator, but gives a page that is still loading the time to show it."""
        found: tuple[Locator | None, int] = (None, -1)

        def there() -> bool:
            nonlocal found
            found = _resolve_locator(page, candidates)
            return found[0] is not None

        traffic.wait(time.monotonic() + step_timeout / 1000.0, there)
        return found

    def _stop_if_human_needed() -> StepEvidence | None:
        """Second factor, captcha or QR code on the page we just reached: stop (or hand over)."""
        hit = detect_human_needed(
            page, extra_selectors=flow.hitl_selectors, extra_keywords=flow.hitl_keywords
        )
        if hit is None:
            return None
        if human_continue_hook is None:
            return _finish(
                "human_needed",
                ReasonCode.HUMAN_NEEDED,
                f"human action required ({hit.kind}): {hit.detail}",
            )
        open_human_window(context, page, flow.danger_keywords)
        try:
            human_continue_hook(page, hit.kind)
        finally:
            close_policy(context)
        return None

    if step.action in {"goto", "click", "fill", "select", "check", "press"}:
        traffic.begin(step.id)

    try:
        if step.confirm == "human" and step.action not in {"click", "read_table"}:
            if stop_before_confirm:
                return _finish("stopped_before_confirm", ReasonCode.OK)
            if confirm_hook is None:
                return _finish(
                    "human_needed",
                    ReasonCode.HUMAN_NEEDED,
                    f"step '{step.id}' requires human confirmation (confirm:human) "
                    "but no confirm_hook was provided",
                )
            if not confirm_hook(step.id, step.intent, "confirm:human"):
                return _finish(
                    "blocked",
                    ReasonCode.DANGER_BLOCKED,
                    f"human rejected confirmation for step '{step.id}'",
                )

        if step.action == "goto":
            if not step.url:
                return _finish("failed", ReasonCode.INVALID_FLOW, "goto step missing url")
            target_url, _ = _resolve_value(
                step.url, inputs=inputs, step_outputs=step_outputs, creds=creds
            )
            if not _is_site_allowed(target_url, flow.sites):
                return _finish(
                    "blocked", ReasonCode.SITE_BLOCKED, f"site not in allowlist: {target_url}"
                )
            if flow.level == "readonly":
                # Same rule as the fast path: a GET to a path or query that names a danger word
                # (e.g. /delete?id=1) is not a read and is never sent.
                parts = urllib.parse.urlsplit(target_url)
                hit = matches_danger_keyword(
                    urllib.parse.unquote(f"{parts.path}?{parts.query}"), flow.danger_keywords
                )
                if hit is not None:
                    return _finish(
                        "blocked",
                        ReasonCode.DANGER_BLOCKED,
                        f"readonly flow blocked a url containing the danger word '{hit}'",
                    )
            gate = gate_for(context)
            mark = gate.count() if gate is not None else 0
            try:
                page.goto(target_url, wait_until="domcontentloaded", timeout=step_timeout)
            except Exception:
                refused_nav = gate.since(mark) if gate is not None else []
                if refused_nav:
                    # the gate answered a hop outside the allowlist before it was sent
                    return _finish(
                        "blocked",
                        ReasonCode.SITE_BLOCKED,
                        "redirect outside allowlist refused before it was sent: "
                        f"{refused_nav[0].target}",
                    )
                raise
            if not _is_site_allowed(page.url, flow.sites):
                refused_nav = gate.since(mark) if gate is not None else []
                refused_msg = "redirect outside allowlist refused before it was sent"
                detail = (
                    f"{refused_msg}: {refused_nav[0].target}"
                    if refused_nav
                    else f"redirected outside allowlist: {page.url}"
                )
                return _finish("blocked", ReasonCode.SITE_BLOCKED, detail)
            stopped = _stop_if_human_needed()
            if stopped is not None:
                return stopped

        elif step.action == "login":
            # If a valid encrypted storageState was loaded and expect already holds, skip re-login.
            skip_login = False
            if has_loaded_state and step.url:
                check_url, _ = _resolve_value(
                    step.url, inputs=inputs, step_outputs=step_outputs, creds=creds
                )
                if not _is_site_allowed(check_url, flow.sites):
                    return _finish(
                        "blocked", ReasonCode.SITE_BLOCKED, f"site not in allowlist: {check_url}"
                    )
                # Check if session cookie already exists in context
                if context.cookies():
                    skip_login = True

            if not skip_login:
                if step.url:
                    login_url, _ = _resolve_value(
                        step.url, inputs=inputs, step_outputs=step_outputs, creds=creds
                    )
                    if not _is_site_allowed(login_url, flow.sites):
                        return _finish(
                            "blocked",
                            ReasonCode.SITE_BLOCKED,
                            f"site not in allowlist: {login_url}",
                        )
                    page.goto(login_url, wait_until="domcontentloaded", timeout=step_timeout)

                hitl = detect_human_needed(
                    page,
                    extra_selectors=flow.hitl_selectors,
                    extra_keywords=flow.hitl_keywords,
                )
                if hitl is not None:
                    if human_continue_hook is not None:
                        open_human_window(context, page, flow.danger_keywords)
                        try:
                            human_continue_hook(page, hitl.kind)
                        finally:
                            close_policy(context)
                    else:
                        return _finish(
                            "human_needed",
                            ReasonCode.HUMAN_NEEDED,
                            f"human action required ({hitl.kind}): {hitl.detail}",
                        )
                else:
                    if step.username_target and step.username is not None:
                        u_loc, idx = _resolve_locator(page, step.username_target)
                        if u_loc is None:
                            return _finish(
                                "failed", ReasonCode.PAGE_CHANGED, "login username field not found"
                            )
                        if idx > 0:
                            degraded, degraded_idx = True, idx
                        u_val, _ = _resolve_value(
                            step.username, inputs=inputs, step_outputs=step_outputs, creds=creds
                        )
                        u_loc.fill(u_val, timeout=step_timeout)

                    password_box: Any = None
                    if step.password_target and step.password is not None:
                        p_loc, idx = _resolve_locator(page, step.password_target)
                        if p_loc is None:
                            return _finish(
                                "failed", ReasonCode.PAGE_CHANGED, "login password field not found"
                            )
                        if idx > 0:
                            degraded, degraded_idx = True, idx
                        p_val, _ = _resolve_value(
                            step.password, inputs=inputs, step_outputs=step_outputs, creds=creds
                        )
                        p_loc.fill(p_val, timeout=step_timeout)
                        password_box = p_loc

                    if step.submit_target:
                        s_loc, idx = _resolve_locator(page, step.submit_target)
                        if s_loc is None:
                            return _finish(
                                "failed", ReasonCode.PAGE_CHANGED, "login submit button not found"
                            )
                        if idx > 0:
                            degraded, degraded_idx = True, idx
                        # The login POST is allowed only to the credential form's own target.
                        if password_box is not None:
                            refusal = arm_login(
                                context,
                                page,
                                password_box,
                                flow.danger_keywords,
                                login_path=flow.login_path,
                            )
                            if refusal is not None:
                                return _finish("blocked", ReasonCode.DANGER_BLOCKED, refusal)
                        open_login_window(context)
                        try:
                            if flow.login_path:
                                # A script login has no navigation to wait for: hold the window
                                # open until the declared login POST has been answered.
                                declared = flow.login_path
                                with page.expect_response(
                                    lambda r: (
                                        r.request.method == "POST"
                                        and urllib.parse.urlsplit(r.url).path == declared
                                    ),
                                    timeout=step_timeout,
                                ):
                                    s_loc.click(timeout=step_timeout)
                            else:
                                s_loc.click(timeout=step_timeout)
                            page.wait_for_load_state("domcontentloaded", timeout=step_timeout)
                        finally:
                            close_policy(context)

                    # Re-check HITL after submitting login (e.g. redirected to 2FA/CAPTCHA)
                    post_hitl = detect_human_needed(
                        page,
                        extra_selectors=flow.hitl_selectors,
                        extra_keywords=flow.hitl_keywords,
                    )
                    if post_hitl is not None:
                        if human_continue_hook is not None:
                            open_human_window(context, page, flow.danger_keywords)
                            try:
                                human_continue_hook(page, post_hitl.kind)
                            finally:
                                close_policy(context)
                        else:
                            return _finish(
                                "human_needed",
                                ReasonCode.HUMAN_NEEDED,
                                f"human action required ({post_hitl.kind}): {post_hitl.detail}",
                            )

                if vault is not None:
                    ts = now_fn() if now_fn is not None else time.time()
                    vault.save(dict(context.storage_state()), now=ts)

        elif step.action == "click":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "click target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            # R1: readonly danger-word hard block BEFORE clicking
            if flow.level == "readonly":
                hit = _check_danger_element(loc, step.target, flow.danger_keywords)
                if hit is not None:
                    return _finish(
                        "blocked",
                        ReasonCode.DANGER_BLOCKED,
                        f"readonly flow blocked danger click matching '{hit}'",
                    )
            else:
                # M3: write flow confirm:human or runtime danger click requires human confirmation
                hit = _check_danger_element(loc, step.target, flow.danger_keywords)
                if step.confirm == "human" or hit is not None:
                    if stop_before_confirm:
                        return _finish("stopped_before_confirm", ReasonCode.OK)
                    reason_kw = hit or "confirm:human"
                    if confirm_hook is None:
                        return _finish(
                            "human_needed",
                            ReasonCode.HUMAN_NEEDED,
                            f"step '{step.id}' requires human confirmation ({reason_kw}) "
                            "but no confirm_hook was provided",
                        )
                    if not confirm_hook(step.id, step.intent, reason_kw):
                        return _finish(
                            "blocked",
                            ReasonCode.DANGER_BLOCKED,
                            f"human rejected confirmation for step '{step.id}' ({reason_kw})",
                        )
            url_before_click = page.url
            try:
                loc.click(timeout=min(step_timeout, 2500))
            except Exception as exc:
                return _finish(
                    "failed", ReasonCode.PAGE_CHANGED, f"click blocked or intercepted: {exc}"
                )
            if not _is_site_allowed(page.url, flow.sites):
                return _finish(
                    "blocked", ReasonCode.SITE_BLOCKED, f"navigation outside allowlist: {page.url}"
                )
            if page.url != url_before_click or step.expect is not None:
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=min(step_timeout, 3000))
                except Exception:
                    pass
            # Always: a second factor or captcha can open in place, on the same URL, with no
            # `expect` on the step. The check is one round trip.
            stopped = _stop_if_human_needed()
            if stopped is not None:
                return stopped

        elif step.action == "fill":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "fill target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            val, _ = _resolve_value(
                step.value or "", inputs=inputs, step_outputs=step_outputs, creds=creds
            )
            loc.fill(val, timeout=step_timeout)

        elif step.action == "select":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "select target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            val, _ = _resolve_value(
                step.value or "", inputs=inputs, step_outputs=step_outputs, creds=creds
            )
            loc.select_option(val, timeout=step_timeout)

        elif step.action == "check":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "checkbox target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            loc.check(timeout=step_timeout)

        elif step.action == "press":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "press target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            loc.press(step.value or "Enter", timeout=step_timeout)

        elif step.action == "wait_for":
            if step.target:
                loc, idx = _resolve_locator(page, step.target)
                if loc is None:
                    deadline = time.monotonic() + (step_timeout / 1000.0)
                    while time.monotonic() < deadline and loc is None:
                        time.sleep(0.05)
                        loc, idx = _resolve_locator(page, step.target)
                if loc is None:
                    return _finish("failed", ReasonCode.TIMEOUT, "wait_for target timed out")
                if idx > 0:
                    degraded, degraded_idx = True, idx

        elif step.action == "read_text":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "read_text target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            step_output = scrub_secrets(str(loc.inner_text(timeout=step_timeout)).strip(), secrets)

        elif step.action == "read_table":
            loc, idx = _find(step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "read_table target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx

            def _rows() -> list[dict[str, str]]:
                table, _ = _resolve_locator(page, step.target)
                if table is None:
                    raise IncompleteError("the table is gone")
                return _read_table_rows(
                    page,
                    table,
                    strict=loaded.strict,
                    shows=step.shows,
                    inputs=inputs,
                    columns=step.columns,
                )

            evidence = step.loaded_by.filled(inputs) if step.loaded_by is not None else None
            loaded = Loaded(traffic, evidence, flow.query_posts, inputs)
            wait_s = step_timeout / 1000.0
            shown = settled_rows(loaded, traffic, _rows, wait_s)
            all_rows = list(shown)
            table, _ = _resolve_locator(page, step.target)
            total = None if table is None else stated_total(table)
            page_no = 1
            while step.next_target:
                next_loc, _ = _resolve_locator(page, step.next_target)
                if next_loc is None and any(
                    _build_locator(page, c).count() for c in step.next_target
                ):
                    raise IncompleteError("the next-page button is hidden or not the only one")
                if next_loc is None or at_end(next_loc):
                    break
                if page_no >= step.max_pages:
                    raise IncompleteError(f"there are more than {step.max_pages} pages")
                # M4: read_table pagination button must pass the same danger-element guard
                next_hit = _check_danger_element(next_loc, step.next_target, flow.danger_keywords)
                if next_hit is not None:
                    if flow.level == "readonly":
                        return _finish(
                            "blocked",
                            ReasonCode.DANGER_BLOCKED,
                            f"readonly flow blocked danger read_table next ('{next_hit}')",
                        )
                    if stop_before_confirm:
                        return _finish("stopped_before_confirm", ReasonCode.OK)
                    if confirm_hook is None:
                        return _finish(
                            "human_needed",
                            ReasonCode.HUMAN_NEEDED,
                            f"read_table next '{step.id}' requires human confirmation ({next_hit}) "
                            "but no confirm_hook was provided",
                        )
                    if not confirm_hook(step.id, step.intent, next_hit):
                        return _finish(
                            "blocked",
                            ReasonCode.DANGER_BLOCKED,
                            f"human rejected confirmation for read_table next '{step.id}'",
                        )
                click = partial(next_loc.click, timeout=min(step_timeout, 2500))
                try:
                    more = rows_after_click(
                        loaded, traffic, click, _rows, shown, page_no + 1, total, wait_s
                    )
                except IncompleteError:
                    raise
                except Exception as exc:
                    return _finish(
                        "failed", ReasonCode.PAGE_CHANGED, f"next page click blocked: {exc}"
                    )
                if not _is_site_allowed(page.url, flow.sites):
                    return _finish(
                        "blocked",
                        ReasonCode.SITE_BLOCKED,
                        f"read_table pagination navigated outside allowlist: {page.url}",
                    )
                if more is None:
                    break
                # The list moved while it was paged through: this row pushed another one out.
                if loaded.strict and repeats(all_rows, more):
                    raise IncompleteError(f"page {page_no + 1} repeats a row of an earlier page")
                shown, page_no = more, page_no + 1
                all_rows.extend(shown)
            if total is not None and total != len(all_rows):
                raise IncompleteError(f"the page says {total} rows, {len(all_rows)} were read")
            if step.shows is not None:
                _rows()  # a page that names another version by now was not done loading
            step_output = _scrub_rows(all_rows, secrets)

        elif step.action == "download":
            loc, idx = _resolve_locator(page, step.target)
            if loc is None:
                # Wait briefly for async download link to appear
                deadline = time.monotonic() + (step_timeout / 1000.0)
                while time.monotonic() < deadline and loc is None:
                    time.sleep(0.05)
                    loc, idx = _resolve_locator(page, step.target)
            if loc is None:
                return _finish("failed", ReasonCode.PAGE_CHANGED, "download target not found")
            if idx > 0:
                degraded, degraded_idx = True, idx
            with page.expect_download(timeout=step_timeout) as dl_info:
                loc.click(timeout=step_timeout)
            dl = dl_info.value
            safe_name = safe_download_name(str(dl.suggested_filename))
            if safe_name is None:
                return _finish(
                    "blocked", ReasonCode.DANGER_BLOCKED, "download file name was rejected"
                )
            dest = _free_download_path(dl_dir, safe_name)
            dl.save_as(str(dest))
            sha256 = sha256_file(dest)
            step_output = {"filename": dest.name, "sha256": sha256, "size": dest.stat().st_size}

        elif step.action == "assert":
            if step.expect is None:
                return _finish("failed", ReasonCode.INVALID_FLOW, "assert step missing expect")

        else:
            return _finish("failed", ReasonCode.INVALID_FLOW, f"unsupported action: {step.action}")

        if step.expect is not None:
            exp_err = _check_expect(page, step.expect, step_timeout)
            if exp_err is not None:
                return _finish("failed", ReasonCode.EXPECT_FAILED, exp_err)

        if step.action in {"click", "fill", "select", "check", "press"}:
            traffic.touch()
        return _finish("passed", ReasonCode.OK, out_val=step_output)

    except CredentialError as exc:
        return _finish("failed", ReasonCode.CREDENTIAL_ERROR, str(exc))
    except IncompleteError as exc:
        return _finish("failed", ReasonCode.INCOMPLETE, str(exc))
    except Exception as exc:
        return _finish("failed", ReasonCode.PAGE_CHANGED, str(exc))
