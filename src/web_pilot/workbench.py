"""Optional server-side rendered FastAPI workbench for web-pilot (W-08, R7).

Design & security rules:
- The look of VersionRelay and ReleasePilot (workbench_style.py), light and dark, no gray
- Chinese UI
- Loopback-only host binding (127.0.0.1, localhost, ::1)
- CSRF token + same-origin Origin/Referer check on all POST write endpoints
"""

from __future__ import annotations

import hmac
import html
import json
import secrets as py_secrets
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from web_pilot.engine import RunResult
from web_pilot.flow import FlowDefinition, load_flow
from web_pilot.healer import HealProposal, accept_proposal, load_proposal, reject_proposal
from web_pilot.sanitize import sanitize_error
from web_pilot.workbench_style import ICONS, PARTS, TOKENS

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_host(host: str) -> bool:
    """Return True iff host is strictly a loopback address."""
    cleaned = host.strip().lower().strip("[]")
    return cleaned in _LOOPBACK_HOSTS


def validate_workbench_host(host: str) -> str:
    """Reject any non-loopback bind host (M2 security guard)."""
    cleaned = host.strip()
    if not is_loopback_host(cleaned):
        raise ValueError(
            f"workbench refuses to bind non-loopback host '{cleaned}'; "
            "only 127.0.0.1, localhost, or ::1 are allowed"
        )
    return cleaned


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _icon(name: str) -> str:
    return f'<svg class="i" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


def _tone(status: str) -> str:
    s = status.lower()
    if s in {"passed", "accepted", "readonly", "resumed", "verified"}:
        return "sealed"
    if s in {"pending", "write", "human_needed", "human_marked"}:
        return "pending"
    return "danger"


def _cap(status: str) -> str:
    """The state in one word, in its colour."""
    return f'<span class="cap" data-tone="{_tone(status)}">{_esc(_status_label(status))}</span>'


def _status_label(status: str) -> str:
    mapping = {
        "passed": "通过",
        "verified": "已验证",
        "failed": "失败",
        "blocked": "已拦截",
        "human_needed": "需人工介入",
        "resumed": "已恢复继续",
        "human_marked": "已标记（仅标记，需重新运行）",
        "pending": "待采纳",
        "accepted": "已采纳",
        "rejected": "已驳回",
        "readonly": "只读",
        "write": "写入",
    }
    return mapping.get(status.lower(), status)


#: Light or dark: as the computer says, until the person presses the button at the top.
_THEME_KEEP = (
    'try{var t=localStorage.getItem("wp-theme");if(t==="light"||t==="dark")'
    'document.documentElement.setAttribute("data-theme",t)}catch(e){}'
)
_THEME_JS = """(() => {
  const root = document.documentElement, button = document.getElementById("btn-theme");
  const dark = () => root.dataset.theme ? root.dataset.theme === "dark"
    : matchMedia("(prefers-color-scheme: dark)").matches;
  const show = () => {
    const label = dark() ? "切换到浅色模式" : "切换到深色模式";
    button.title = label;
    button.setAttribute("aria-label", label);
    button.querySelector(".to-light").toggleAttribute("hidden", !dark());
    button.querySelector(".to-dark").toggleAttribute("hidden", dark());
  };
  button.addEventListener("click", () => {
    root.dataset.theme = dark() ? "light" : "dark";
    try { localStorage.setItem("wp-theme", root.dataset.theme); } catch (e) { /* not kept */ }
    show();
  });
  show();
})();"""


def _render_page(title: str, body: str) -> str:
    return (
        "<!doctype html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{_esc(title)} · 流程工作台</title>\n"
        f"  <script>{_THEME_KEEP}</script>\n"
        f"  <style>{TOKENS}{PARTS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <header class="topbar"><div class="container">\n'
        f'    <a class="brand" href="/"><span class="brand-mark">{_icon("monitor")}</span>'
        "流程工作台</a>\n"
        '    <nav class="nav" aria-label="主导航">\n'
        '      <a href="/#flows">流程</a>\n'
        '      <a href="/#runs">运行记录</a>\n'
        '      <a href="/#proposals">修复提案</a>\n'
        "    </nav>\n"
        '    <button id="btn-theme" class="btn btn-ghost btn-sm btn-icon" type="button" '
        f'aria-label="切换深浅色"><span class="to-light" hidden>{_icon("sun")}</span>'
        f'<span class="to-dark">{_icon("moon")}</span></button>\n'
        "  </div></header>\n"
        f'  <main class="container">{body}</main>\n'
        f"  <script>{_THEME_JS}</script>\n"
        "</body>\n"
        "</html>\n"
    )


def _head(title: str, meta: list[str], *, is_name: bool = False) -> str:
    """The large heading of a page. ``meta``: what stands below it, as HTML."""
    small = ' class="is-long"' if is_name else ""
    below = "".join(f"<span>{m}</span>" for m in meta)
    return (
        f'<header class="page-head"><div><h1{small}>{_esc(title)}</h1>'
        f'<p class="meta">{below}</p></div></header>'
    )


def _strip(phase: str, icon: str, title: str, text: str, actions: str = "") -> str:
    """The dark strip: what is to be done now."""
    return (
        f'<section class="pub-strip" data-phase="{phase}"><div class="strip-main">'
        f'<span class="strip-mark">{_icon(icon)}</span>'
        f'<div class="grow"><h2>{_esc(title)}</h2><p>{_esc(text)}</p></div>'
        f'<div class="strip-acts">{actions}</div></div></section>'
    )


def _section(anchor: str, title: str, inner: str, count: int | None = None) -> str:
    number = f'<span class="count">{count}</span>' if count is not None else ""
    return (
        f'<section class="section" id="{anchor}">'
        f'<div class="section-head"><h2>{_esc(title)}</h2>{number}</div>'
        f"{inner}</section>"
    )


def _row(name: str, sub: str, state: str, link: str = "", link_text: str = "") -> str:
    """One line of a list. ``sub`` and ``state`` are HTML."""
    button = f'<a class="btn btn-sm" href="{_esc(link)}">{_esc(link_text)}</a>' if link else ""
    columns = "minmax(0,1fr) auto auto" if link else "minmax(0,1fr) auto"
    return (
        f'<div class="lrow" style="grid-template-columns:{columns}">'
        f'<div><b class="fname">{_esc(name)}</b><div class="sub">{sub}</div></div>'
        f"{state}{button}</div>"
    )


def _shot(address: str, text: str) -> str:
    label = _esc(text)
    return (
        f"<figure><figcaption>{label}</figcaption>"
        f'<img src="{_esc(address)}" alt="{label}"></figure>'
    )


def save_run_record(
    runs_dir: Path | str,
    *,
    run_id: str,
    flow_name: str,
    result: RunResult,
    evidence_dir: Path | str | None = None,
    started_at: str = "",
) -> Path:
    """Persist a RunResult summary JSON so the workbench can display timeline & evidence."""
    rd = Path(runs_dir)
    rd.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "run_id": run_id,
        "flow_name": flow_name,
        "status": result.status,
        "reason": result.reason.value,
        "failed_step_id": result.failed_step_id,
        "error": result.error,
        "model_calls": result.model_calls,
        "started_at": started_at,
        "evidence_dir": str(evidence_dir) if evidence_dir is not None else "",
        "human_continued": False,
        "steps": [
            {
                "step_id": s.step_id,
                "action": s.action,
                "status": s.status,
                "reason": s.reason.value,
                "duration_ms": s.duration_ms,
                "screenshot_before": s.screenshot_before,
                "screenshot_after": s.screenshot_after,
                "snapshot_excerpt": s.snapshot_excerpt,
                "error": s.error,
            }
            for s in result.steps
        ],
    }
    out_path = rd / f"{run_id}.json"
    out_path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path


@dataclass
class WorkbenchConfig:
    flows_dir: Path
    runs_dir: Path
    proposals_dir: Path
    evidence_dir: Path
    on_human_continue: Callable[[str], None] | None = None


_NO_FLOW = "matching flow file not found"
_BROKEN = "the record of this run cannot be read"
_CHANGED = "flow file changed since proposal was created; refusing to overwrite"
#: What a person reads instead of the words for programs.
_WHY_NOT = {
    _NO_FLOW: "要改的流程文件已经不在这台电脑上，没有采纳。把文件放回原处，再打开提案采纳。",
    _BROKEN: "这次运行的记录文件坏了，读不出来。可以重新运行一次，其他记录不受影响。",
    "invalid run record": "这次运行的记录文件坏了，读不出来。可以重新运行一次，其他记录不受影响。",
    _CHANGED: "提案生成以后，流程文件又改过，没有采纳。请按现在的流程重新运行，生成新的提案。",
}


def _why_not(status: int, detail: str) -> str:
    """The reason, for a person."""
    if "is not pending" in detail:
        return "这份提案已经处理过，这次没有再改。请回到首页看它现在的状态。"
    if detail in _WHY_NOT:
        return _WHY_NOT[detail]
    if status == 400:
        return f"请把这句话发给管理员：{detail}"
    general = {
        404: "网址可能抄错了，或者记录已经不在这台电脑上。",
        403: "页面可能已经过期，请回到首页重新打开再操作。",
    }
    return general.get(status, detail)


#: The codes of ReasonCode in words. The code stays beside them, for whoever is asked for help.
_REASONS = {
    "PAGE_CHANGED": "网页变了",
    "EXPECT_FAILED": "结果和预期不一样",
    "SITE_BLOCKED": "网站不在允许范围内",
    "DANGER_BLOCKED": "拦下了可能改动数据的操作",
    "HUMAN_NEEDED": "需要人处理",
    "TIMEOUT": "等太久没有反应",
    "INVALID_FLOW": "流程文件不对",
    "CREDENTIAL_ERROR": "登录信息有问题",
    "INCOMPLETE": "列表可能没有读全",
}


def _reason(code: str) -> str:
    words = _REASONS.get(code)
    return f"{words}（{code}）" if words else code


def _code(rec: dict[str, Any]) -> str:
    """The reason of a run, when there is something to explain."""
    code = str(rec.get("reason", ""))
    return f"，原因：{_esc(_reason(code))}" if code and code != "OK" else ""


def _source_html(prop: Any) -> str:
    """Where the proposal came from. A heuristic one is marked loudly and shows its score."""
    if prop.source == "heuristic":
        score = f"{prop.score:.2f}" if prop.score is not None else "?"
        return (
            '<span class="cap" data-tone="pending" title="source=heuristic">按相似度猜的</span> '
            f"相似度 {_esc(score)}：未调用模型，由名称相似度预匹配得出，请对照截图确认后再采纳"
        )
    words = "模型给出的" if prop.source == "model" else _esc(prop.source)
    return f'<span class="cap" data-tone="idle" title="source={_esc(prop.source)}">{words}</span>'


def create_workbench_app(
    *,
    flows_dir: Path | str,
    runs_dir: Path | str,
    proposals_dir: Path | str,
    evidence_dir: Path | str | None = None,
    on_human_continue: Callable[[str], None] | None = None,
) -> FastAPI:
    """Create the FastAPI SSR workbench application (W-08) with CSRF + Origin enforcement."""
    cfg = WorkbenchConfig(
        flows_dir=Path(flows_dir),
        runs_dir=Path(runs_dir),
        proposals_dir=Path(proposals_dir),
        evidence_dir=Path(evidence_dir) if evidence_dir is not None else Path(runs_dir),
        on_human_continue=on_human_continue,
    )
    cfg.flows_dir.mkdir(parents=True, exist_ok=True)
    cfg.runs_dir.mkdir(parents=True, exist_ok=True)
    cfg.proposals_dir.mkdir(parents=True, exist_ok=True)
    cfg.evidence_dir.mkdir(parents=True, exist_ok=True)

    csrf_token = py_secrets.token_urlsafe(32)
    app = FastAPI(title="web-pilot 工作台", docs_url=None, redoc_url=None)
    app.state.csrf_token = csrf_token

    @app.exception_handler(StarletteHTTPException)
    async def problem(request: Request, exc: StarletteHTTPException) -> Response:
        """A person gets a page; a program gets what it got before."""
        if "text/html" not in request.headers.get("accept", ""):
            return await http_exception_handler(request, exc)
        titles = {404: "没有这个页面", 403: "这次操作没有执行", 400: "没有做成"}
        title = titles.get(exc.status_code, "打不开这个页面")
        if exc.detail == _NO_FLOW:
            title = titles[400]
        text = _why_not(exc.status_code, str(exc.detail))
        body = (
            '<section class="empty problem">'
            f'<span class="art">{_icon("alert-circle")}</span>'
            f"<h1>{title}</h1>"
            f"<p>{_esc(text)}</p>"
            '<a class="btn btn-primary" href="/">回到首页</a></section>'
        )
        return HTMLResponse(_render_page("出错了", body), status_code=exc.status_code)

    async def _verify_write_request(request: Request) -> dict[str, list[str]]:
        """Enforce same-origin Origin/Referer header AND valid CSRF token on all POST routes."""
        expected_netloc = request.url.netloc.lower()
        origin = request.headers.get("origin")
        referer = request.headers.get("referer")
        source_url = origin or referer
        if not source_url:
            raise HTTPException(status_code=403, detail="missing Origin or Referer header")
        parsed = urllib.parse.urlsplit(source_url)
        if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() != expected_netloc:
            raise HTTPException(status_code=403, detail="cross-origin write request rejected")

        raw_body = (await request.body()).decode("utf-8", errors="replace")
        form_data = urllib.parse.parse_qs(raw_body)
        provided = (form_data.get("csrf_token") or [""])[0] or request.headers.get(
            "x-csrf-token", ""
        )
        if not provided or not hmac.compare_digest(provided, csrf_token):
            raise HTTPException(status_code=403, detail="invalid or missing CSRF token")
        return form_data

    def _list_flows() -> list[tuple[Path, FlowDefinition]]:
        items: list[tuple[Path, FlowDefinition]] = []
        for p in sorted(cfg.flows_dir.glob("*.y*ml")):
            try:
                items.append((p, load_flow(p)))
            except Exception:
                continue
        return items

    def _find_flow_path(flow_name: str) -> Path | None:
        for p, flow in _list_flows():
            if flow.name == flow_name:
                return p
        return None

    def _list_runs() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for p in sorted(cfg.runs_dir.glob("*.json"), reverse=True):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict) and "run_id" in data:
                    out.append(data)
            except Exception:
                continue
        return out

    def _load_run(run_id: str) -> tuple[Path, dict[str, Any]]:
        safe = Path(run_id).name
        p = cfg.runs_dir / f"{safe}.json"
        if not p.exists():
            raise HTTPException(status_code=404, detail="run not found")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise HTTPException(status_code=500, detail=_BROKEN) from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=404, detail="invalid run record")
        return p, data

    def _list_proposals() -> list[HealProposal]:
        out: list[HealProposal] = []
        for p in sorted(cfg.proposals_dir.glob("*.json"), reverse=True):
            try:
                out.append(load_proposal(p))
            except Exception:
                continue
        return out

    def _load_proposal_by_id(proposal_id: str) -> tuple[Path, HealProposal]:
        safe = Path(proposal_id).name
        p = cfg.proposals_dir / f"{safe}.json"
        if not p.exists():
            raise HTTPException(status_code=404, detail="proposal not found")
        return p, load_proposal(p)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        flows = _list_flows()
        runs = _list_runs()
        proposals = _list_proposals()

        def rows(lines: list[str], nothing: str) -> str:
            return (
                f'<div class="rows">{"".join(lines)}</div>'
                if lines
                else f'<p class="muted">{nothing}</p>'
            )

        flows_html = rows(
            [
                _row(
                    flow.name,
                    f"第 {flow.version} 版，{len(flow.steps)} 步，"
                    f"只访问 {_esc('、'.join(flow.sites))}，文件 {_esc(fp.name)}",
                    _cap(flow.level),
                )
                for fp, flow in flows
            ],
            "还没有流程文件。",
        )
        runs_html = rows(
            [
                _row(
                    str(rec.get("flow_name", rec["run_id"])),
                    f"运行编号 {_esc(rec['run_id'])}，{len(rec.get('steps', []))} 步，"
                    f"模型调用 {int(rec.get('model_calls', 0))} 次{_code(rec)}",
                    _cap(str(rec.get("status", "unknown"))),
                    f"/runs/{rec['run_id']}",
                    "查看步骤和截图",
                )
                for rec in runs
            ],
            "还没有运行记录。",
        )
        props_html = rows(
            [
                _row(
                    prop.flow_name,
                    f"第 {prop.original_version} 版改到第 {prop.proposed_version} 版，"
                    f"提案编号 {_esc(prop.proposal_id)}，失败的步骤 {_esc(prop.failed_step_id)}，"
                    f"{_esc(prop.rationale or '网页元素有变化')}<br>{_source_html(prop)}",
                    _cap(prop.status),
                    f"/proposals/{prop.proposal_id}",
                    "看差异和截图",
                )
                for prop in proposals
            ],
            "没有要处理的修复提案。",
        )

        body = (
            _head(
                "流程工作台",
                [
                    "照录好的步骤重做，需要人时停下来，改流程要人点头。记录只在这台电脑上，已经脱敏。"
                ],
            )
            + _section("runs", "最近运行", runs_html, len(runs))
            + _section("proposals", "修复提案", props_html, len(proposals))
            + _section("flows", "流程", flows_html, len(flows))
        )
        return HTMLResponse(_render_page("首页", body))

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(run_id: str) -> HTMLResponse:
        _p, rec = _load_run(run_id)
        st = str(rec.get("status", "unknown"))
        strip = ""
        if st == "human_needed":
            if cfg.on_human_continue is not None:
                hint = (
                    "请在打开的浏览器里完成扫码、验证码或二次验证，再点右边的按钮，会接着往下做。"
                )
                btn_label = "继续"
            else:
                hint = "这次运行的程序已经不在了。点右边的按钮仅标记，需重新运行流程才会接着做。"
                btn_label = "仅标记已处理（需重新运行）"
            strip = _strip(
                "turn",
                "pen",
                "需要人处理",
                f"{hint}（HUMAN_NEEDED）",
                f'<form method="post" action="/runs/{_esc(run_id)}/continue">'
                f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
                f'<button class="btn btn-primary btn-lg" type="submit">{_esc(btn_label)}</button>'
                "</form>",
            )
        elif st == "human_marked":
            strip = _strip("turn", "pen", "已标记人工处理", "仅标记，需重新运行流程才会接着做。")
        elif _tone(st) == "danger":
            strip = _strip(
                "fault",
                "alert-triangle",
                f"这次运行{_status_label(st)}",
                str(rec.get("error") or "请看下面出错的那一步。"),
            )

        step_items: list[str] = []
        for n, s in enumerate(rec.get("steps", []), start=1):
            shots = "".join(
                _shot(
                    f"/media/run/{urllib.parse.quote(run_id)}/{urllib.parse.quote(Path(str(s[key])).name)}",
                    text,
                )
                for key, text in (
                    ("screenshot_before", "执行前截图"),
                    ("screenshot_after", "执行后截图"),
                )
                if s.get(key)
            )
            excerpt = str(s.get("snapshot_excerpt", "")).strip()
            err_txt = str(s.get("error", "")).strip()
            step_items.append(
                '<article class="step-item"><header>'
                f"<h3>{n}. {_esc(s.get('step_id', ''))}</h3>{_cap(str(s.get('status', '')))}"
                f'<span class="muted t13">{_esc(s.get("action", ""))}，'
                f"{int(s.get('duration_ms', 0))} 毫秒{_code(s)}</span></header>"
                + (f'<p class="err">{_esc(err_txt)}</p>' if err_txt else "")
                + (f"<pre>{_esc(excerpt)}</pre>" if excerpt else "")
                + (f'<div class="shots">{shots}</div>' if shots else "")
                + "</article>"
            )

        body = (
            '<a class="back" href="/#runs">← 回到首页</a>'
            + _head(
                str(rec.get("flow_name", run_id)),
                [
                    _cap(st),
                    f"运行编号 {_esc(run_id)}",
                    f"模型调用 {int(rec.get('model_calls', 0))} 次{_code(rec)}",
                ],
                is_name=True,
            )
            + strip
            + _section(
                "steps",
                "每一步",
                f'<div class="stack">{"".join(step_items)}</div>'
                if step_items
                else '<p class="muted">没有步骤记录。</p>',
                len(step_items),
            )
        )
        return HTMLResponse(_render_page(f"运行 {run_id}", body))

    @app.post("/runs/{run_id}/continue")
    async def run_continue(run_id: str, request: Request) -> RedirectResponse:
        await _verify_write_request(request)
        p, rec = _load_run(run_id)
        rec["human_continued"] = True
        if cfg.on_human_continue is not None:
            if rec.get("status") == "human_needed":
                rec["status"] = "resumed"
            rec["resume_mode"] = "live_callback"
            p.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            cfg.on_human_continue(run_id)
        else:
            if rec.get("status") == "human_needed":
                rec["status"] = "human_marked"
            rec["resume_mode"] = "mark_only"
            p.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

    @app.get("/proposals/{proposal_id}", response_class=HTMLResponse)
    def proposal_detail(proposal_id: str) -> HTMLResponse:
        _p, prop = _load_proposal_by_id(proposal_id)

        changes = [
            (kind, step)
            for kind, steps in (
                ("新增", prop.diff_added),
                ("修改", prop.diff_modified),
                ("移除", prop.diff_removed),
            )
            for step in steps
        ]
        diff_html = (
            '<table class="data-table"><thead><tr><th>改动</th><th>步骤</th></tr></thead><tbody>'
            + "".join(
                f'<tr><td class="nowrap">{kind}</td><td>{_esc(step)}</td></tr>'
                for kind, step in changes
            )
            + "</tbody></table>"
            if changes
            else '<p class="muted">步骤没有差异。</p>'
        )
        shots = "".join(
            _shot(
                f"/media/proposal/{urllib.parse.quote(proposal_id)}/{urllib.parse.quote(Path(name).name)}",
                text,
            )
            for name, text in (
                (prop.screenshot_before, "修复前"),
                (prop.screenshot_after, "验证后"),
            )
            if name
        )

        strip = ""
        if prop.status == "pending":
            token = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
            strip = _strip(
                "turn",
                "pen",
                "核对差异和截图，再决定",
                "采纳后流程文件换成新的一版；驳回就保持原样。",
                f'<form method="post" action="/proposals/{_esc(proposal_id)}/reject">{token}'
                '<input type="hidden" name="reason" value="人工驳回">'
                '<button class="btn btn-lg" type="submit">驳回提案</button></form>'
                f'<form method="post" action="/proposals/{_esc(proposal_id)}/accept">{token}'
                '<button class="btn btn-primary btn-lg" type="submit">'
                "采纳提案（版本号 +1）</button></form>",
            )

        body = (
            '<a class="back" href="/#proposals">← 回到首页</a>'
            + _head(
                prop.flow_name,
                [
                    _cap(prop.status),
                    f"第 {prop.original_version} 版改到第 {prop.proposed_version} 版",
                    f"提案编号 {_esc(prop.proposal_id)}",
                ],
                is_name=True,
            )
            + strip
            + _section(
                "why",
                "为什么要改",
                '<dl class="facts">'
                f"<dt>失败的步骤</dt><dd>{_esc(prop.failed_step_id)}，{_esc(_reason(prop.failure_reason))}</dd>"
                f"<dt>来源</dt><dd>{_source_html(prop)}</dd>"
                f"<dt>说明</dt><dd>{_esc(prop.rationale)}</dd>"
                f"<dt>自动验证</dt><dd>{_cap(prop.verification_status)} "
                f"{_esc(prop.verification_note)}</dd></dl>",
            )
            + _section("diff", "步骤差异", diff_html)
            + (_section("shots", "截图", f'<div class="shots">{shots}</div>') if shots else "")
            + _section("yaml", "改后的流程文件", f"<pre>{_esc(prop.proposed_yaml)}</pre>")
        )
        return HTMLResponse(_render_page(f"提案 {proposal_id}", body))

    @app.post("/proposals/{proposal_id}/accept")
    async def proposal_accept(proposal_id: str, request: Request) -> RedirectResponse:
        await _verify_write_request(request)
        pp, prop = _load_proposal_by_id(proposal_id)
        flow_path = _find_flow_path(prop.flow_name)
        if flow_path is None:
            raise HTTPException(status_code=404, detail=_NO_FLOW)
        try:
            accept_proposal(pp, flow_path)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=sanitize_error(str(exc))) from exc
        return RedirectResponse(url=f"/proposals/{proposal_id}", status_code=303)

    @app.post("/proposals/{proposal_id}/reject")
    async def proposal_reject(proposal_id: str, request: Request) -> RedirectResponse:
        form_data = await _verify_write_request(request)
        pp, _prop = _load_proposal_by_id(proposal_id)
        reason = (form_data.get("reason") or [request.query_params.get("reason", "")])[0]
        try:
            reject_proposal(pp, reason=reason)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=sanitize_error(str(exc))) from exc
        return RedirectResponse(url=f"/proposals/{proposal_id}", status_code=303)

    @app.get("/media/{scope}/{item_id}/{filename}")
    def serve_media(scope: str, item_id: str, filename: str) -> FileResponse:
        safe_name = Path(filename).name
        if safe_name != filename or not safe_name.lower().endswith(".png"):
            raise HTTPException(status_code=404, detail="media not found")
        candidates: list[Path] = [cfg.evidence_dir / safe_name]
        if scope == "run":
            try:
                _p, rec = _load_run(item_id)
                ed = str(rec.get("evidence_dir", "")).strip()
                if ed:
                    candidates.insert(0, Path(ed) / safe_name)
            except HTTPException:
                pass
        for cand in candidates:
            resolved = cand.resolve()
            if resolved.exists() and resolved.is_file():
                return FileResponse(resolved, media_type="image/png")
        raise HTTPException(status_code=404, detail="media not found")

    return app
