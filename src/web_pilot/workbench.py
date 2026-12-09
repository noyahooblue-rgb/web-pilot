"""Optional Apple-style server-side rendered FastAPI workbench for web-pilot (W-08, R7).

Design & security rules:
- Apple-inspired layout, warm porcelain/sand + sapphire/emerald/amber/crimson palette (no gray)
- Chinese UI, mobile-readable at 390px viewport width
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
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse

from web_pilot.engine import RunResult
from web_pilot.flow import FlowDefinition, load_flow
from web_pilot.healer import HealProposal, accept_proposal, load_proposal, reject_proposal
from web_pilot.sanitize import sanitize_error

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


_BASE_CSS = """
:root {
  --bg-canvas: #FAF7F2;
  --bg-card: #FFFDF9;
  --bg-tint: #F2ECE1;
  --border-warm: #E3D9C8;
  --ink-primary: #182230;
  --ink-secondary: #44556B;
  --accent-blue: #0071E3;
  --accent-blue-hover: #005BB5;
  --ok-fg: #16794F;
  --ok-bg: #E6F5EE;
  --warn-fg: #A85D0E;
  --warn-bg: #FDF2E3;
  --err-fg: #BE2D25;
  --err-bg: #FCEAE8;
  --hitl-fg: #4E46B4;
  --hitl-bg: #ECEBFF;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg-canvas);
  color: var(--ink-primary);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC",
               "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
header.topbar {
  position: sticky;
  top: 0;
  z-index: 10;
  background: rgba(255, 253, 249, 0.92);
  backdrop-filter: blur(14px);
  border-bottom: 1px solid var(--border-warm);
  padding: 14px 20px;
}
.topbar-inner {
  max-width: 1040px;
  margin: 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.brand {
  font-size: 18px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--ink-primary);
  text-decoration: none;
}
.brand span {
  color: var(--accent-blue);
  font-weight: 600;
  font-size: 13px;
  margin-left: 8px;
}
nav.navlinks {
  display: flex;
  gap: 16px;
  font-size: 14px;
}
nav.navlinks a {
  color: var(--ink-secondary);
  text-decoration: none;
  font-weight: 500;
}
nav.navlinks a:hover { color: var(--accent-blue); }
main.container {
  max-width: 1040px;
  margin: 0 auto;
  padding: 24px 16px 56px;
}
h1 {
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin: 0 0 8px;
}
h2 {
  font-size: 19px;
  font-weight: 650;
  margin: 28px 0 12px;
}
.subtitle {
  color: var(--ink-secondary);
  font-size: 14px;
  margin: 0 0 20px;
}
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 16px;
}
.card {
  background: var(--bg-card);
  border: 1px solid var(--border-warm);
  border-radius: 16px;
  padding: 18px;
  box-shadow: 0 2px 10px rgba(24, 34, 48, 0.04);
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}
.card-title {
  font-size: 16px;
  font-weight: 650;
  margin: 0;
  word-break: break-word;
}
.meta {
  font-size: 13px;
  color: var(--ink-secondary);
  margin: 4px 0;
  word-break: break-word;
}
.badge {
  display: inline-block;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-err { background: var(--err-bg); color: var(--err-fg); }
.badge-hitl { background: var(--hitl-bg); color: var(--hitl-fg); }
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 44px;
  padding: 10px 18px;
  border-radius: 12px;
  border: none;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  transition: background 0.15s ease;
}
.btn-primary { background: var(--accent-blue); color: #FFFDF9; }
.btn-primary:hover { background: var(--accent-blue-hover); }
.btn-danger { background: var(--err-fg); color: #FFFDF9; }
.btn-soft {
  background: var(--bg-tint);
  color: var(--ink-primary);
  border: 1px solid var(--border-warm);
}
.actions {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 14px;
}
.timeline {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.shot-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
  margin-top: 12px;
}
.shot-box {
  background: var(--bg-tint);
  border: 1px solid var(--border-warm);
  border-radius: 12px;
  padding: 10px;
}
.shot-box img {
  width: 100%;
  height: auto;
  border-radius: 8px;
  display: block;
  border: 1px solid var(--border-warm);
}
.shot-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--ink-secondary);
  margin-bottom: 6px;
}
pre.code {
  background: var(--bg-tint);
  border: 1px solid var(--border-warm);
  border-radius: 12px;
  padding: 12px;
  font-size: 12px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 10px 0 0;
}
.banner-hitl {
  background: var(--hitl-bg);
  border: 1px solid var(--hitl-fg);
  border-radius: 16px;
  padding: 16px 18px;
  margin-bottom: 18px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.diff-list {
  margin: 8px 0 0;
  padding-left: 18px;
  font-size: 13px;
}
@media (max-width: 600px) {
  h1 { font-size: 22px; }
  .grid { grid-template-columns: 1fr; }
  .shot-row { grid-template-columns: 1fr; }
  .btn { width: 100%; }
}
"""


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _badge_for_status(status: str) -> str:
    s = status.lower()
    if s in {"passed", "accepted", "readonly", "resumed"}:
        return "badge-ok"
    if s in {"human_needed", "human_marked"}:
        return "badge-hitl"
    if s in {"pending", "write"}:
        return "badge-warn"
    return "badge-err"


def _status_label(status: str) -> str:
    mapping = {
        "passed": "通过",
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


def _render_page(title: str, body: str) -> str:
    return (
        "<!doctype html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{_esc(title)} · web-pilot 工作台</title>\n"
        f"  <style>{_BASE_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <header class="topbar">\n'
        '    <div class="topbar-inner">\n'
        '      <a class="brand" href="/">web-pilot <span>本地工作台</span></a>\n'
        '      <nav class="navlinks">\n'
        '        <a href="/#flows">流程列表</a>\n'
        '        <a href="/#runs">运行记录</a>\n'
        '        <a href="/#proposals">自愈提案</a>\n'
        "      </nav>\n"
        "    </div>\n"
        "  </header>\n"
        f'  <main class="container">{body}</main>\n'
        "</body>\n"
        "</html>\n"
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


def _source_html(prop: Any) -> str:
    """Where the proposal came from. A heuristic one is marked loudly and shows its score."""
    if prop.source == "heuristic":
        score = f"{prop.score:.2f}" if prop.score is not None else "?"
        return (
            '<span class="badge badge-warn">source=heuristic</span> '
            f"相似度 {_esc(score)}：未调用模型，由名称相似度预匹配得出，请对照截图确认后再采纳"
        )
    return f'<span class="badge">source={_esc(prop.source)}</span>'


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
        provided = (
            (form_data.get("csrf_token") or [""])[0]
            or request.headers.get("x-csrf-token", "")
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
        data = json.loads(p.read_text(encoding="utf-8"))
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

        flow_cards: list[str] = []
        for fp, flow in flows:
            lvl_cls = _badge_for_status(flow.level)
            lvl_txt = _status_label(flow.level)
            sites_txt = "、".join(flow.sites)
            flow_cards.append(
                '<article class="card">'
                '<div class="card-head">'
                f'<h3 class="card-title">{_esc(flow.name)}</h3>'
                f'<span class="badge {lvl_cls}">{_esc(lvl_txt)}</span>'
                "</div>"
                f'<p class="meta">版本：v{flow.version} · 步骤数：{len(flow.steps)} 步</p>'
                f'<p class="meta">文件：{_esc(fp.name)}</p>'
                f'<p class="meta">白名单站点：{_esc(sites_txt)}</p>'
                "</article>"
            )
        flows_html = (
            f'<div class="grid">{"".join(flow_cards)}</div>'
            if flow_cards
            else '<div class="card"><p class="meta">暂无已加载流程文件。</p></div>'
        )

        run_cards: list[str] = []
        for rec in runs:
            rid = str(rec["run_id"])
            st = str(rec.get("status", "unknown"))
            rc = str(rec.get("reason", ""))
            run_cards.append(
                '<article class="card">'
                '<div class="card-head">'
                f'<h3 class="card-title">{_esc(rec.get("flow_name", rid))}</h3>'
                f'<span class="badge {_badge_for_status(st)}">{_esc(_status_label(st))}</span>'
                "</div>"
                f'<p class="meta">运行编号：{_esc(rid)} · 原因码：{_esc(rc)}</p>'
                f'<p class="meta">模型调用：{int(rec.get("model_calls", 0))} 次 · '
                f'步骤：{len(rec.get("steps", []))} 步</p>'
                '<div class="actions">'
                f'<a class="btn btn-primary" href="/runs/{_esc(rid)}">查看时间线与证据</a>'
                "</div>"
                "</article>"
            )
        runs_html = (
            f'<div class="grid">{"".join(run_cards)}</div>'
            if run_cards
            else '<div class="card"><p class="meta">暂无运行记录。</p></div>'
        )

        prop_cards: list[str] = []
        for prop in proposals:
            prop_cards.append(
                '<article class="card">'
                '<div class="card-head">'
                f'<h3 class="card-title">{_esc(prop.flow_name)} (v{prop.original_version}'
                f" → v{prop.proposed_version})</h3>"
                f'<span class="badge {_badge_for_status(prop.status)}">'
                f"{_esc(_status_label(prop.status))}</span>"
                "</div>"
                f'<p class="meta">提案编号：{_esc(prop.proposal_id)} · '
                f"失败步：{_esc(prop.failed_step_id)}</p>"
                f'<p class="meta">{_source_html(prop)}</p>'
                f'<p class="meta">说明：{_esc(prop.rationale or "页面元素变更自愈")}</p>'
                '<div class="actions">'
                f'<a class="btn btn-primary" href="/proposals/{_esc(prop.proposal_id)}">'
                "审阅差异与截图</a>"
                "</div>"
                "</article>"
            )
        props_html = (
            f'<div class="grid">{"".join(prop_cards)}</div>'
            if prop_cards
            else '<div class="card"><p class="meta">暂无待处理自愈提案。</p></div>'
        )

        body = (
            "<h1>流程工作台</h1>"
            '<p class="subtitle">确定性回放、人工介入续跑与自愈提案人工审阅'
            "（全部数据均为本地脱敏记录）</p>"
            f'<h2 id="flows">流程列表（{len(flows)}）</h2>{flows_html}'
            f'<h2 id="runs">最近运行（{len(runs)}）</h2>{runs_html}'
            f'<h2 id="proposals">自愈提案（{len(proposals)}）</h2>{props_html}'
        )
        return HTMLResponse(_render_page("流程列表", body))

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(run_id: str) -> HTMLResponse:
        _p, rec = _load_run(run_id)
        st = str(rec.get("status", "unknown"))
        rc = str(rec.get("reason", ""))
        banner = ""
        if st == "human_needed":
            if cfg.on_human_continue is not None:
                hint = "请在可见浏览器中完成扫码/验证码/二次验证后，点击右侧按钮立即恢复执行。"
                btn_label = "继续"
            else:
                hint = (
                    "当前未连接活跃运行进程：点击右侧按钮仅标记已人工处理，"
                    "仅标记，需重新运行流程以继续执行。"
                )
                btn_label = "仅标记已处理（需重新运行）"
            banner = (
                '<div class="banner-hitl">'
                "<div>"
                "<strong>需要人工介入（HUMAN_NEEDED）</strong>"
                f'<p class="meta" style="margin:4px 0 0">{_esc(hint)}</p>'
                "</div>"
                f'<form method="post" action="/runs/{_esc(run_id)}/continue">'
                f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
                f'<button class="btn btn-primary" type="submit">{_esc(btn_label)}</button>'
                "</form>"
                "</div>"
            )
        elif st == "human_marked":
            banner = (
                '<div class="banner-hitl">'
                "<div>"
                "<strong>已标记人工处理（仅标记，需重新运行）</strong>"
                '<p class="meta" style="margin:4px 0 0">'
                "当前运行记录未关联活跃进程，请重新运行流程以继续。</p>"
                "</div>"
                "</div>"
            )

        step_items: list[str] = []
        for s in rec.get("steps", []):
            sst = str(s.get("status", ""))
            src = str(s.get("reason", ""))
            shots_html = ""
            shot_boxes: list[str] = []
            if s.get("screenshot_before"):
                fn = Path(str(s["screenshot_before"])).name
                shot_boxes.append(
                    '<div class="shot-box">'
                    '<div class="shot-label">执行前截图</div>'
                    f'<img src="/media/run/{_esc(run_id)}/{_esc(fn)}" alt="执行前截图">'
                    "</div>"
                )
            if s.get("screenshot_after"):
                fn = Path(str(s["screenshot_after"])).name
                shot_boxes.append(
                    '<div class="shot-box">'
                    '<div class="shot-label">执行后截图</div>'
                    f'<img src="/media/run/{_esc(run_id)}/{_esc(fn)}" alt="执行后截图">'
                    "</div>"
                )
            if shot_boxes:
                shots_html = f'<div class="shot-row">{"".join(shot_boxes)}</div>'

            excerpt = str(s.get("snapshot_excerpt", "")).strip()
            excerpt_html = f'<pre class="code">{_esc(excerpt)}</pre>' if excerpt else ""
            err_txt = str(s.get("error", "")).strip()
            err_html = (
                f'<p class="meta" style="color:var(--err-fg)">{_esc(err_txt)}</p>'
                if err_txt
                else ""
            )

            step_items.append(
                '<article class="card">'
                '<div class="card-head">'
                f'<h3 class="card-title">{_esc(s.get("step_id", ""))} · '
                f'{_esc(s.get("action", ""))}</h3>'
                f'<span class="badge {_badge_for_status(sst)}">'
                f"{_esc(_status_label(sst))} ({_esc(src)})</span>"
                "</div>"
                f'<p class="meta">耗时：{int(s.get("duration_ms", 0))} ms</p>'
                f"{err_html}{excerpt_html}{shots_html}"
                "</article>"
            )

        body = (
            '<p class="meta"><a href="/">← 返回流程列表</a></p>'
            f'<h1>运行时间线：{_esc(rec.get("flow_name", run_id))}</h1>'
            f'<p class="subtitle">运行编号：{_esc(run_id)} · 状态：{_esc(_status_label(st))} '
            f"({_esc(rc)}) · 模型调用：{int(rec.get('model_calls', 0))} 次</p>"
            f"{banner}"
            f'<section class="timeline">{"".join(step_items)}</section>'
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

        diff_rows: list[str] = []
        for s in prop.diff_added:
            diff_rows.append(f"<li><strong>新增步骤</strong>：{_esc(s)}</li>")
        for s in prop.diff_modified:
            diff_rows.append(f"<li><strong>修改步骤</strong>：{_esc(s)}</li>")
        for s in prop.diff_removed:
            diff_rows.append(f"<li><strong>移除步骤</strong>：{_esc(s)}</li>")
        diff_html = (
            f'<ul class="diff-list">{"".join(diff_rows)}</ul>'
            if diff_rows
            else '<p class="meta">无步骤差异。</p>'
        )

        shot_boxes: list[str] = []
        if prop.screenshot_before:
            fn = Path(prop.screenshot_before).name
            shot_boxes.append(
                '<div class="shot-box">'
                '<div class="shot-label">自愈前页面截图</div>'
                f'<img src="/media/proposal/{_esc(proposal_id)}/{_esc(fn)}" alt="自愈前截图">'
                "</div>"
            )
        if prop.screenshot_after:
            fn = Path(prop.screenshot_after).name
            shot_boxes.append(
                '<div class="shot-box">'
                '<div class="shot-label">验证后页面截图</div>'
                f'<img src="/media/proposal/{_esc(proposal_id)}/{_esc(fn)}" alt="验证后截图">'
                "</div>"
            )
        shots_html = f'<div class="shot-row">{"".join(shot_boxes)}</div>' if shot_boxes else ""

        action_html = ""
        if prop.status == "pending":
            action_html = (
                '<div class="actions">'
                f'<form method="post" action="/proposals/{_esc(proposal_id)}/accept">'
                f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
                '<button class="btn btn-primary" type="submit">采纳提案（版本号 +1）</button>'
                "</form>"
                f'<form method="post" action="/proposals/{_esc(proposal_id)}/reject">'
                f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
                '<input type="hidden" name="reason" value="人工驳回">'
                '<button class="btn btn-danger" type="submit">驳回提案</button>'
                "</form>"
                "</div>"
            )

        body = (
            '<p class="meta"><a href="/">← 返回流程列表</a></p>'
            f"<h1>自愈提案：{_esc(prop.flow_name)}</h1>"
            f'<p class="subtitle">提案编号：{_esc(prop.proposal_id)} · '
            f'状态：<span class="badge {_badge_for_status(prop.status)}">'
            f"{_esc(_status_label(prop.status))}</span> · "
            f"版本：v{prop.original_version} → v{prop.proposed_version}</p>"
            '<article class="card">'
            f'<p class="meta"><strong>失败步骤</strong>：{_esc(prop.failed_step_id)} '
            f"（{_esc(prop.failure_reason)}）</p>"
            f'<p class="meta"><strong>来源</strong>：{_source_html(prop)}</p>'
            f'<p class="meta"><strong>修复说明</strong>：{_esc(prop.rationale)}</p>'
            f'<p class="meta"><strong>自动验证</strong>：'
            f'<span class="badge {_badge_for_status(prop.verification_status)}">'
            f"{_esc(_status_label(prop.verification_status))}</span> "
            f"{_esc(prop.verification_note)}</p>"
            "<h2>步骤差异</h2>"
            f"{diff_html}"
            f"{shots_html}"
            f"{action_html}"
            "<h2>提案 YAML 预览</h2>"
            f'<pre class="code">{_esc(prop.proposed_yaml)}</pre>'
            "</article>"
        )
        return HTMLResponse(_render_page(f"提案 {proposal_id}", body))

    @app.post("/proposals/{proposal_id}/accept")
    async def proposal_accept(proposal_id: str, request: Request) -> RedirectResponse:
        await _verify_write_request(request)
        pp, prop = _load_proposal_by_id(proposal_id)
        flow_path = _find_flow_path(prop.flow_name)
        if flow_path is None:
            raise HTTPException(status_code=404, detail="matching flow file not found")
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
