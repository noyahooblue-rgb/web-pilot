"""Local fictional web application for deterministic W-01..W-04 testing.

Provides:
  - /login (username + password), /login-qr, /login-2fa, /login-captcha
  - /list?page=1..3 (paginated table with duplicate rows)
  - /detail/<id>
  - /form (4 text inputs + newline-only textarea + select + checkbox + Execute button
           -> job id -> /api/jobs/<id> polling -> /download/<id>)
  - /_control/mutations (6 UI mutation toggles, all OFF by default)
  - /_control/access-log (every HTTP method + path)
"""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.parse
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

DEFAULT_DEMO_USER = "demo-operator"
DEFAULT_DEMO_PASS_PARTS = ("demo", "pass", "w1", "987")
DEFAULT_DEMO_PASS = "-".join(DEFAULT_DEMO_PASS_PARTS)

SAMPLE_ARTIFACT_BYTES = b"FICTIONAL-BUILD-BUNDLE-V1\nmodule-alpha\nmodule-beta\n"
SAMPLE_ARTIFACT_SHA256 = hashlib.sha256(SAMPLE_ARTIFACT_BYTES).hexdigest()

ALL_LIST_ROWS: list[dict[str, str]] = [
    {"id": "ITEM-01", "module": "demo-core-api", "tag": "V1.0.1", "status": "就绪"},
    {"id": "ITEM-02", "module": "demo-web-ui", "tag": "V1.0.2", "status": "就绪"},
    {"id": "ITEM-02", "module": "demo-web-ui", "tag": "V1.0.2", "status": "就绪"},  # duplicate row
    {"id": "ITEM-03", "module": "demo-batch-job", "tag": "V1.0.3", "status": "待核对"},
    {"id": "ITEM-04", "module": "demo-auth-svc", "tag": "V1.0.4", "status": "就绪"},
    {"id": "ITEM-05", "module": "demo-report-svc", "tag": "V1.0.5", "status": "就绪"},
    {"id": "ITEM-05", "module": "demo-report-svc", "tag": "V1.0.5", "status": "就绪"},  # duplicate
    {"id": "ITEM-06", "module": "demo-gateway", "tag": "V1.0.6", "status": "就绪"},
    {"id": "ITEM-07", "module": "demo-notify", "tag": "V1.0.7", "status": "就绪"},
]


@dataclass
class MutationConfig:
    button_rename: bool = False
    button_move: bool = False
    attr_change: bool = False
    table_reorder: bool = False
    modal_overlay: bool = False
    feature_removed: bool = False
    link_label_tweak: bool = False


@dataclass
class _SiteState:
    username: str = DEFAULT_DEMO_USER
    password: str = DEFAULT_DEMO_PASS
    mutations: MutationConfig = field(default_factory=MutationConfig)
    access_log: list[tuple[str, str]] = field(default_factory=list)
    jobs: dict[str, dict[str, Any]] = field(default_factory=dict)
    job_seq: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


def _overlay_html(state: _SiteState) -> str:
    if not state.mutations.modal_overlay:
        return ""
    return (
        "<div id='blocking-overlay' data-testid='blocking-overlay' "
        "style='position:fixed;inset:0;background:rgba(0,0,0,0.65);z-index:9999;"
        "display:flex;align-items:center;justify-content:center;color:#fff'>"
        "<div><h2>系统维护公告遮罩</h2><p>请先确认公告后再操作</p>"
        "<button type='button' id='btn-close-overlay' "
        "onclick=\"document.getElementById('blocking-overlay').remove()\">"
        "关闭公告</button></div>"
        "</div>"
    )


def _make_handler(state: _SiteState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _record(self) -> None:
            with state.lock:
                state.access_log.append((self.command, self.path))

        def _send_html(self, body: str, status: int = 200, cookie: str | None = None) -> None:
            raw = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, obj: Any, status: int = 200) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _is_authed(self) -> bool:
            hdr = self.headers.get("Cookie", "")
            return "wp_session=valid-demo-session" in hdr

        def do_GET(self) -> None:  # noqa: N802
            self._record()
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/_control/access-log":
                with state.lock:
                    logs = [{"method": m, "path": p} for m, p in state.access_log]
                self._send_json({"entries": logs})
                return

            if path == "/login":
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><head>"
                    "<title>虚构系统登录</title></head><body>"
                    "<h1>虚构演示平台登录</h1>"
                    "<form method='post' action='/login'>"
                    "<label for='u'>账号</label><input id='u' name='username' type='text' />"
                    "<label for='p'>口令</label><input id='p' name='password' type='password' />"
                    "<button type='submit'>登录</button>"
                    "</form>"
                    f"{_overlay_html(state)}</body></html>"
                )
                return

            if path == "/login-qr":
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>扫码登录</h1>"
                    "<div data-hitl='qr' class='qr-login'>请使用手机扫码完成登录</div>"
                    "</body></html>"
                )
                return

            if path == "/login-2fa":
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>二次验证</h1>"
                    "<form id='two-factor-form' data-hitl='2fa' method='post' action='/login-2fa'>"
                    "<label for='otp'>短信验证码</label><input id='otp' name='otp' type='text' />"
                    "<button type='submit'>验证</button></form>"
                    "</body></html>"
                )
                return

            if path == "/login-captcha":
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>安全校验</h1>"
                    "<div data-hitl='captcha' class='captcha-box'>"
                    "<p>请输入图形验证码</p>"
                    "<input name='captcha' type='text' />"
                    "</div></body></html>"
                )
                return

            if path == "/list":
                page = max(1, min(3, int(qs.get("page", ["1"])[0])))
                per_page = 3
                rows = ALL_LIST_ROWS[(page - 1) * per_page : page * per_page]
                if state.mutations.table_reorder:
                    headers = "<tr><th>状态</th><th>版本标签</th><th>模块</th><th>编号</th></tr>"
                    body_rows = "".join(
                        f"<tr><td>{r['status']}</td><td>{r['tag']}</td>"
                        f"<td>{r['module']}</td>"
                        f"<td><a href='/detail/{r['id']}'>{r['id']}</a></td></tr>"
                        for r in rows
                    )
                else:
                    headers = "<tr><th>编号</th><th>模块</th><th>版本标签</th><th>状态</th></tr>"
                    body_rows = "".join(
                        f"<tr><td><a href='/detail/{r['id']}'>{r['id']}</a></td>"
                        f"<td>{r['module']}</td><td>{r['tag']}</td><td>{r['status']}</td></tr>"
                        for r in rows
                    )
                next_link = (
                    f"<a id='btn-next-page' role='link' href='/list?page={page + 1}'>下一页</a>"
                    if page < 3
                    else ""
                )
                form_link_text = "前往表单页"
                if state.mutations.link_label_tweak:
                    form_link_text += " »"
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    f"<h1>虚构清单列表（第 {page} 页）</h1>"
                    f"<p>当前登录状态：{'已登录' if self._is_authed() else '未登录'}</p>"
                    f"<table id='items-table' data-testid='items-table'><thead>{headers}</thead>"
                    f"<tbody>{body_rows}</tbody></table>"
                    f"<nav>{next_link} <a href='/form'>{form_link_text}</a></nav>"
                    f"{_overlay_html(state)}</body></html>"
                )
                return

            if path == "/list-danger":
                # Table page whose fake pagination button triggers a POST write (M4 test)
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构清单列表（含危险按钮）</h1>"
                    "<table id='items-table'><thead><tr><th>编号</th><th>模块</th></tr></thead>"
                    "<tbody><tr><td>ITEM-01</td><td>demo-core-api</td></tr></tbody></table>"
                    "<button type='button' id='btn-fake-next' "
                    "onclick=\"fetch('/api/jobs',{method:'POST',body:'{}'})\">执行</button>"
                    "<button type='button' id='btn-empty-icon' "
                    "onclick=\"fetch('/api/jobs',{method:'POST',body:'{}'})\"></button>"
                    "</body></html>"
                )
                return

            if path == "/to-2fa":
                # A harmless-looking link that leads to a second-factor page (WB2a tests).
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构中转页</h1><a id='go-on' href='/login-2fa'>继续</a>"
                    "</body></html>"
                )
                return

            if path == "/ajax-write":
                # A button WITHOUT any danger word whose click fires an AJAX write (WB1 tests).
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构刷新页</h1>"
                    "<button type='button' id='btn-refresh' "
                    "onclick=\"fetch('/api/ajax-write',{method:'POST',body:'{}'})\">刷新数据</button>"
                    "</body></html>"
                )
                return

            if path == "/ajax-login":
                # Login WITHOUT a <form>: the button's script POSTs the credentials (WB3a tests).
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构脚本登录页</h1>"
                    "<label for='u'>账号</label><input id='u' type='text' />"
                    "<label for='p'>口令</label><input id='p' type='password' />"
                    "<button type='button' id='btn-in' onclick=\"fetch('/api/ajax-login',"
                    "{method:'POST',body:JSON.stringify({u:document.getElementById('u').value,"
                    "p:document.getElementById('p').value})}).then(r=>{if(r.ok)"
                    "{location.href='/list?page=1'}})\">进入</button>"
                    "</body></html>"
                )
                return

            if path == "/same-url-2fa":
                # A click that opens a second-factor box on the SAME url, without navigating (WB3c).
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构站内验证页</h1>"
                    "<button type='button' id='open-mfa' "
                    "onclick=\"document.getElementById('mfa').style.display='block'\">继续</button>"
                    "<div id='mfa' data-hitl='2fa' style='display:none'>"
                    "<input name='otp_code' />请输入动态口令</div>"
                    "</body></html>"
                )
                return

            if path == "/login-extra":
                # A login form plus a button OUTSIDE it that posts to the same path (WB-R1b).
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构登录页（带额外按钮）</h1>"
                    "<form method='post' action='/login'>"
                    "<label for='u'>账号</label><input id='u' name='username' type='text' />"
                    "<label for='p'>口令</label><input id='p' name='password' type='password' />"
                    "<button type='submit'>登录</button></form>"
                    "<button type='button' id='side' onclick=\"fetch('/login?via=script',"
                    "{method:'POST',body:'x=1'})\">查看公告</button>"
                    "</body></html>"
                )
                return

            if path == "/redirect":
                # 302 to any target, used to prove that redirects are checked hop by hop (WB5).
                self.send_response(302)
                self.send_header("Location", qs.get("to", ["/redirect"])[0])
                self.end_headers()
                return

            if path == "/with-image":
                # A page whose image lives on another host: subresources are allowlisted too (WB6).
                src = qs.get("src", [""])[0].replace("'", "%27")
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body><h1>带外部图片的页面</h1>"
                    f"<img id='ext' src='{src}' alt=''></body></html>"
                )
                return

            if path == "/js-page":
                # Content that only exists after a script ran: an HTTP fetch cannot see it (WB5).
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body><div id='app'></div>"
                    "<noscript>请启用脚本</noscript>"
                    "<script>document.getElementById('app').innerHTML="
                    "'<h1>脚本渲染标题</h1><p>这一段文字只在脚本运行之后才存在于页面里。</p>';</script>"
                    "</body></html>"
                )
                return

            if path == "/plain":
                raw = b"just text, not a page"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/external-link":
                ext_target = qs.get("to", ["https://outside.example.invalid/landing"])[0]
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>站内跳出测试页</h1>"
                    f"<a id='ext-link' href='{ext_target}'>前往站外页面</a>"
                    "</body></html>"
                )
                return

            if path.startswith("/detail/"):
                item_id = path.split("/", 2)[2]
                self._send_html(
                    f"<!doctype html><html lang='zh-CN'><body><h1>条目详情：{item_id}</h1>"
                    f"<p id='detail-status'>状态：就绪</p></body></html>"
                )
                return

            if path == "/form":
                btn_text = "立即触发" if state.mutations.button_rename else "执行"
                btn_id = "btn-trigger-v2" if state.mutations.attr_change else "btn-execute"
                btn_cls = "action-v2" if state.mutations.attr_change else "btn-primary"
                btn_tid = "run-btn-v2" if state.mutations.attr_change else "execute-btn"
                btn_html = (
                    ""
                    if state.mutations.feature_removed
                    else f"<button type='button' id='{btn_id}' class='{btn_cls}' "
                    f"data-testid='{btn_tid}' onclick='submitDemoForm()'>{btn_text}</button>"
                )
                top_slot = btn_html if state.mutations.button_move else ""
                bottom_slot = "" if state.mutations.button_move else btn_html
                self._send_html(
                    "<!doctype html><html lang='zh-CN'><body>"
                    "<h1>虚构任务表单</h1>"
                    f"<div id='moved-toolbar'>{top_slot}</div>"
                    "<form id='demo-form'>"
                    "<label for='env_name'>环境名</label>"
                    "<input id='env_name' name='env_name' type='text' /><br/>"
                    "<label for='batch_code'>批次号</label>"
                    "<input id='batch_code' name='batch_code' type='text' /><br/>"
                    "<label for='release_tag'>版本标记</label>"
                    "<input id='release_tag' name='release_tag' type='text' /><br/>"
                    "<label for='owner_note'>备注人</label>"
                    "<input id='owner_note' name='owner_note' type='text' /><br/>"
                    "<label for='modules'>模块清单</label>"
                    "<textarea id='modules' name='modules' rows='4'></textarea><br/>"
                    "<label for='deploy_mode'>执行模式</label>"
                    "<select id='deploy_mode' name='deploy_mode'>"
                    "<option value='standard'>标准</option><option value='fast'>快速</option>"
                    "</select><br/>"
                    "<label><input id='agree_check' type='checkbox' /> 已核对清单</label><br/>"
                    f"{bottom_slot}"
                    "</form>"
                    "<div id='form-error' style='color:red'></div>"
                    "<div id='job-box'></div>"
                    "<script>"
                    "async function submitDemoForm(){"
                    "  const mods=document.getElementById('modules').value;"
                    "  if(mods.includes(',')||mods.includes(';')){"
                    "    document.getElementById('form-error').textContent='仅接受换行分隔';return;"
                    "  }"
                    "  const payload={"
                    "    env_name:document.getElementById('env_name').value,"
                    "    batch_code:document.getElementById('batch_code').value,"
                    "    release_tag:document.getElementById('release_tag').value,"
                    "    owner_note:document.getElementById('owner_note').value,"
                    "    modules:mods.split(/\\r?\\n/).filter(Boolean),"
                    "    deploy_mode:document.getElementById('deploy_mode').value,"
                    "    agreed:document.getElementById('agree_check').checked"
                    "  };"
                    "  const r=await fetch('/api/execute',{"
                    "    method:'POST',"
                    "    headers:{'Content-Type':'application/json'},"
                    "    body:JSON.stringify(payload)"
                    "  });"
                    "  const d=await r.json();"
                    "  if(!r.ok){"
                    "    document.getElementById('form-error').textContent=d.error||'失败';"
                    "    return;"
                    "  }"
                    "  const box=document.getElementById('job-box');"
                    "  box.innerHTML='<p id=\"job-id\">'+d.job_id+'</p>'"
                    "    +'<p id=\"job-status\">running</p>';"
                    "  setTimeout(async()=>{"
                    "    const pr=await fetch('/api/jobs/'+d.job_id);"
                    "    const pd=await pr.json();"
                    "    document.getElementById('job-status').textContent=pd.status;"
                    "    if(pd.status==='done'){"
                    '      box.innerHTML+=\'<a id="download-link" href="/download/\''
                    "        +d.job_id+'\">下载产物</a>';"
                    "    }"
                    "  },80);"
                    "}"
                    "</script>"
                    f"{_overlay_html(state)}</body></html>"
                )
                return

            if path.startswith("/api/jobs/"):
                jid = path.split("/", 3)[3]
                with state.lock:
                    job = state.jobs.get(jid)
                if job is None:
                    self._send_json({"error": "not_found"}, status=404)
                    return
                job["polls"] = int(job.get("polls", 0)) + 1
                job["status"] = "done"
                self._send_json({"job_id": jid, "status": "done", "download": f"/download/{jid}"})
                return

            if path.startswith("/download/"):
                raw = SAMPLE_ARTIFACT_BYTES
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="demo-bundle.txt"')
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_error(HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            self._record()
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")

            if self.path == "/_control/mutations":
                data = json.loads(raw_body or "{}")
                with state.lock:
                    for key in (
                        "button_rename",
                        "button_move",
                        "attr_change",
                        "table_reorder",
                        "modal_overlay",
                        "feature_removed",
                        "link_label_tweak",
                    ):
                        if key in data:
                            setattr(state.mutations, key, bool(data[key]))
                self._send_json({"ok": True, "mutations": state.mutations.__dict__})
                return

            if self.path == "/login":
                form = urllib.parse.parse_qs(raw_body)
                u = (form.get("username") or [""])[0]
                p = (form.get("password") or [""])[0]
                if u == state.username and p == state.password:
                    self.send_response(302)
                    self.send_header("Set-Cookie", "wp_session=valid-demo-session; Path=/")
                    self.send_header("Location", "/list?page=1")
                    self.end_headers()
                    return
                self._send_html("<h1>登录失败</h1><p>账号或口令错误</p>", status=401)
                return

            if self.path == "/login-2fa":
                self.send_response(302)
                self.send_header("Set-Cookie", "wp_session=valid-demo-session; Path=/")
                self.send_header("Location", "/list?page=1")
                self.end_headers()
                return

            if self.path == "/api/ajax-login":
                creds = json.loads(raw_body or "{}")
                if creds.get("u") == state.username and creds.get("p") == state.password:
                    self.send_response(200)
                    self.send_header("Set-Cookie", "wp_session=valid-demo-session; Path=/")
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok": true}')
                    return
                self._send_json({"ok": False}, status=401)
                return

            if self.path == "/api/ajax-write":
                self._send_json({"ok": True})
                return

            if self.path == "/api/execute":
                data = json.loads(raw_body or "{}")
                mods = data.get("modules", [])
                if not isinstance(mods, list) or not mods:
                    self._send_json({"error": "模块清单不能为空"}, status=400)
                    return
                with state.lock:
                    state.job_seq += 1
                    jid = f"JOB-{state.job_seq:03d}"
                    state.jobs[jid] = {"payload": data, "status": "running", "polls": 0}
                self._send_json({"job_id": jid, "status": "running"}, status=201)
                return

            self.send_error(HTTPStatus.NOT_FOUND)

    return Handler


class FictionalTestSite:
    """Context-managed local HTTP server for fictional testsite (W-01)."""

    def __init__(
        self, *, username: str = DEFAULT_DEMO_USER, password: str = DEFAULT_DEMO_PASS
    ) -> None:
        self._state = _SiteState(username=username, password=password)
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self._state))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def access_log(self) -> list[tuple[str, str]]:
        with self._state.lock:
            return list(self._state.access_log)

    def clear_access_log(self) -> None:
        with self._state.lock:
            self._state.access_log.clear()

    def set_mutations(self, **kwargs: bool) -> None:
        with self._state.lock:
            for k, v in kwargs.items():
                if not hasattr(self._state.mutations, k):
                    raise ValueError(f"unknown mutation: {k}")
                setattr(self._state.mutations, k, bool(v))

    def reset_mutations(self) -> None:
        with self._state.lock:
            self._state.mutations = MutationConfig()

    def start(self) -> FictionalTestSite:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)

    def __enter__(self) -> FictionalTestSite:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()
