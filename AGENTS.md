# AGENTS.md（给所有 AI 成员：Claude、Atlas、Kiro、Antigravity、Gemini）

## 代码里看不到的事实
- 这是通用浏览器录制→确定性回放组件，服务 ReleasePilot，但不是 VersionRelay 的配套件；不要写死任何业务系统。
- 只读/写入分级与域名白名单是安全边界；CAPTCHA、扫码、2FA 永不自动化，遇到就停下交人。
- 凭据进加密保险库；录制与回放只用虚构数据（R9），真实账号信息不进仓库。

## 怎么算做完
- 本地跑 `python -m web_pilot.gate . && ruff check src tests && mypy src tests && pytest -q`，全绿才交付。红了自己修；同一项修 3 次仍红，停下在单上写清卡在哪，不改测试、不改检查。
- 交付附 CI 链接（ubuntu + windows 双绿）；界面改动附截图对照。

## 不要动（要改先问用户）
- .github/、src/web_pilot/gate.py、pyproject.toml、本文件、REVIEW.md

## 直接做 / 先问
- 直接做：分支上改代码、跑测试、开 PR。
- 先问用户：放宽白名单或写入分级、接真实站点、转公开、动用付费功能、更换凭据。

## 审查按风险分级
- 文档、文案：检查全绿即可。
- 普通改动：一个非作者审一轮。
- 高危（凭据保险库、写入守卫、白名单、页面变更采纳流程、CI）：非作者 + Claude 终验收。
- 写的人不审自己写的代码。

## 协作
- 取件按状态全量、按时间顺序读完，逐单回执；两单矛盾先问 Claude，不自行挑选。
- 「紧急」只给阻断使用的问题。通知类消息不派单。
