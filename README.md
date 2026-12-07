# web-pilot

通用 AI 浏览器操作录制与确定性回放组件（Python + Playwright 进程内实现，无 Node 依赖）。

## W1（地基与回放）能力范围
- **W-01 仓库骨架、静态门禁与本地虚构测试站点**：R1/R2/R4/R9 静态门禁（`python -m web_pilot.gate`）、本地虚构多页站点（登录/扫码/二次验证/验证码/翻页表格/详情/表单与下载/6 类改版注入与访问日志）。
- **W-02 流程文件格式与校验**：YAML + JSON Schema 校验、变量引用校验、凭据引用强约束、`readonly` 危险词拦截与流程逐步比对。
- **W-03 确定性回放引擎**：有序定位候选（`role+name → label → text → test_id → css`）与降级告警、站点白名单、`readonly` 危险动作硬拦截、每步截图与脱敏快照证据、断点续跑、回放全程零模型调用。
- **W-04 凭据存储、登录态加密与人在回路（HITL）**：`CredentialProvider` 接口 + 本机加密存储（Windows DPAPI / Fernet 回退）、加密 `storageState` 及过期重登、扫码/二次验证/验证码自动识别停在 `HUMAN_NEEDED` 等待人工继续。

## 本地快速验证

```bash
python -m pip install -e ".[dev]"
python -m playwright install chromium
python -m web_pilot.gate .
ruff check src tests
mypy src tests
pytest -v
```
