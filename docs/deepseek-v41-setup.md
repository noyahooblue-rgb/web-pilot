# DeepSeek V4.1 现场配置说明与手动真模型验证模板

> 本文件仅使用 RFC 2606 虚构域名（`https://llm.example.invalid/v1`）与占位键名，严禁写入任何真实内网地址、IP、令牌或凭据（R2 / R9）。

## 1. 现场配置方式（OpenAI 兼容接口）

`web-pilot` 通过 `ModelConfig` 对接任何 OpenAI 兼容 Chat Completions 端点（包括现场部署的 DeepSeek V4.1 多模态模型）：

```python
from web_pilot.llm import ModelConfig, OpenAICompatClient

cfg = ModelConfig(
    base_url="https://llm.example.invalid/v1",  # 现场替换为实际网关地址（不入仓）
    model="deepseek-v4.1",
    api_key="<从 LocalEncryptedCredentialStore 读取，严禁硬编码>",
    max_tokens=1024,
    thinking_locate=None,    # 默认 None（不发送 thinking 字段）；按需显式设为 False/True
    thinking_heal=None,      # 默认 None；自愈模式按需显式设为 True
    send_screenshot=False,   # 默认关闭（M8），仅在确认端点支持图像且可接受截图出站时显式开启
    use_system_proxy=False,  # 默认直连配置地址、忽略系统代理环境变量（S5/S7）
    max_snapshot_chars=6000, # 单次发给模型的脱敏文字快照上限
)
client = OpenAICompatClient(cfg)
```

## 2. 安全与隐私边界（R4 / R8）

- 未配置 `ModelConfig` 时，录制（`record_flow`）和自愈会抛出 `ModelNotConfiguredError` 并给出明确中文提示；**确定性回放（`engine.run`）完全不受影响且零模型调用**。
- 所有请求在发出前由 `OpenAICompatClient` 自动脱敏（`Authorization`、Cookie、口令、Token 及已知凭据全部替换为 `***`），密码框值在页面快照中强制显示为 `***`。
- 审计日志（`ModelAuditEntry`）仅记录 `mode / step_id / duration_ms / prompt_tokens / completion_tokens / total_tokens`，不记录任何页面内容或凭据。
- **截图默认关闭（M8）**：`ModelConfig.send_screenshot` 默认为 `False`，仅发送脱敏文字快照，避免向不支持图像的内网端点发送未脱敏图像。
- **写流程录制验证策略（M6）**：录制写流程后的零模型验证回放会自动启用 `stop_before_confirm=True`，仅验证到首个 `confirm: human` 步骤之前即停止，确保录制阶段绝不无人确认重放第二次写动作。
- **网络代理策略（S5）**：默认 `use_system_proxy=False`（直连 `base_url`），避免系统 `HTTP_PROXY`/`HTTPS_PROXY` 劫持或转发请求；仅在显式开启且非回环地址时使用系统代理。

## 3. 手动真模型测试说明与记录模板（不进 CI、不用 secrets）

可在本地开发者工作站针对 `FictionalTestSite` 执行一次人工真模型录制冒烟测试（密钥仅通过临时环境变量注入，绝不入仓）：

1. 启动本地虚构测试站点 `FictionalTestSite`（仅监听 `127.0.0.1`）。
2. 通过环境变量传入临时密钥，使用 DeepSeek 官方同款多模态端点分别执行：
   - 场景 1（write）：`在表单页按给定 4 个值和模块清单填写并执行，等完成后下载结果` → 录出流程后断开模型，无模型回放 3 次核对输出与下载文件 SHA-256。
   - 场景 2（readonly）：`读取列表页全部条目（含翻页）` → 录出 readonly 流程并无模型回放通过。
3. 验证记录（CI 自动化环境无真模型密钥，均由 `FakeModelServer` 剧本全覆盖；现场人工实测后按以下格式归档至现场目录，不入仓）：
   - 测试日期 / 模型版本：`待现场填写`
   - 场景 1 录出步数 / 无模型 3 次回放一致：`待现场填写`
   - 场景 2 录出步数 / 无模型回放 3 页 9 行通过：`待现场填写`
   - 审计日志与请求体金丝雀明文检出数：`0`
