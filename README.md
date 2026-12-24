# web-pilot

通用 AI 浏览器操作录制与确定性回放组件（Python + Playwright 进程内实现，无 Node 依赖）。

## W1（地基与回放）能力范围
- **W-01 仓库骨架、静态门禁与本地虚构测试站点**：R1/R2/R4/R9 静态门禁（`python -m web_pilot.gate`）、本地虚构多页站点（登录/扫码/二次验证/验证码/翻页表格/详情/表单与下载/6 类改版注入与访问日志）。
- **W-02 流程文件格式与校验**：YAML + JSON Schema 校验、变量引用校验、凭据引用强约束、`readonly` 危险词拦截与流程逐步比对。
- **W-03 确定性回放引擎**：有序定位候选（`role+name → label → text → test_id → css`）与降级告警、站点白名单、`readonly` 危险动作硬拦截、每步截图与脱敏快照证据、断点续跑、回放全程零模型调用。
- **W-04 凭据存储、登录态加密与人在回路（HITL）**：`CredentialProvider` 接口 + 本机加密存储（Windows DPAPI / Fernet 回退）、加密 `storageState` 及过期重登、扫码/二次验证/验证码自动识别停在 `HUMAN_NEEDED` 等待人工继续。

## W2（模型辅助录制）能力范围
- **W-05 模型适配与快照**：OpenAI 兼容适配器（`OpenAICompatClient`、`ModelConfig`，调用审计），页面文字快照（密码框与已填凭据输入框显示 `***`，发送前二次清洗），本地假模型服务器（测试用）。
- **W-06 AI 流程录制器**：模型逐步选择动作，录制成流程 YAML（`record_flow`）；`readonly` 录制命中危险词即拦截（`DANGER_BLOCKED`）；录制出的流程之后回放不再调用模型。

## W3（自愈、命令行与工作台）能力范围
- **W-07 自愈**：定位失败时生成待审提案（`heal_flow`），人工审阅差异和前后截图后显式采纳（`accept_proposal`，校验 SHA-256），绝不自动采纳。
- **W-08 命令行、串联与工作台**：`web-pilot` 命令行（record / run / heal / chain）、多流程串联（`run_chain`）、本机回环的 SSR 工作台（人工继续、提案采纳或拒绝）。
- **W-09 文档**：`docs/` 下有安全边界、快速上手、流程文件格式、现场接入与模型配置。

## 演示录制（不用模型）
- `sign_in`：打开可见窗口由人登录，只保存加密的登录态，不接触密码。
- `demonstrate`：人照平时那样走到列表，点选表格、“下一页”和网页上写着版本号的地方，程序记成只读流程文件。回放时每一页都核对那里写的正是这次的版本号，网页上也没有别的版本号，才读表格；没有写版本号的网页不能录。调用时用 `versions` 说明哪几个输入值是版本号。每单会变的值（如版本号）自动写成输入变量。同时记下是哪些请求取回了表格，回放时它们都成功了才读。关窗口前把起始网址、填过和选过的值、记下的请求都列给人看，确认没有密码才保存；像密钥的值不写进流程。哪里带着这张单的值又分不清会不会随单变化，就拒绝录制。碰到密码框、嵌套页面、新窗口、上传文件会停下并说明原因；用 POST 查询的网页，会把每个请求的地址和内容列出来，由人逐条确认只是查询；回放时只放行一模一样的请求，没有确认的一律拦截。
- `verify`：照流程重做一遍，和人看到的表格比对，一致才能用。

## 证据截图策略
- 流程文件可设 `evidence_screenshots`：`all`（每步前后各一张）、`key`、`none`。未设时只读流程用 `key`，写流程用 `all`；有头（调试）运行、录制和自愈验证一律 `all`。
- `key`：改变页面状态的步骤（导航、点击、填写等）、最后一步、未通过的步骤保留"后"截图；写流程里的写步骤再加"前"截图；失败步骤的"前"截图指向上一张保留的截图。成功的只读步骤不截图，只记录脱敏文本摘录及其 SHA-256（`text_digest`）。
- `none` 只用于基准测试：写流程加载即拒绝，只读流程启动时记警告日志。
- 所有截图都经过同一处理：密码框和内容含已知凭据的输入框先涂成纯黑再截图，截图完成后恢复页面。

## 启发式自愈预匹配
- 只读流程里失败步骤如果用"角色 + 名称"定位，`heal_flow` 会先做一次确定性匹配，再决定要不要问模型：同一角色的元素中，名称（忽略大小写、空白、标点）相似度 ≥ 0.85 且领先第二名 ≥ 0.10，才采用。命中危险词的最佳匹配整个丢弃，不退而求其次。
- 它只能改失败步骤的定位候选，不能改动作、取值、地址；写流程和带 `confirm: human` 的步骤不使用。阈值可以调高，不能低于默认值（调低会直接报错）。
- 结果走和模型提案完全相同的字段白名单、危险词检查、无写网络守卫下的验证跑，生成待审提案；必须人工在工作台采纳，绝不自动采纳。审阅页和列表都显示 `source=heuristic` 和相似度。`heal_flow(heuristic=False)` 可关闭。

## HTTP 快速通道（可选）
- 流程文件写 `fast_path: http` 才启用，不做自动探测。只允许只读流程，且全部步骤是 `goto`、`read_text`、`read_table`（目标只用 CSS，不带翻页）。加载时就检查，不合格直接报错，不会悄悄降级。
- 需要可选依赖：`pip install "web-pilot[fast]"`（`lxml` + `cssselect`，版本固定；`requirements-fast.txt` 带 Linux 与 Windows 轮子的哈希，可用 `pip install --require-hashes -r requirements-fast.txt` 装到离线环境）。没装时，写了 `fast_path` 的流程加载即报明确错误，其他流程不受影响。
- 客户端只有 `get`；重定向手动跟随，最多 5 跳，每一跳在发出请求前先查站点白名单；路径和查询串里有危险词不发；遵守本机 `HTTP(S)_PROXY` / `NO_PROXY`（因为只对白名单内的地址发请求，代理也只会看到白名单站点）；Cookie 来自内存里解密的 storageState，按域名、路径、secure、过期时间过滤；响应体上限 5 MiB。
- 任何不能和浏览器答得一样的情况都会让整个流程回到浏览器重跑，原因记在结果的 `fast_path_fallback_reason`：非 2xx、内容类型不是 HTML、页面出现二次验证/扫码/验证码标记、登录页、目标找不到或匹配多个、页面几乎没有文字或根容器为空（内容由脚本生成）、目标里有块级内容（文字依赖版面）、`expect.visible/hidden`。
- `python -m web_pilot.bench --scenario replay_cold --scenario replay_pool --scenario replay_http` 在同一个测试站点上分三档测同一个小流程（冷启动浏览器、常驻池、HTTP）。

## 常驻浏览器池
- `BrowserPool`（`web_pilot.pool`）默认不启用；把它作为 `pool=` 传给 `run` 或 `heal_flow` 才会用。池里只有一个无头 Chromium 进程，每次运行仍然新建自己的 BrowserContext（Cookie、storageState、网络守卫、登录和人工窗口都挂在 context 上，运行结束即关），所以前一次运行的任何状态都不会带到下一次。
- 需要有人在窗口前操作的运行（二次验证、扫码、调试）不用池，直接启动可见浏览器。
- 并发上限默认 2，超过立即报 `PoolBusyError`；空闲 10 分钟后由 `reap()` 关闭（没有后台线程，调用方在自己的循环里调用）；浏览器断开会在下次借用时重建；进程退出时自动清理。池只能在第一次使用它的线程里使用，换线程会报 `PoolThreadError`。
- `browser_source` 参数可注入外部提供的浏览器（例如在操作员桌面会话里运行的浏览器）。池不会关闭它，只在它断开后重新向 `browser_source` 要。

## 静态门禁与度量
- `python -m web_pilot.gate .` 在没有安装 Playwright 的机器上也能运行。门禁没有任何豁免机制（没有注释标记、没有文件或目录白名单），门禁自身的源码和 `.github/` 下的工作流同样被扫描；工作流里出现 `secrets` 引用、`pull_request_target` 或 `self-hosted` 即失败。
- `python -m web_pilot.bench` 是度量脚手架：`--list` 列出场景，`--out` 保存一次运行，`--compare 前.json 后.json` 输出前后对照表。

## 本地快速验证

```bash
python -m pip install -e ".[dev]"
python -m playwright install chromium
python -m web_pilot.gate .
ruff check src tests
mypy src tests
pytest -v
```
