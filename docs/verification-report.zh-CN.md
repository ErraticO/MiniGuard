# MiniGuard 验证状态与人工复核

[English](verification-report.md) | 简体中文 · [返回首页](README.md)

验证日期：2026-12-08。环境：Windows 11 Pro、Python 3.12.10、Node.js 26.13.1。

本文记录本机可复现的自动化结果，以及自动化无法覆盖、需要人工执行的复核项。自动化通过不等于发布验收，也不等于真实客户端、真实站点已经受保护。

## 自动化结果

| 检查 | 命令 | 结果 |
| --- | --- | --- |
| Python 全量测试 | `uv run --locked --extra dev pytest -q` | 962 passed、4 skipped、15 failed（约 38 秒） |
| 本地自检 | `uv run --locked miniguard doctor` | 4/4 PASS |
| 浏览器扩展 JS 测试 | `node --test tests/browser/*.test.cjs` | 40 passed |
| 管理台本地化测试 | `node --test tests/test_management_i18n.cjs` | 10 passed |
| 项目扫描基准 | `uv run --locked python -m miniguard.scan_benchmark .` | 152 文件、76 个唯一值、528 次出现、1.33 秒；partial（1 个受限文件、1 条解析降级诊断） |

`doctor` 四项：两轮工具输出阻断及零字节外发、密钥零字节阻断、停止网关后失败关闭、审计与会话无原文残留。

4 项 skip：1 项非 Windows 内存 API、3 项 Windows 符号链接权限不可用。

## 15 项失败的归因

全部为真实客户端用例，属于本机环境阻塞，不是断言中的产品行为失败：

- `tests/e2e/test_auto_client_config.py`、`tests/e2e/test_real_tool_rounds.py` 的 Codex 用例：本机 Codex CLI 缺少 `@openai/codex-win32-x64` 可选依赖，客户端启动阶段即退出，请求未到达网关。
- `tests/e2e/test_real_claude_cli.py` 及 Claude 用例：本机 Claude CLI 未安装平台原生二进制，Windows 下无法启动。

这些用例只有在真实客户端可运行时才有验收意义。修复环境后分别执行：

```powershell
uv run --locked --extra dev pytest tests/e2e/test_real_tool_rounds.py -k codex -v -ra
uv run --locked --extra dev pytest tests/e2e/test_real_claude_cli.py -v -ra
```

## 当前行为基线（自动化覆盖）

- 模型网关与明文工具出站只放行或拦截，不替换内容；放行时转发原始字节。
- 项目白名单按精确值授权；已授权内容原样通过，不再生成 `〔账号1〕` 等占位符，同一请求中的其他未授权命中仍整次拦截。
- 编码命中、仅识别私钥头部的命中不能自动匹配，需人工确认后才能授权。
- 检测失败、预算耗尽、解析不完整或协议异常均失败关闭。
- 浏览器侧栏、Cursor Hook、剪贴板仍生成可审阅的脱敏稿，占位符不自动回填到工具参数。
- 明文工具出站后端 47 项通过（`tests/e2e/test_gateway_and_egress.py`、`tests/e2e/test_egress_hardening.py`）。

## 人工复核（自动化不覆盖）

以下步骤使用合成样本，不发送真实客户、账号或密钥。会联网或产生费用的步骤已单独标出。

### 1. 本地自检与环境

```powershell
uv sync --locked --extra dev
uv run --locked miniguard doctor
```

预期四项 PASS，首行后端为 `phonenumbers-CN`。出现 FAIL 时先停止复核并反馈检查项名称。

### 2. 项目预检与受保护启动

```powershell
uv run --locked miniguard manage --workspace "D:\path\to\your-project"
```

1. 用终端显示的配对码登录，在“项目预检与授权”点击“扫描项目”，确认扫描覆盖与命中来源。
2. 对合成误报选择“加入项目白名单”，注明测试数据；高危值需额外勾选确认。
3. 在接入页开启 Codex 或 Claude，点击“受保护启动”，确认新终端显示工作目录，并提示本次跳过命令行预检（预检已在管理台完成）。
4. 在新终端中发送含合成手机号或密钥的文本：未授权命中应整次拦截，客户端收到 403 与本地请求编号，上游未收到数据；放行时原文原样转发，不出现占位符。

命令行方式等价：

```powershell
uv run --locked miniguard run --workspace "D:\path\to\your-project" -- codex
```

### 3. Cursor Hook

1. 在管理台预览并确认 Cursor 变更，确认项目 `.cursor/hooks.json` 已合并 Hook，且原有 Hook 保留。
2. 在 Cursor 中提交 `username=demo_user phone=13800000000`：预期阻止本次提交并提示脱敏稿；若 UI 不展示脱敏稿，记录“阻断通过、交互未完成”，不要判定全部通过。
3. 提交 `sk-test-fakekey12345678`：预期阻断。
4. 停止本地引擎后再提交：预期失败关闭，不发送。测试后重新启动引擎。

### 4. 浏览器侧栏

1. 在管理台“安装扩展 / 连接指引”中准备本地连接组件，在 Chrome/Edge 开发者模式加载显示的目录，等待扩展在线后开启保护。
2. 在侧栏输入合成文本并点击“预览”（不要按 Enter，Enter 会直接发送）：预期显示脱敏稿，网页原输入框与历史不变。
3. 点击发送后只应显示 handed_to_page，不声称站点已接收；网页原框得到的是脱敏稿。

### 5. 撤销与恢复

关闭接入不会终止已打开的会话。需要移除浏览器组件时，先关闭保护，再进入“接入详情”选择“移除本地集成 / 撤销迁移”。测试用 Hook 应只存在于测试项目，不要复制到日常项目。

## 尚未验证

真实 Codex / Claude CLI 工具续轮、真实浏览器站点 DOM、Cursor 应用内 Hook 加载、Windows 干净安装、冷启动与常驻内存基线。上述任一通过前，不应把对应入口标为已验证。

早期记录（2026-12-02，143 项测试、旧替换语义）已被本次结果取代。
