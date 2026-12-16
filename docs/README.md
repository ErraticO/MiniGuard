# MiniGuard

[English](../README.md) | 简体中文 | [Web 管理台使用指南](web-management-guide.zh-CN.md) | [验证报告与人工复核](verification-report.zh-CN.md)

**让 AI 拿到完整上下文，但拿不到你不该外发的那几个值。**

Windows 本地 AI 发送防护：在内容交给模型前，在本机检查并决定放行或拦截。不装 HTTPS 根证书，不调用云端服务。

```text
你在 Codex / Claude Code / Cursor 里正常提问
                  │
                  ▼
        MiniGuard 本地检查
        ├── 全部已确认   ──► 原样发给模型
        └── 有未确认内容 ──► 整次拦截，上游收不到
```

## 它和普通脱敏工具有什么不同

普通做法是“命中关键词就替换成 `***`”，问题有两个：替换可能改坏代码和工具参数；测试数据天天误报，最后只能关掉规则。

MiniGuard 换了个思路：**先记住“哪些具体值允许外发”，再决定放行**。

- **项目白名单按“值”授权。** 测试手机号确认一次，之后命中任何规则都不再打扰；同一请求里其他没确认的内容照样拦截。
- **网关只拦不改。** 放行时原文原样转发；拦截时整次不发送，不会悄悄改写你的代码。
- **只在能先看后发的入口给脱敏稿。** 浏览器侧栏、Cursor Hook、剪贴板会生成 `〔客户1〕` 这类占位符，你确认后再发送；占位符绝不自动还原成真实值。
- **失败就拦。** 检测出错、超时、遇到看不懂的内容，一律不放行。

## 环境要求

- Windows（完整功能依赖 DPAPI、命名管道、托盘）。
- [uv](https://docs.astral.sh/uv/getting-started/installation/)；Python 3.12+ 由 uv 自动管理。
- 按需安装 Codex CLI、Claude Code、Cursor、Chrome 或 Edge，并先正常登录。

## 快速开始

在仓库根目录用 **PowerShell** 执行：

```powershell
# 1. 安装
uv sync --locked

# 2. 本地自检（不联网）
uv run --locked miniguard doctor

# 3. 启动管理台
uv run --locked miniguard manage --workspace "D:\path\to\your-project"
```

打开终端显示的地址（默认 `http://127.0.0.1:18790`），输入一次性配对码（10 分钟有效）。在“项目预检与授权”里扫描项目、确认误报，然后接入客户端。

## 三种用法

**命令行保护 Codex / Claude Code**

```powershell
uv run --locked miniguard run --workspace "D:\path\to\your-project" -- codex
```

只对本次启动的会话生效，不改你的客户端配置。运行时被拦截会在终端提示，处理后在原客户端重发即可。

**浏览器侧栏 / Cursor / 剪贴板**

在管理台按指引安装扩展或合并 Cursor Hook；剪贴板可用 `miniguard clipboard` 单次处理，或 `miniguard desktop` 启用 `Ctrl+Alt+M` 热键。

**管理台**

统一管理接入开关、敏感词典、正则规则和审计日志。

## 常用命令

| 命令 | 作用 |
| --- | --- |
| `miniguard run --workspace ... -- codex` | 预检后受保护启动 |
| `miniguard watch --workspace ... -- codex` | 同样拦截，额外打印命中摘要 |
| `miniguard run --workspace ... --skip-preflight -- codex` | 跳过预检，但仍拦截 |
| `miniguard accounts add / customers add` | 添加敏感账号或客户名 |
| `miniguard serve --workspace ...` | 单独启动本地引擎（Cursor Hook 需要） |

## 安全边界

MiniGuard 是**已知入口的发送防线**，不是全系统代理或沙箱：

- 只保护实际经过它的请求；直接运行 `codex`、绕过代理的工具不受保护。
- 不装根证书，不解密 HTTPS 隧道内容。
- 不抵抗同一 Windows 用户下的恶意进程，也不保证客户端自身不记录原文。
- 审计日志不含原文；历史脱敏前后内容无法回放。

## 开发与测试

```powershell
uv sync --locked --extra dev
uv run --locked --extra dev pytest
uv run --locked miniguard doctor
```
