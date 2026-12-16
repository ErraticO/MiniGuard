# MiniGuard

English | [简体中文](docs/README.md) | [Web console guide](docs/web-management-guide.md) | [Verification report and manual checks](docs/verification-report.md)

**Give your AI the full context while keeping sensitive values private.**

MiniGuard checks outgoing AI requests locally on Windows and decides whether to forward or block them before they reach the model. It requires no HTTPS root certificate and uses no cloud services for these checks.

```text
Ask a question in Codex, Claude Code, or Cursor
                     │
                     ▼
          MiniGuard checks locally
          ├── All matches approved ──► Forward the request unchanged
          └── Any match unapproved ──► Block the entire request
```


## How MiniGuard differs from typical redaction tools

Replacing every keyword match with `***` can break code or tool arguments. Repeated false positives on test data can also lead you to disable rules altogether.

MiniGuard **remembers which specific values you’ve approved for sharing** and checks each request against those approvals.

- **Approve individual values per project.** Approve a test phone number once and MiniGuard won’t flag it again in that project, even if it matches another rule. Other unapproved matches in the same request still block it.
- **The gateway never edits requests.** It forwards the original request unchanged or blocks it entirely.
- **Review redacted drafts before sending.** Only integrations that let you review a draft first offer redaction. The browser sidebar, Cursor hook, and clipboard tool use placeholders such as `〔客户1〕` (Customer 1). MiniGuard never automatically replaces placeholders with the original values.
- **Checks fail closed.** If a check fails, times out, or encounters content it can’t interpret, MiniGuard blocks the request.

## Requirements

- Windows for full functionality, including DPAPI, named pipes, and the system tray.
- [uv](https://docs.astral.sh/uv/getting-started/installation/), which automatically manages Python 3.12 or later.
- Install and sign in to the clients you plan to use, such as Codex CLI, Claude Code, Cursor, Chrome, or Edge.

## Quick start

Run these commands in **PowerShell** from the repository root.

```powershell
# 1. Install dependencies
uv sync --locked

# 2. Run the offline self-check
uv run --locked miniguard doctor

# 3. Start the management console
uv run --locked miniguard manage --workspace "D:\path\to\your-project"
```

Open the URL printed in the terminal (default `http://127.0.0.1:18790`) and enter the one-time pairing code. The code expires after 10 minutes. Under **Project preflight & approvals**, scan your project and approve any false positives. Then connect your client.

## Three ways to use MiniGuard

**Protect Codex or Claude Code from the command line**

```powershell
uv run --locked miniguard run --workspace "D:\path\to\your-project" -- codex
```

Protection applies only to the session you launch this way. Your client configuration stays unchanged. If MiniGuard blocks a request, the terminal displays a notice. Resolve the issue, then resend the request from the same client.

**Use the browser sidebar, Cursor, or the clipboard**

Follow the console instructions to install the browser extension or merge the Cursor hook into your configuration. Run `miniguard clipboard` to process the clipboard once, or run `miniguard desktop` to enable the `Ctrl+Alt+M` shortcut.

**Manage protection from the console**

Enable or disable integrations, manage sensitive terms and regex rules, and review audit logs in one place.

## Common commands

| Command | Purpose |
| --- | --- |
| `miniguard run --workspace ... -- codex` | Run preflight checks and launch a protected session |
| `miniguard watch --workspace ... -- codex` | Apply the same protection and print a summary of matches |
| `miniguard run --workspace ... --skip-preflight -- codex` | Skip preflight checks while keeping request blocking active |
| `miniguard accounts add` / `miniguard customers add` | Add a sensitive account or customer name |
| `miniguard serve --workspace ...` | Start the local engine on its own (required by the Cursor hook) |

## Security boundaries

MiniGuard **protects outgoing requests through supported integrations**. It provides neither a system-wide proxy nor a sandbox.

- Only requests routed through MiniGuard are protected. Running `codex` directly or using tools that bypass the proxy falls outside its coverage.
- MiniGuard installs no root certificate and does not decrypt traffic inside HTTPS tunnels.
- It cannot defend against malicious processes running under the same Windows account or guarantee that clients won’t log the original content.
- Audit logs omit the original content. You cannot replay past requests in either their original or redacted form.

## Development and testing

```powershell
uv sync --locked --extra dev
uv run --locked --extra dev pytest
uv run --locked miniguard doctor
```
