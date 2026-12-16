# MiniGuard verification report and manual checks

English | [简体中文](verification-report.zh-CN.md) · [Home](../README.md)

This report records a run on **2026-12-08** using Windows 11 Pro, Python 3.12.10 and Node.js 26.13.1. Automated checks alone cannot establish release readiness or confirm protection in live clients and websites.

## Automated results

| Check | Command | Recorded result |
| --- | --- | --- |
| Python suite | `uv run --locked --extra dev pytest -q` | 962 passed, 4 skipped, 15 failed in about 38 seconds |
| Local self-check | `uv run --locked miniguard doctor` | 4/4 passed |
| Browser extension | `node --test tests/browser/*.test.cjs` | 40 passed |
| Console localization | `node --test tests/test_management_i18n.cjs` | 10 passed |
| Project benchmark | `uv run --locked python -m miniguard.scan_benchmark .` | 152 files, 76 unique values, 528 occurrences in 1.33 seconds. Partial coverage due to one restricted file and one parser fallback diagnostic |

The four self-checks covered blocking tool output across two rounds with zero bytes sent, blocking secrets with zero bytes sent, failing closed after gateway shutdown, and keeping raw content out of audits and session data.

One skipped test targeted a non-Windows memory API. Three required unavailable Windows symlink permissions.

## Why 15 tests failed

All 15 involved real clients that could not start on the test machine. They failed before reaching the behavior under test.

- Codex cases in `tests/e2e/test_auto_client_config.py` and `tests/e2e/test_real_tool_rounds.py` lacked the optional `@openai/codex-win32-x64` dependency. No request reached the gateway.
- Claude cases, including `tests/e2e/test_real_claude_cli.py`, lacked the Windows native CLI binary.

Once the clients can start, rerun the relevant checks.

```powershell
uv run --locked --extra dev pytest tests/e2e/test_real_tool_rounds.py -k codex -v -ra
uv run --locked --extra dev pytest tests/e2e/test_real_claude_cli.py -v -ra
```

## Behavior covered by automation

- The model gateway and plaintext tool proxy either forward the original bytes or block the entire request.
- Project approvals apply to exact values. Approved values pass unchanged without placeholders such as `〔账号1〕`. Any other unapproved match still blocks the request.
- Encoded matches and private key headers detected in isolation need manual confirmation before approval.
- Detection failures, exhausted budgets, incomplete parsing and protocol errors block requests.
- The sidebar, Cursor hook and clipboard tool produce drafts for review. MiniGuard never automatically restores values in tool arguments.
- All 47 plaintext tool proxy tests passed in `tests/e2e/test_gateway_and_egress.py` and `tests/e2e/test_egress_hardening.py`.

## Manual checks

Use synthetic data only. Sending through a real client or website may use the network and incur charges.

### 1. Check the environment

```powershell
uv sync --locked --extra dev
uv run --locked miniguard doctor
```

Expect four passes and `phonenumbers-CN` on the first line. Stop and report the check name if any check fails.

### 2. Run preflight and launch a protected session

```powershell
uv run --locked miniguard manage --workspace "D:\path\to\your-project"
```

1. Pair using the terminal code. Scan under **Project preflight & approvals** and review coverage and match sources.
2. Add a synthetic false positive to the project allowlist as test data. Confirm high-risk values separately.
3. Enable Codex or Claude and launch a protected session. Check that the new terminal shows the workspace and skips CLI preflight because the console already handled it.
4. Send a synthetic phone number or key. An unapproved match should return HTTP 403 and a local request ID without sending data upstream. Approved content should arrive unchanged, without placeholders.

To launch from the CLI, run

```powershell
uv run --locked miniguard run --workspace "D:\path\to\your-project" -- codex
```

### 3. Check the Cursor hook

1. Preview and confirm the change. Verify that the project’s `.cursor/hooks.json` retains existing hooks.
2. Submit `username=demo_user phone=13800000000`. Expect a block and a redacted draft. If Cursor hides the draft, record that blocking worked but the interaction remains incomplete.
3. Submit `sk-test-fakekey12345678` and expect a block.
4. Stop the local engine and retry. Nothing should be sent. Restart the engine afterward.

### 4. Check the browser sidebar

1. Follow the console’s extension setup instructions. Load the indicated directory in Chrome or Edge developer mode and enable protection once connected.
2. Enter synthetic text and click **Preview**. **Enter sends immediately.** Check that the draft appears while the page input and history stay unchanged.
3. Send and check that the page input receives the redacted draft. The status `handed_to_page` confirms handoff only. Website receipt remains unverified.

### 5. Clean up

Disabling an integration leaves existing sessions running. To remove browser components, disable protection and use the removal or migration rollback option in integration details. Keep test hooks confined to the test project.

## Still unverified

At the time of this run, follow-up tool rounds in live Codex and Claude sessions, live site DOM interactions, Cursor hook loading, clean Windows installation, cold startup and resident memory remained unverified. Validate each separately before claiming coverage.

This report supersedes the 2026-12-02 record of 143 tests under the earlier replacement behavior.
