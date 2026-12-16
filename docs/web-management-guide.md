# Local web console guide

English | [简体中文](web-management-guide.zh-CN.md) · [Home](../README.md)

## Start the console

Run these commands in PowerShell from the MiniGuard repository root.

```powershell
uv sync --locked
uv run --locked miniguard manage --workspace "D:\path\to\your-project"
```

Point `--workspace` at the project to protect. Use `--workspace .` for the current repository. uv manages `.venv` automatically.

Open the address printed in the terminal, usually `http://127.0.0.1:18790`. If the port is busy, use `--port 18791` or let the system choose with `--port 0`. Use the printed loopback address directly. Avoid custom domains and reverse proxies. The console listens only on loopback and needs no browser security changes, HTTPS root certificate or CDN.

Enter the private pairing code from the terminal. It works once within 10 minutes. Sessions last eight hours. Signing out prints a new code in the service terminal. After expiry, restart the service to pair again.

You can switch projects later under **Project preflight & approvals**. The selected project determines where Cursor hooks are written and where new protected CLI sessions start. The launch API rejects arbitrary arguments and environment variables.

## Language settings

The console and sidebar each offer Simplified Chinese, English and Japanese. You can switch before signing in. The browser remembers your selection without storing test text, pairing codes or drafts. Automatic mode follows the browser language and falls back to Simplified Chinese. Switching preserves unsaved input without submitting forms or sending content.

Override the CLI language for one command with `--lang`.

```powershell
uv run --locked miniguard --lang en doctor
uv run --locked miniguard --lang ja --help
```

Set `MINIGUARD_LANG` to `zh-CN`, `en`, `ja` or `auto` for the application, including desktop menus and notifications. The default follows the system language with a Simplified Chinese fallback. Console, extension and CLI settings are independent.

Localization changes the interface, help, errors and prompts. Rules, policies, redacted content, Chinese placeholders, commands, options, configuration keys, rule IDs, raw audit records and user text stay unchanged. Selecting Japanese adds no Japanese phone detection. Reload the extension after upgrading to pick up new translations.

## Manage integrations

- **Codex and Claude Code.** Enable the client and launch a protected terminal from the console. Global configuration, credentials and independently launched sessions stay unchanged.
- **Cursor.** Preview and confirm the merge into the selected project’s `.cursor/hooks.json`. Existing hooks remain. Disabling removes only unchanged entries created by the console. Verify loading inside Cursor.
- **Chrome and Edge.** Manage both from either browser without entering extension IDs. Startup prepares local connectors for detected browsers. You still need to load the extension and enable protection separately.
- **Local self-check.** A simulated request tests the engine without sending data externally. Verify each real client, extension and subscription separately.

Review configuration changes before confirming. MiniGuard preserves unknown and externally modified configurations. Disabling an integration leaves running protected sessions on their own gateways until exit. MiniGuard cleans up those gateways on exit and does not collect terminal text.

### Connect Chrome or Edge

1. Open the extension installation instructions in the console. A source checkout uses `extensions/browser-sidebar`. A packaged install extracts its bundled copy.
2. Enable developer mode in the target browser and load the displayed directory as an unpacked extension. Confirm the first load. The extension connects automatically even if the console is open in another browser.
3. Wait for the browser to appear online, then enable protection. Keep the management service running. Avoid concurrent management instances changing the same settings under one account.

The console reuses a running engine when available. Otherwise it starts one for the selected project, skipping CLI preflight. Complete preflight in the console. Runtime checks remain active. Switching projects affects newly started engines only. Disabling one browser leaves the shared engine running. Exiting the console stops only engines it started, leaving external `serve` processes running.

A persistent Native Messaging connection reports status independently of console tabs and login. The extension renews a 20-second lease every five seconds. A normal disconnect usually clears status immediately. After a crash, wait for expiry. If offline, check whether the browser is running and reload the extension.

The status service uses a per-user pipe, browser-specific launchers and extension origin validation. The status channel cannot manage rules. The service checks the protection switch and its generation around inspection and release. Disabling protection rejects new checks and releases for that browser. It cannot recall content already handed to a page.

To remove the connector, disable protection and select local integration removal or migration rollback in integration details. Startup prepares components again for detected browsers. For permanent removal, stop and uninstall MiniGuard. It offers no Windows system service or automatic startup and cannot defend against malicious processes under the same account.

### Diagnose and migrate browser settings

Startup leaves ready components alone. It backs up and migrates recognized legacy templates from known layouts under the local data directory. Unknown or modified scripts, settings and Native Host registrations remain untouched. Check the browser card for diagnostics and a migration preview.

Migration moves shared or project-level settings to per-user configuration after verifying ownership separately for each browser. It preserves old files and the other browser’s registration. Protection stays off until the extension connects and you enable it. Disabling alone leaves the new registration in place. Removal or rollback restores the old registration after ownership checks. Changes after preview require a fresh preview. Failed operations trigger a rollback attempt.

After upgrading, restart the console and reload the extension to update permissions. Reconnection now uses alarms in place of HTTP probing. The development extension uses a fixed public key. If its former path-based ID changed, remove the old development extension and reload the new directory. Follow the browser card instructions. Browser settings are independent of `--workspace`. Cursor settings remain project-specific.

## Project preflight and runtime approvals

Under **Project preflight & approvals**, enter an accessible absolute local path and confirm the project switch. Keep MiniGuard’s project data directory outside the protected workspace. Switching is unavailable during scans and launches.

Switching changes the scan root, allowlist, Cursor settings and future launches. It clears pending details from the previous project and disables detail reporting credentials for old sessions. Existing sessions continue using their original project approvals.

Project history stores up to 50 distinct paths, most recent first, across restarts. Production settings protect these paths with DPAPI. Select a path and confirm the switch. Removing a history entry leaves files, approvals and sessions intact. The path returns only after another explicit switch.

### Review and launch

1. Save scan exclusions, one pattern per line, using `/` separators. Patterns apply in order. Use `!` to include a path again, including excluded parents first. MiniGuard does not import `.gitignore`, so Git exclusions alone won’t skip `.env`. Scan exclusions have no effect on gateway checks.
2. Scan the project and review coverage. Search by file, rule, category, ID or evidence. Filter by status, risk or evidence level. Open details explicitly to reveal values. Unique candidates count exact values, occurrences count distinct file positions, and multiple rules can match one position. Excluded, unreadable and over-limit files remain unchecked.
3. Add false positives to the project allowlist and record why sharing is acceptable. Confirm high-risk values separately. Edit real secrets in your editor or client, then rescan or retry. MiniGuard leaves source files untouched.
4. Launch from integrations. Choose the latest scan or explicitly skip it and acknowledge remaining risks. Console launches skip duplicate CLI preflight while retaining gateway checks.
5. Any unapproved match blocks the entire request without replacement. Refresh the project page to review runtime blocks. After resolving the issue, resend from the original client. MiniGuard never replays requests automatically.

Approvals apply across content rules to the exact value in one project, including explicitly approved high-risk values. Other matches, parsing failures, unknown formats, destination restrictions and project identity checks still apply. Revocation affects future checks only. Earlier rule-specific exceptions do not migrate automatically.

Project storage uses current-user DPAPI and retains only keyed fingerprints and approval metadata. You cannot recover values from past approvals. Full values stay temporarily in local memory and remain hidden by default. Runtime details expire within 15 minutes. Retry or rescan after expiry. Launch through the console to see runtime reports there. Standalone CLI sessions do not automatically join the console queue.

### Scan coverage and limits

New projects exclude common caches, build outputs and `.pytest_*/` by default. Add `.pytest_*` manually to existing settings if needed. The scanner reads configuration files first, then other files, then subdirectories. It never runs project code or configuration. Strict decoding supports UTF-8 with or without BOM, UTF-16 with BOM and GB18030. Successful decoding alone cannot establish safety.

| Default limit | Project scan | Single inspection |
| --- | --- | --- |
| Input | 1 MiB per file, 32 MiB total, 10,000 files | 2 million characters |
| Candidates | 10,000 unique values, 50,000 occurrences | 50,000 candidates |
| Rule matches | 100,000 | 100,000 |
| Time | 30 seconds | 5 seconds overall, 50 ms per large built-in regex execution |

Repeated values still count toward occurrence and match limits. A scan that reaches a limit reports partial coverage and the reason. Each inspection also allows 2,000 decoded fragments, 2 million decoded characters in total and two decoding layers. Exceeding the budget fails inspection. Cooperative limits and regex timeouts cannot enforce hard deadlines on arbitrary third-party code. Extraction caches last only for one check.

Assignment detection uses file and content hints to distinguish literals from annotations, comparisons, references and dynamic string prefixes. Known keys, emails, phones and exact dictionaries still scan raw text independently. Evidence labels distinguish strong format matches, explicit literals and heuristic findings. Risk indicates potential impact. Even a heuristic finding blocks an unapproved request. Decoding alone does not make weak evidence ineligible for approval.

The scanner supports Python AST and tokenization including subscript assignments and static concatenation, JSON validation and string positions, TOML validation and multiline strings, line-based env/INI, limited YAML block scalars, basic JS/TS tokenization and Markdown fenced code. Unsupported constructs such as complex YAML aliases or tags can trigger diagnostics. Parser fallback means partial coverage even with zero findings. Incomplete runtime inspection blocks delivery.

Runtime reports include evidence level, content type and reason codes when available. Older records may lack them. Rules cover GitLab, Stripe secret keys, npm, Hugging Face, Google OAuth and database connection passwords. Database matches isolate the password. Private key detection prefers complete PEM, PGP or SSH2 blocks and falls back to headers.

Encoded matches, isolated private key headers and values whose original spans are uncertain, including some concatenated, escaped or folded strings, require manual review. Inspect and explicitly confirm the raw fragment. Approval covers only that exact fragment.

### Benchmark a project

```powershell
uv run --locked python -m miniguard.scan_benchmark <project> [another-project]
```

The read-only benchmark uses default rules and an empty allowlist. It reports rule, evidence, coverage and timing statistics without printing raw text or paths or changing real approvals. Add `--baseline <previous.json>` to compare counts. Assess accuracy separately with positive and negative synthetic cases and manual review.

Images, dynamic expression evaluation and some language and configuration syntax remain unsupported. Scan progress, cancellation, exclusion previews and a persistent pending-edit status are unavailable. Rescan manually after edits.

## Rules and allowlists

### Exact dictionaries

Search, delete or merge account and customer entries one per line. Preview additions before confirming an import. Existing entries remain.

- Account matches are case-sensitive and use ASCII letters, digits and underscores for word boundaries.
- Customer terms use those boundaries for ASCII identifiers and literal substring matching otherwise.

### Enable or disable rules

Use the status column for built-in and custom regex rules. Built-ins start enabled. Toggling persists across restarts and preserves the configured action. Exact dictionaries have separate controls.

Each built-in rule ID has its own switch. Disabling a secret rule also disables its encoded variants and requires confirmation for high-risk changes. Other rules may still match. Refresh existing previews after saving changes.

### Regular expressions

Create, edit, delete or toggle rules and choose actions and integrations. The `regex` engine limits execution time. Input size, rule counts, matches and total work are bounded. Errors block inspection. Saving checks syntax and empty matches. Save edits before testing a single rule. The full test panel also applies overlap resolution and exceptions.

Draft integrations support aliases, fixed masks, review and blocking. Ordinary exceptions cannot weaken mandatory secret rules there. A mask alone cannot identify the original category. The model gateway and plaintext tool proxy ignore replacement actions. Use project approvals for false positives on those paths.

### Content exceptions and destinations

Content exceptions specify an exact value, rule ID, integration and optional expiry. High-risk BLOCK actions and immutable protocol fields still apply. Recheck previews after expiry or configuration changes.

Destination allowlists restrict outbound addresses independently of content checks. An empty list permits all destinations. General policies require exact destinations. Tool traffic accepts `host` or `host:port`. Check the integration’s matching rules before restricting local or upstream access.

### Test and apply changes

Console tests run locally without issuing delivery tickets or contacting a model. Test input and mappings stay out of logs and persistent browser storage. No replay is available after leaving the page, closing details or signing out.

Live integrations read the same protected dictionaries and rules. New checks use updated settings. In-flight requests retain their snapshot and verify the version before release.

## Audit logs

Filter by time, integration, rule or outcome. You can inspect details, page through results and export records.

- **Detections** count rule matches. Gateway and tool records count only unapproved matches that caused blocking.
- **Actions applied** count replacements and masks. Gateway entries usually show zero or no recorded count. The two counts are displayed together as separate numbers.
- Processing outcome and delivery status are separate. Cursor drafts require resubmission. A browser preview or consumed ticket cannot establish website receipt.
- Missing fields in older records mean unrecorded. Do not assume zero.

Logs exclude raw text, matched fragments, replacement mappings and full drafts. Before-and-after comparisons are available only during the active check.

Defaults are 10 MiB per file, five backups and 30 days of retention. Changes apply on subsequent maintenance or writes. Retention uses event time. Records with missing or corrupt timestamps are retained with a warning. Clearing logs requires typing `CLEAR` and cannot be undone.

## Data and security boundaries

Data defaults to `%LOCALAPPDATA%/MiniGuard`, with audits in `logs/audit.jsonl`. Windows DPAPI protects dictionaries and rules. Audit JSONL receives no automatic encryption from DPAPI, so restrict access to the local data directory.

Console sessions are independent of gateway tokens and use same-origin, Host, CSRF and cookie checks. The frontend requests neither clipboard nor notification permissions. The console cannot extend adapter coverage or prevent clients from logging raw input. See the [verification report](verification-report.md) for live subscriptions, hooks, website selectors and follow-up tool rounds.

The Python wheel includes the console and unpacked development extension. Setup prepares the extension directory without a separate download or source checkout. The extension is not published in browser stores. Tests compare the packaged copy with `extensions/browser-sidebar`.
