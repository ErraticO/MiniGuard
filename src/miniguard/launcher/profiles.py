"""Client configuration inspection and isolated MiniGuard profile management."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re

_MINIGUARD_START = "# >>> MiniGuard Protected Profile >>>"
_MINIGUARD_END = "# <<< MiniGuard Protected Profile <<<"


@dataclass(frozen=True)
class CodexProfileStatus:
    """Detected Codex CLI configuration and authentication coverage status."""

    config_path: Path
    has_miniguard_profile: bool
    auth_mode: str          # api_key / chatgpt_oauth / unknown / missing
    coverage_note: str


def detect_codex_status(codex_home: Path | None = None) -> CodexProfileStatus:
    """Inspect Codex CLI config and auth files to report authentic coverage state."""
    home = codex_home or Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex"))
    config_path = home / "config.toml"
    auth_path = home / "auth.json"

    has_profile = False
    if config_path.exists():
        text = config_path.read_text(encoding="utf-8", errors="replace")
        has_profile = _MINIGUARD_START in text

    auth_mode = "missing"
    coverage_note = "未检测到 Codex 登录配置；推荐使用 `miniguard run -- codex` 并配置 API Key。"
    if auth_path.exists():
        raw_auth = auth_path.read_text(encoding="utf-8", errors="replace")
        if '"OPENAI_API_KEY"' in raw_auth and '"tokens"' not in raw_auth:
            auth_mode = "api_key"
            coverage_note = "API Key 模式：可通过 MiniGuard 本地网关完全接管模型请求。"
        elif '"tokens"' in raw_auth or '"auth_mode"' in raw_auth:
            auth_mode = "chatgpt_oauth"
            coverage_note = (
                "检测到 ChatGPT 订阅登录：使用 `miniguard run -- codex` 可接入订阅网关。"
                "已实测 Codex CLI 0.172.0；登录与刷新由 Codex 管理，仅覆盖经网关的已适配请求。"
            )
        else:
            auth_mode = "unknown"
            coverage_note = "存在 auth.json 但格式未识别，请使用 `miniguard doctor` 验证覆盖状态。"
    elif os.environ.get("OPENAI_API_KEY"):
        auth_mode = "api_key"
        coverage_note = "检测到环境变量 OPENAI_API_KEY：可通过本地网关接管模型请求。"

    return CodexProfileStatus(
        config_path=config_path,
        has_miniguard_profile=has_profile,
        auth_mode=auth_mode,
        coverage_note=coverage_note,
    )


def install_codex_profile(
    *,
    gateway_port: int,
    codex_home: Path | None = None,
    provider_name: str = "miniguard",
) -> Path:
    """Append or update an isolated MiniGuard provider block in Codex config.toml."""
    home = codex_home or Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex"))
    home.mkdir(parents=True, exist_ok=True)
    config_path = home / "config.toml"

    existing = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    cleaned = _strip_miniguard_block(existing).rstrip()

    block = (
        f"{_MINIGUARD_START}\n"
        f"[model_providers.{provider_name}]\n"
        f'name = "MiniGuard Local Gateway"\n'
        f'base_url = "http://127.0.0.1:{gateway_port}/v1"\n'
        f'env_key = "MINIGUARD_SESSION_TOKEN"\n'
        f'wire_api = "responses"\n'
        f"\n"
        f"[profiles.{provider_name}]\n"
        f'model_provider = "{provider_name}"\n'
        f"{_MINIGUARD_END}\n"
    )
    new_content = f"{cleaned}\n\n{block}" if cleaned else block
    config_path.write_text(new_content, encoding="utf-8")
    return config_path


def remove_codex_profile(*, codex_home: Path | None = None) -> bool:
    """Remove only the isolated MiniGuard block from Codex config.toml."""
    home = codex_home or Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex"))
    config_path = home / "config.toml"
    if not config_path.exists():
        return False
    existing = config_path.read_text(encoding="utf-8")
    cleaned = _strip_miniguard_block(existing)
    if cleaned == existing:
        return False
    config_path.write_text(cleaned.strip() + ("\n" if cleaned.strip() else ""), encoding="utf-8")
    return True


def _strip_miniguard_block(text: str) -> str:
    pattern = re.compile(
        rf"\n*{re.escape(_MINIGUARD_START)}.*?{re.escape(_MINIGUARD_END)}\n*",
        re.DOTALL,
    )
    return pattern.sub("\n", text)
