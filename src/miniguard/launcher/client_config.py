"""Read API client configuration without executing helpers or changing client files."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Literal
import tomllib
from urllib.parse import urlsplit


class ClientConfigError(ValueError):
    """A client cannot safely be routed using the supported API-key configuration."""


@dataclass
class ClientUpstream:
    client: str
    base_url: str
    api_key: str | None = field(default=None, repr=False)
    endpoint_explicit: bool = True
    auth_mode: Literal["apikey", "chatgpt", "claude_subscription", "unknown"] = "unknown"


def client_name(command) -> str:
    return Path(command[0]).stem.lower() if command else ""


def read_settings(value: str) -> dict:
    if value.lstrip().startswith("{"):
        data = json.loads(value)
    else:
        data = json.loads(Path(value).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ClientConfigError("Client settings must be an object.")
    return data


def _json_file(path: Path) -> dict:
    return read_settings(str(path)) if path.exists() else {}


def validate_upstream(config: ClientUpstream) -> ClientUpstream:
    url = urlsplit(config.base_url)
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username
            or url.password or url.query or url.fragment):
        raise ClientConfigError("Client API base URL is invalid; use an HTTP(S) base URL without credentials/query.")
    return config


def _codex_file_auth(auth: dict) -> tuple[str | None, Literal["apikey", "chatgpt", "unknown"]]:
    """Classify stored authentication without extracting any OAuth token values."""
    mode = auth.get("auth_mode")
    key = auth.get("OPENAI_API_KEY")
    key = key if isinstance(key, str) and key.strip() else None
    has_tokens = isinstance(auth.get("tokens"), dict) and bool(auth["tokens"])
    if mode not in (None, "apikey", "chatgpt"):
        return None, "unknown"
    if (key and has_tokens) or (mode == "chatgpt" and key) or (mode == "apikey" and has_tokens):
        return None, "unknown"
    if mode == "chatgpt" or has_tokens:
        return None, "chatgpt"
    if mode == "apikey" or key:
        return key, "apikey"
    return None, "unknown"


def _codex(command, env) -> ClientUpstream:
    home = Path(env.get("CODEX_HOME", str(Path.home() / ".codex")))
    config = tomllib.loads((home / "config.toml").read_text(encoding="utf-8-sig")) if (home / "config.toml").exists() else {}
    profile = None
    overrides = []
    for index, arg in enumerate(command[1:], 1):
        if arg in {"--ignore-user-config", "--remote", "--oss", "--local-provider"} or arg.startswith(("--remote=", "--local-provider=")):
            raise ClientConfigError("Codex remote/OSS/ignore-user-config modes are not supported by automatic discovery.")
        if arg in {"-p", "--profile"} and index + 1 < len(command):
            profile = command[index + 1]
        elif arg.startswith("--profile="):
            profile = arg.split("=", 1)[1]
        if arg in {"-c", "--config"} and index + 1 < len(command):
            overrides.append(command[index + 1])
        elif arg.startswith("--config="):
            overrides.append(arg.split("=", 1)[1])
    profile = profile or config.get("profile")
    if profile:
        if Path(profile).name != profile or "/" in profile or "\\" in profile:
            raise ClientConfigError("Invalid Codex profile name.")
        profile_path = home / f"{profile}.config.toml"
        if profile_path.exists():
            config.update(tomllib.loads(profile_path.read_text(encoding="utf-8-sig")))
        elif profile in config.get("profiles", {}):
            config.update(config["profiles"][profile])
        else:
            raise ClientConfigError("Selected Codex profile could not be resolved.")
    for override in overrides:
        key, separator, raw = override.partition("=")
        if not separator:
            raise ClientConfigError("Invalid Codex configuration override.")
        try:
            value = tomllib.loads("value=" + raw)["value"]
        except tomllib.TOMLDecodeError:
            value = raw
        target = config
        parts = key.split(".")
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        target[parts[-1]] = value
    provider_name = config.get("model_provider", "openai")
    if provider_name in {"azure", "ollama", "lmstudio"}:
        raise ClientConfigError("This Codex provider needs a separately supported authentication/transport adapter.")
    provider = config.get("model_providers", {}).get(provider_name, {})
    if provider_name != "openai" and not provider:
        raise ClientConfigError("Selected Codex provider was not found.")
    if provider.get("wire_api", "responses") != "responses" or provider.get("http_headers") or provider.get("env_http_headers"):
        raise ClientConfigError("Codex automatic routing currently requires Responses API without custom headers.")
    key_name = provider.get("env_key", "OPENAI_API_KEY")
    key = env.get(key_name) or provider.get("experimental_bearer_token")
    auth_mode = "apikey" if key else "unknown"
    if not key and not provider.get("env_key"):
        key, auth_mode = _codex_file_auth(_json_file(home / "auth.json"))
    endpoint = provider.get("base_url") or env.get("OPENAI_BASE_URL")
    return ClientUpstream("codex", endpoint or "https://api.openai.com/v1", key,
                          endpoint_explicit=bool(endpoint), auth_mode=auth_mode)


def _claude(command, env) -> ClientUpstream:
    settings = {}
    home = Path(env.get("CLAUDE_CONFIG_DIR", str(Path.home() / ".claude")))
    paths = [home / "settings.json"]
    # Project settings are inherited from ancestor directories, local settings last.
    for directory in [*reversed(Path.cwd().parents), Path.cwd()]:
        paths.extend([directory / ".claude" / "settings.json", directory / ".claude" / "settings.local.json"])
    explicit = []
    for index, arg in enumerate(command[1:], 1):
        if arg == "--setting-sources" or arg.startswith("--setting-sources=") or arg == "--bare":
            raise ClientConfigError("Claude --bare/--setting-sources requires explicit supported configuration handling.")
        if arg == "--settings" and index + 1 < len(command):
            explicit.append(command[index + 1])
        elif arg.startswith("--settings="):
            explicit.append(arg.split("=", 1)[1])
    for data in [_json_file(path) for path in paths] + [read_settings(value) for value in explicit]:
        settings.update(data.get("env", {}))
        if data.get("apiKeyHelper"):
            raise ClientConfigError("Claude apiKeyHelper is not executed by automatic discovery; configure a static API key.")
    effective = {**env, **settings}
    for key in ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY"):
        if str(effective.get(key, "")).lower() not in {"", "0", "false"}:
            raise ClientConfigError("Claude cloud-provider authentication is not supported by this API-key gateway.")
    if effective.get("ANTHROPIC_AUTH_TOKEN") or effective.get("ANTHROPIC_CUSTOM_HEADERS") or effective.get("CLAUDE_CODE_OAUTH_TOKEN"):
        raise ClientConfigError("Claude bearer-token/custom-header authentication is not supported; no login tokens will be extracted.")
    endpoint = effective.get("ANTHROPIC_BASE_URL")
    key = effective.get("ANTHROPIC_API_KEY")
    # No credential files are opened: the official CLI validates its own login.
    mode = "apikey" if key else "claude_subscription" if not endpoint or endpoint.rstrip("/") == "https://api.anthropic.com" else "unknown"
    return ClientUpstream("claude", endpoint or "https://api.anthropic.com", key,
                          endpoint_explicit=bool(endpoint), auth_mode=mode)


def discover_client_upstream(command, *, env=None) -> ClientUpstream | None:
    """Resolve API configuration and Codex auth mode; never extract OAuth tokens."""
    env = os.environ if env is None else env
    client = client_name(command)
    try:
        config = _codex(command, env) if client == "codex" else _claude(command, env) if client == "claude" else None
        return validate_upstream(config) if config else None
    except ClientConfigError:
        raise
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        # Parser exceptions can contain credential-bearing source lines.
        raise ClientConfigError("Unable to resolve client API configuration; check its format and selected profile (details hidden).") from None
