"""Small, local-only presentation translator. Payloads and protocol data are never translated."""
from __future__ import annotations

from contextvars import ContextVar
import locale as system_locale
import os

from .catalogs import CATALOGS

SUPPORTED_LOCALES = ("zh-CN", "en", "ja")
_current_locale: ContextVar[str | None] = ContextVar("miniguard_locale", default=None)


def normalize_locale(value: str | None) -> str | None:
    if not value:
        return None
    language = value.split(".", 1)[0].split("@", 1)[0].replace("_", "-").lower()
    if language.startswith("zh") or language.startswith("chinese"):
        return "zh-CN"
    if language.startswith("en") or language.startswith("english"):
        return "en"
    if language.startswith("ja") or language.startswith("japanese"):
        return "ja"
    return None


def resolve_locale(preference: str | None = None) -> str:
    """Explicit auto uses the OS; omitted preference first consults MINIGUARD_LANG."""
    selected = preference if preference is not None else os.environ.get("MINIGUARD_LANG")
    if selected and selected != "auto":
        return normalize_locale(selected) or "zh-CN"
    try:
        detected = system_locale.getlocale()[0]
    except (ValueError, TypeError):
        detected = None
    return normalize_locale(detected) or "zh-CN"


def set_locale(preference: str | None = None) -> str:
    selected = resolve_locale(preference)
    _current_locale.set(selected)
    return selected


def get_locale() -> str:
    return _current_locale.get() or resolve_locale()


def translate_prose(message: str, *, locale: str | None = None) -> str:
    """Translate only exact known library prose, never arbitrary content."""
    if message not in CATALOGS["zh-CN"]:
        return message
    return translate(message, locale=locale)


def translate(key: str, *, locale: str | None = None, **values: object) -> str:
    """Format a catalog template once; interpolated user content is opaque."""
    selected = resolve_locale(locale) if locale is not None else get_locale()
    template = CATALOGS[selected].get(key, CATALOGS["zh-CN"].get(key, key))
    return template.format(**values)
