"""Sanitizes audit detail before it is stored."""

import re

REDACTED = "[REDACTED]"
SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "csrf",
    "session_id",
    "sessionid",
)
MAX_STRING_LENGTH = 200
MAX_ITEMS = 50
MAX_DEPTH = 4

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


def _clean(text: str, limit: int) -> str:
    return _CONTROL_CHARACTERS.sub("", text)[:limit]


def redact(value, depth: int = 0):
    if depth > MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        cleaned = {}
        for key, item in list(value.items())[:MAX_ITEMS]:
            name = _clean(str(key), 64)
            sensitive = any(part in name.lower() for part in SENSITIVE_KEY_PARTS)
            cleaned[name] = REDACTED if sensitive else redact(item, depth + 1)
        return cleaned
    if isinstance(value, list | tuple):
        return [redact(item, depth + 1) for item in value[:MAX_ITEMS]]
    if isinstance(value, str):
        return _clean(value, MAX_STRING_LENGTH)
    if value is None or isinstance(value, bool | int | float):
        return value
    return _clean(str(value), MAX_STRING_LENGTH)
