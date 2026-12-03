"""Removes secrets and query strings from server logs."""

import logging
import re
import traceback

REDACTED = "[REDACTED]"
LOGGERS = ("uvicorn.access", "uvicorn.error", "pdfguard.errors", "pdfguard.maintenance")

_PATTERNS = (
    (re.compile(r"(?i)(\bauthorization\s*[:=]\s*)(?:bearer|basic)\s+[^\s,;\x22\x27]+"), rf"\1{REDACTED}"),
    (re.compile(r"(pdfguard_session=)[^;\s\"']+"), rf"\1{REDACTED}"),
    (re.compile(r"scrypt\$[A-Za-z0-9+/=$]+"), REDACTED),
    (
        re.compile(
            r"(?i)((?:password|passwd|secret|token|authorization|cookie|api_?key)[\w-]*[\"']?\s*[:=]\s*)"
            r"(\"[^\"]*\"|'[^']*'|(?!\[REDACTED\])[^\s,;&}]+)"
        ),
        rf"\1{REDACTED}",
    ),
)


def redact_text(text: str) -> str:
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # uvicorn's access formatter needs its 5 args intact; only the query string is dropped
        if record.name == "uvicorn.access" and isinstance(record.args, tuple) and len(record.args) == 5:
            args = list(record.args)
            path, separator, _ = str(args[2]).partition("?")
            args[2] = f"{path}?{REDACTED}" if separator else path
            record.args = tuple(args)
            return True

        message = record.getMessage()
        cleaned = redact_text(message)
        if cleaned != message:
            record.msg, record.args = cleaned, ()
        if record.exc_info:
            record.exc_text = redact_text("".join(traceback.format_exception(*record.exc_info)).rstrip())
            record.exc_info = None
        return True


def install_log_redaction() -> None:
    targets = [*logging.getLogger().handlers, *(logging.getLogger(name) for name in LOGGERS)]
    for target in targets:
        if not any(isinstance(existing, RedactingFilter) for existing in target.filters):
            target.addFilter(RedactingFilter())
