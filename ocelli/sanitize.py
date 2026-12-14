"""Sanitize untrusted event text before JSON/JSONB persistence.

PostgreSQL ``jsonb`` cannot contain a NUL code point, and lone surrogate
code points cannot be UTF-8 encoded.  Network sensors can legitimately produce
control bytes in malformed protocol fields, so the ingest boundary replaces
those bytes instead of dropping the whole event or crashing the request.
"""
from __future__ import annotations

import re
from typing import Any

# Keep tab, newline, and carriage return: they are ordinary in logs.  Replace
# the remaining C0 controls and DEL.  This preserves the event while avoiding
# Postgres JSONB failures and terminal/UI control characters.
_CONTROL = {code: "\uFFFD" for code in range(0x20)
            if code not in (0x09, 0x0A, 0x0D)}
_CONTROL[0x7F] = "\uFFFD"


def clean_text(value: str) -> str:
    if not value:
        return value
    try:
        value.encode("utf-8")
    except (UnicodeEncodeError, UnicodeError):
        value = value.encode("utf-8", "replace").decode("utf-8")
    return value.translate(_CONTROL)


def sanitize_json(value: Any, depth: int = 0) -> Any:
    """Return a JSON-safe copy of an event/config value.

    Only strings are changed.  Keys are cleaned as well, so a hostile producer
    cannot hide a NUL in a field name.
    """
    if depth > 32:
        return "\uFFFD"
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {
            (clean_text(key) if isinstance(key, str) else key):
            sanitize_json(item, depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_json(item, depth + 1) for item in value]
    return value


def sanitize_event(event: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(event, dict):
        return event
    return _redact_json(sanitize_json(event))


# Conservative secret patterns.  These only redact credential-shaped values;
# the producer is still responsible for not putting secrets in event fields.
_SECRET_PATTERNS = (
    (re.compile(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)"
        r"\b\s*[=:]\s*([^\s&;,]+)"), r"\1=[REDACTED]"),
    (re.compile(
        r"(?i)\b(authorization)\b\s*[:=]\s*(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"),
     r"\1 \2 [REDACTED]"),
    (re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(
        r"(?i)([?&](?:password|passwd|token|api[_-]?key|secret)=)[^&\s]+"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED]@"),
)


def redact_secrets(value: str) -> str:
    """Replace credential-shaped substrings with an explicit marker."""
    if not value:
        return value
    for pattern, replacement in _SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def _redact_json(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        return value
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {key: _redact_json(item, depth + 1)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_json(item, depth + 1) for item in value]
    return value
