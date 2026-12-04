"""Event schema loading and validation for Ocelli.

Mirrors gossamer-suite's validate.py: loads JSON schemas at runtime from
site-packages/schema/ (or the source tree), and enforces RFC3339 timestamps
locally so ``format: date-time`` is not silently vacuously satisfied.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import jsonschema

SCHEMA_DIR = Path(__file__).parent.parent / "schema"
EVENT_SCHEMA = SCHEMA_DIR / "event.schema.json"


class ValidationError(ValueError):
    """Raised when an event fails schema validation."""


_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:[Zz]|[+-]\d{2}:\d{2})$"
)


def _validate_rfc3339(value: str) -> bool:
    """Validate RFC3339 date-time without an extra dependency."""
    if not isinstance(value, str) or not _RFC3339_RE.match(value):
        return False
    normalized = value.replace("t", "T").replace("z", "Z")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


_validator_cache = None


def _load_schema(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"schema not found: {path}")
    with path.open() as f:
        return json.load(f)


def _validator():
    """Return a cached validator.

    Loading + compiling the schema for every event is the difference between
    a real ingest rate and ~5 events/sec on a live Suricata feed.
    """
    global _validator_cache
    if _validator_cache is None:
        schema = _load_schema(EVENT_SCHEMA)
        cls = jsonschema.validators.validator_for(schema)
        cls.check_schema(schema)
        _validator_cache = cls(schema)
    return _validator_cache


def validate_event(event: dict[str, Any]) -> None:
    """Validate a normalized event against the Ocelli event envelope.

    Enforces RFC3339 ``date-time`` format on the ``timestamp`` field so the
    ``format: date-time`` assertion in the schema is not vacuously satisfied.
    """
    if not isinstance(event, dict):
        raise ValidationError("event must be a JSON object")

    ts = event.get("timestamp")
    if ts is not None and not _validate_rfc3339(ts):
        raise ValidationError(f"timestamp is not valid RFC3339: {ts!r}")

    try:
        _validator().validate(event)
    except jsonschema.ValidationError as exc:
        raise ValidationError(str(exc)) from exc
