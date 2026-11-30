"""Event schema loading and validation for Ocelli.

Mirrors gossamer-suite's validate.py: loads JSON schemas at runtime from
site-packages/schema/ (or the source tree), and enforces RFC3339 timestamps
via rfc3339-validator so ``format: date-time`` is not silently vacuously
satisfied.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
from rfc3339_validator import validate_rfc3339

SCHEMA_DIR = Path(__file__).parent.parent / "schema"
EVENT_SCHEMA = SCHEMA_DIR / "event.schema.json"


class ValidationError(ValueError):
    """Raised when an event fails schema validation."""


def _load_schema(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"schema not found: {path}")
    with path.open() as f:
        return json.load(f)


def _validator():
    return jsonschema.validators.validator_for(_load_schema(EVENT_SCHEMA))


def validate_event(event: dict[str, Any]) -> None:
    """Validate a normalized event against the Ocelli event envelope.

    Enforces RFC3339 ``date-time`` format on the ``timestamp`` field so the
    ``format: date-time`` assertion in the schema is not vacuously satisfied.
    """
    if not isinstance(event, dict):
        raise ValidationError("event must be a JSON object")

    ts = event.get("timestamp")
    if ts is not None and not validate_rfc3339(ts):
        raise ValidationError(f"timestamp is not valid RFC3339: {ts!r}")

    schema = _load_schema(EVENT_SCHEMA)
    try:
        jsonschema.validate(event, schema)
    except jsonschema.ValidationError as exc:
        raise ValidationError(str(exc)) from exc
