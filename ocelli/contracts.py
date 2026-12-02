"""Per-source event contracts for known Ocelli producers.

The envelope schema (``schema/event.schema.json``) is deliberately
source-agnostic: it validates the transport envelope for any collector.  This
module adds the small, explicit shape checks that the UI, correlation, and
dedupe path rely on for known producers.  Unknown sources are still accepted;
only the envelope is enforced for them.

Keep these checks conservative.  A contract is a compatibility promise, not a
place to reject a producer for adding new fields.
"""
from __future__ import annotations

from typing import Any

from .schema import ValidationError, validate_event

# Legacy ``wyrm`` is the pre-1.0 IDS source name.  It is accepted alongside
# ``wyrm-ids`` during the migration window.
WYRM_IDS_SOURCES = {"wyrm", "wyrm-ids"}
WYRM_SOURCES = WYRM_IDS_SOURCES | {"wyrm-vpn", "wyrm-honeypot", "wyrm-health"}


def _require_dict(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    return value


def _require_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{label} must be a non-empty string")
    return value


def validate_event_contract(event: dict[str, Any]) -> None:
    """Validate the envelope plus known source contracts.

    Raises ``ValidationError`` so the ingest path can reject a malformed event
    and retain its normal reject/audit behaviour.
    """
    validate_event(event)
    source = event.get("source")
    if source not in WYRM_SOURCES:
        return

    # Stable id is required for retry/idempotency.  Wyrm already generates one;
    # making it explicit prevents a producer from accidentally relying on
    # at-least-once duplicates.
    _require_string(event.get("id"), "id")

    data = _require_dict(event.get("data"), "data")
    if source in WYRM_IDS_SOURCES:
        if event.get("event_type") != "alert":
            raise ValidationError("wyrm IDS events must have event_type='alert'")
        alert = _require_dict(data.get("alert"), "data.alert")
        _require_string(alert.get("signature"), "data.alert.signature")
        _require_string(alert.get("category"), "data.alert.category")
        if not isinstance(alert.get("severity"), int):
            raise ValidationError("data.alert.severity must be an integer")
        wifi = data.get("wifi")
        if wifi is not None:
            _require_dict(wifi, "data.wifi")
    elif source == "wyrm-vpn":
        if event.get("event_type") != "alert":
            raise ValidationError("wyrm VPN events must have event_type='alert'")
        vpn = _require_dict(data.get("vpn"), "data.vpn")
        _require_string(vpn.get("event"), "data.vpn.event")
        alert = _require_dict(data.get("alert"), "data.alert")
        _require_string(alert.get("signature"), "data.alert.signature")
        if not isinstance(alert.get("severity"), int):
            raise ValidationError("data.alert.severity must be an integer")
    elif source == "wyrm-health":
        if event.get("event_type") != "health":
            raise ValidationError("wyrm health events must have event_type='health'")
        _require_string(data.get("status"), "data.status")
