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
WYRM_NIDS_SOURCES = {"wyrm-nids", "wyrm-nsm"}
WYRM_SOURCES = WYRM_IDS_SOURCES | WYRM_NIDS_SOURCES | {
    "wyrm-vpn", "wyrm-honeypot", "wyrm-health", "wyrm-rf",
    "wyrm-devices",
}
NIDS_EVENT_TYPES = {"alert", "flow", "dns", "tls", "http"}

# Registered producer source names.  Non-strict ingest still accepts an
# unknown collector with envelope-only validation; strict mode does not.
KNOWN_SOURCES = frozenset({
    "suricata", "zeek", "rsyslog", "journald", "auditd", "nft", "fim",
    "sca", "inventory", "malware", "gossamer", "sigma", "ocelli-agent",
}) | frozenset(WYRM_SOURCES)


def _require_dict(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    return value


def _require_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{label} must be a non-empty string")
    return value


def _require_int(value: Any, label: str, minimum: int = 0,
                 maximum: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValidationError(f"{label} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        raise ValidationError(f"{label} is out of range")
    return value


_HONEYPOT_SECRET_KEYS = {
    "payload", "password", "passwd", "credential", "credentials",
    "private_key", "secret", "auth_token", "cookie", "session_key",
}


def _reject_honeypot_secrets(obj: dict, label: str) -> None:
    for key in obj:
        if str(key).lower() in _HONEYPOT_SECRET_KEYS:
            raise ValidationError(
                f"{label} must not contain captured secret field {key!r}"
            )


_RF_FORBIDDEN_KEYS = {
    "mac", "bssid", "ssid", "payload", "password", "passwd",
    "credential", "credentials", "private_key", "secret",
    "auth_token", "cookie", "session_key",
}


def _reject_rf_identifiers(obj: dict, label: str) -> None:
    for key in obj:
        if str(key).lower() in _RF_FORBIDDEN_KEYS:
            raise ValidationError(
                f"{label} must not contain identity or payload field {key!r}"
            )


def validate_producer_identity(
        event: dict[str, Any],
        known_sources: frozenset[str] = KNOWN_SOURCES,
        *, check_registry: bool = True) -> None:
    """Strict producer contract used when ingest.strict_contracts is on.

    Requires a stable ``id``, a declared ``schema_version``, and a registered
    ``source`` so dedupe and suppression cannot silently degrade.
    """
    _require_string(event.get("id"), "id")
    version = event.get("schema_version")
    if version is None:
        raise ValidationError("schema_version is required")
    if version != 1:
        raise ValidationError(f"unsupported schema_version: {version!r}")
    source = _require_string(event.get("source"), "source")
    if check_registry and source not in known_sources:
        raise ValidationError(f"unregistered source: {source!r}")


def validate_event_contract(event: dict[str, Any]) -> None:
    """Validate the envelope plus known source contracts.

    Raises ``ValidationError`` so the ingest path can reject a malformed event
    and retain its normal reject/audit behaviour.
    """
    validate_event(event)
    source = event.get("source")
    if source not in WYRM_SOURCES:
        return

    # Stable id is required for retry/idempotency.  Wyrmwood (formerly Wyrm)
    # already generates one;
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
    elif source in WYRM_NIDS_SOURCES:
        event_type = event.get("event_type")
        if event_type not in NIDS_EVENT_TYPES:
            raise ValidationError(
                "wyrm NIDS/NSM events must have event_type in "
                "alert, flow, dns, tls, or http")
        nids = _require_dict(data.get("nids"), "data.nids")
        _require_string(nids.get("engine"), "data.nids.engine")
        _require_string(nids.get("eve_event_type"),
                        "data.nids.eve_event_type")
        if nids.get("eve_event_type") != event_type:
            raise ValidationError(
                "data.nids.eve_event_type must match event_type")
        if event_type == "alert":
            alert = _require_dict(data.get("alert"), "data.alert")
            _require_string(alert.get("signature"),
                            "data.alert.signature")
            _require_string(alert.get("category"),
                            "data.alert.category")
            _require_int(alert.get("severity"), "data.alert.severity", 1, 5)
        else:
            _require_dict(data.get("flow"), "data.flow")
    elif source == "wyrm-vpn":
        if event.get("event_type") != "alert":
            raise ValidationError("wyrm VPN events must have event_type='alert'")
        vpn = _require_dict(data.get("vpn"), "data.vpn")
        _require_string(vpn.get("event"), "data.vpn.event")
        alert = _require_dict(data.get("alert"), "data.alert")
        _require_string(alert.get("signature"), "data.alert.signature")
        if not isinstance(alert.get("severity"), int):
            raise ValidationError("data.alert.severity must be an integer")
    elif source == "wyrm-honeypot":
        if event.get("event_type") != "alert":
            raise ValidationError("wyrm honeypot events must have event_type='alert'")
        alert = _require_dict(data.get("alert"), "data.alert")
        _require_string(alert.get("signature"), "data.alert.signature")
        if alert.get("category") != "honeypot":
            raise ValidationError("data.alert.category must be 'honeypot'")
        _require_int(alert.get("severity"), "data.alert.severity", 1, 5)
        hp = _require_dict(data.get("honeypot"), "data.honeypot")
        _reject_honeypot_secrets(data, "data")
        _reject_honeypot_secrets(hp, "data.honeypot")
        for field in ("listener", "service", "peer_ip", "connection_id"):
            _require_string(hp.get(field), f"data.honeypot.{field}")
        _require_int(hp.get("port"), "data.honeypot.port", 1, 65535)
        _require_int(hp.get("peer_port"), "data.honeypot.peer_port", 1, 65535)
        _require_int(hp.get("duration_ms"), "data.honeypot.duration_ms")
        _require_int(hp.get("bytes_in"), "data.honeypot.bytes_in")
        _require_int(hp.get("bytes_out"), "data.honeypot.bytes_out")
        if hp.get("protocol") not in ("tcp", "udp"):
            raise ValidationError("data.honeypot.protocol must be tcp or udp")
        if hp.get("outcome") not in (
            "connected", "auth_attempt", "payload_rejected", "timeout",
            "closed", "rate_limited",
        ):
            raise ValidationError("data.honeypot.outcome is not recognized")
        if hp.get("reason") is not None:
            _require_string(hp.get("reason"), "data.honeypot.reason")
        if hp.get("throttled_count") is not None:
            _require_int(hp.get("throttled_count"),
                         "data.honeypot.throttled_count")
    elif source == "wyrm-devices":
        if event.get("event_type") != "inventory":
            raise ValidationError("wyrm device events must have event_type='inventory'")
        device = _require_dict(data.get("device"), "data.device")
        mac = _require_string(device.get("mac"), "data.device.mac").lower()
        if len(mac) != 17 or mac.count(":") != 5:
            raise ValidationError("data.device.mac must be a MAC address")
        if device.get("kind") not in ("ap", "device"):
            raise ValidationError("data.device.kind must be ap or device")
        for field in ("ssids", "channels"):
            values = device.get(field, [])
            if not isinstance(values, list):
                raise ValidationError(f"data.device.{field} must be a list")
        for channel in device.get("channels", []):
            _require_int(channel, "data.device.channels", 1, 233)
        counters = device.get("counters", {})
        if not isinstance(counters, dict):
            raise ValidationError("data.device.counters must be an object")
        for value in counters.values():
            _require_int(value, "data.device.counters")
        if device.get("pmf") is not None and not isinstance(device.get("pmf"), bool):
            raise ValidationError("data.device.pmf must be a boolean or null")
        if device.get("stable") is not None and not isinstance(device.get("stable"), bool):
            raise ValidationError("data.device.stable must be a boolean")
        if device.get("signal_mean_dbm") is not None:
            _require_int(device.get("signal_mean_dbm"),
                         "data.device.signal_mean_dbm", -120, 0)
        for field in ("vendor", "first_seen", "last_seen",
                      "beacon_fingerprint", "rsn_digest"):
            if device.get(field) is not None:
                _require_string(device.get(field), f"data.device.{field}")
    elif source == "wyrm-health":
        if event.get("event_type") != "health":
            raise ValidationError("wyrm health events must have event_type='health'")
        _require_string(data.get("status"), "data.status")
    elif source == "wyrm-rf":
        if event.get("event_type") != "alert":
            raise ValidationError("wyrm RF events must have event_type='alert'")
        alert = _require_dict(data.get("alert"), "data.alert")
        _require_string(alert.get("signature"), "data.alert.signature")
        if alert.get("category") != "rf":
            raise ValidationError("data.alert.category must be 'rf'")
        _require_int(alert.get("severity"), "data.alert.severity", 1, 5)
        rf = _require_dict(data.get("rf"), "data.rf")
        _reject_rf_identifiers(data, "data")
        _reject_rf_identifiers(rf, "data.rf")
        _require_string(rf.get("event"), "data.rf.event")
        if rf.get("event") not in {
            "channel_congestion", "noise_anomaly",
            "frame_visibility_drop", "jamming_suspected",
        }:
            raise ValidationError("data.rf.event is not recognized")
        for field in ("interface", "band", "window_start"):
            _require_string(rf.get(field), f"data.rf.{field}")
        _require_int(rf.get("channel"), "data.rf.channel", 1, 233)
        _require_int(rf.get("window_seconds"),
                     "data.rf.window_seconds", 1, 3600)
        _require_int(rf.get("frame_count"), "data.rf.frame_count")
        _require_int(rf.get("baseline_frame_count"),
                     "data.rf.baseline_frame_count")
        _require_int(rf.get("drop_pct"), "data.rf.drop_pct", 0, 100)
        for field in ("signal_dbm", "noise_dbm"):
            if rf.get(field) is not None:
                _require_int(rf.get(field), f"data.rf.{field}", -120, 0)
        if rf.get("reason") is not None:
            _require_string(rf.get("reason"), "data.rf.reason")
