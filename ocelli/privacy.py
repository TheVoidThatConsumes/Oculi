"""Metadata redaction rules for aging stored events.

Display masking (Web UI) lives in the frontend; this module rewrites stored
payloads for the metadata-retention job. Identity/index fields are preserved so
deduplication and tenancy keep working after redaction.
"""
from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

# These are never rewritten by the redaction job.
IDENTITY_KEYS = frozenset({
    "id", "event_id", "tenant", "ts", "timestamp", "event_type", "source",
    "host", "sensor_id", "schema_version",
})

_MULTI_LABEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "co.in", "co.za", "com.br", "com.cn", "com.mx",
}


def mask_domain(value: str) -> str:
    host = str(value or "").strip().rstrip(".")
    if not host:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    keep = 3 if ".".join(parts[-2:]) in _MULTI_LABEL else 2
    return ".".join(parts[-keep:])


def mask_url(value: str) -> str:
    text = str(value or "")
    try:
        parts = urlsplit(text)
    except ValueError:
        return text.split("?")[0]
    if parts.scheme and parts.hostname:
        return f"{parts.scheme}://{parts.hostname}"
    return text.split("?")[0]


def mask_ip(value: str) -> str:
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return str(value)
    if addr.version == 4:
        octets = str(addr).split(".")
        return ".".join(octets[:3] + ["x"])
    return str(addr.exploded.rsplit(":", 4)[0]) + ":xxxx"


def mask_mac(value: str) -> str:
    parts = str(value or "").split(":")
    if len(parts) != 6:
        return str(value)
    return ":".join(parts[:3]) + ":xx:xx:xx"


def mask_path(value: str) -> str:
    text = str(value or "")
    base = [p for p in text.split("/") if p]
    return ("…/" + base[-1]) if base else text


def mask_user(value: str) -> str:
    text = str(value or "")
    return (text[:1] + "…") if text else text


def mask_hash(value: str) -> str:
    text = str(value or "")
    return text[:12] + "…" if len(text) > 12 else text


def redact_value(key: str, value: str, parent: str = "") -> str:
    low = key.lower()
    if low == "message":
        return "[REDACTED]"
    if low in {"url", "http_url"}:
        return mask_url(value)
    if low in {"sni", "tls_sni", "dns_query", "rrname"} or (
            low == "query" and parent == "dns"):
        return mask_domain(value)
    if low in {"user", "username"}:
        return mask_user(value)
    if low == "mac" or low.endswith("_mac") or low.endswith("bssid"):
        return mask_mac(value)
    if low in {"ssid", "device_ssid"}:
        return "[REDACTED SSID]"
    if low in {"path", "file_path"}:
        return mask_path(value)
    if low in {"src_ip", "dest_ip", "dst_ip", "peer_ip", "remote_gateway"}:
        return mask_ip(value)
    if low in {"hash", "file_hash"}:
        return mask_hash(value)
    return value


def redact_event_payload(event: Any, depth: int = 0,
                        parent: str = "") -> tuple[Any, Counter]:
    """Return a redacted copy of an event payload and the field counts."""
    fields: Counter = Counter()
    if depth > 32:
        return event, fields
    if isinstance(event, list):
        out = []
        for item in event:
            clean, counts = redact_event_payload(item, depth + 1, parent)
            out.append(clean)
            fields.update(counts)
        return out, fields
    if not isinstance(event, dict):
        return event, fields
    out: dict[str, Any] = {}
    for key, value in event.items():
        if key in IDENTITY_KEYS:
            out[key] = value
        elif isinstance(value, (dict, list)):
            clean, counts = redact_event_payload(
                value, depth + 1, str(key).lower())
            out[key] = clean
            fields.update(counts)
        elif isinstance(value, str):
            clean = redact_value(str(key), value, parent)
            out[key] = clean
            if clean != value:
                fields[str(key).lower()] += 1
        else:
            out[key] = value
    return out, fields
