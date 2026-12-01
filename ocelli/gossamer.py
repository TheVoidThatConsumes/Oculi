"""Integration with gossamer-suite.

Ocelli treats gossamer as its supply-chain findings source and Gossamer Web
as its viewer. Three integration points:

1. ``suricata_alert_to_finding`` — adapts a Suricata alert (eve.json) into a
   gossamer finding-envelope object so network threats render in Gossamer Web
   alongside supply-chain findings.
2. ``audit_report_to_events`` — converts ``gossamer audit --json`` findings
   into Ocelli ``finding`` events for the agent's gossamer collector.
3. ``events_to_aggregate_report`` — reconstructs a gossamer aggregate-report
   shape from stored Ocelli finding events, so ``web/dashboard.html`` can
   render them directly.

The finding shape, severity vocabulary, and ``category`` slugs are owned by
gossamer-suite (schema/finding-envelope.schema.json + schema/categories.json).
Ocelli conforms rather than redefining them.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

# Ocelli's finding id prefix, registered in gossamer's registry.py + Web's
# ID_PREFIX_MAP so Gossamer Web attributes Ocelli findings correctly.
OCELLI_ID_PREFIX = "OC"

# Suricata signature_severity / numeric severity -> gossamer severity.
SEVERITY_BY_LABEL = {
    "Critical": "CRITICAL",
    "Major": "HIGH",
    "Minor": "MEDIUM",
}
SEVERITY_BY_INT = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}

# Suricata signature categories -> gossamer category slugs. These slugs are
# added to gossamer-suite's schema/categories.json (used_by: ["ocelli"]).
NETWORK_CATEGORIES = {
    "Attempted Information Leak": "network-exfiltration",
    "Attempted User Privilege Gain": "network-privilege-escalation",
    "Detection of a Network Scan": "network-scan",
    "A Network Trojan was detected": "malware-traffic",
    "Potential Corporate Privacy Violation": "network-exfiltration",
}
DEFAULT_NETWORK_CATEGORY = "network-threat"


def _severity(alert: dict) -> str:
    meta = alert.get("metadata", {}) or {}
    labels = meta.get("signature_severity") or []
    if labels:
        return SEVERITY_BY_LABEL.get(labels[0], "HIGH")
    return SEVERITY_BY_INT.get(alert.get("severity"), "HIGH")


def _sig_id_num(raw) -> int:
    """Coerce signature_id to an int for a gossamer-valid ``OC-NET-<digits>`` id.

    Suricata uses numeric signature ids, but Ocelli's correlation rules use
    string ids; derive a stable number so the finding id always matches
    gossamer's ``^[A-Z]{2,3}-[A-Z0-9]+-[0-9]{3,}$`` pattern. (The rule name is
    preserved in the finding title.)
    """
    import zlib
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    if isinstance(raw, str) and raw:
        return zlib.crc32(raw.encode()) % 100000
    return 0


def suricata_alert_to_finding(alert_event: dict) -> dict:
    """Adapt a Suricata ``event_type: alert`` object into a gossamer finding."""
    a = alert_event.get("alert", {})
    sig_id = _sig_id_num(a.get("signature_id", 0))
    category = NETWORK_CATEGORIES.get(a.get("category", ""), DEFAULT_NETWORK_CATEGORY)
    src = f"{alert_event.get('src_ip', '?')}:{alert_event.get('src_port', '?')}"
    dst = f"{alert_event.get('dest_ip', '?')}:{alert_event.get('dest_port', '?')}"
    return {
        "id": f"{OCELLI_ID_PREFIX}-NET-{sig_id:03d}",
        "severity": _severity(a),
        "category": category,
        "title": a.get("signature", "Suricata alert"),
        "description": a.get("category", ""),
        "location": f"{src} -> {dst}",
        "evidence": f"proto={alert_event.get('proto')} signature_id={a.get('signature_id')}",
        "non_scored": False,
    }


def audit_report_to_events(report: dict, host: str) -> list[dict]:
    """Convert a ``gossamer audit --json`` report into Ocelli finding events."""
    events = []
    for finding in report.get("findings", []):
        events.append(
            {
                "event_type": "finding",
                "timestamp": report.get("timestamp"),
                "source": "gossamer",
                "host": host,
                "id": finding.get("id"),
                "data": finding,
            }
        )
    return events


def events_to_aggregate_report(
    findings: list[dict],
    host: str = "ocelli",
    tools_run: list[str] | None = None,
) -> dict:
    """Reconstruct a gossamer aggregate-report shape from Ocelli findings.

    Emits the same shape as ``gossamer audit --json`` (schema/aggregate-report.
    schema.json) so Gossamer Web's dashboard.html can render Ocelli's stored
    findings without knowing Ocelli's event envelope.
    """
    summary = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    summary["total"] = len(findings)
    summary["non_scored_count"] = 0
    for f in findings:
        sev = f.get("severity")
        if sev in summary:
            summary[sev] += 1
        if f.get("non_scored") is True:
            summary["non_scored_count"] += 1

    return {
        "schema_version": "1.0",
        "suite": "gossamer",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repo": f"ocelli://{host}",
        "tools_run": tools_run or ["ocelli"],
        "tools_missing": [],
        "errors": [],
        "findings": findings,
        "summary": summary,
    }
