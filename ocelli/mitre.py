"""MITRE ATT&CK mapping for Ocelli alerts.

Alerts carry technique IDs when the detector provides them (Sigma ``tags``,
Suricata ``mitre_technique_id`` metadata). For detectors that only emit a
signature, a small, explicit heuristic map turns common signatures into
techniques; the UI labels those as inferred.

Add or override mappings with ``correlation.mitre_map`` in the server config::

    "mitre_map": [
      {"signature_contains": "mimikatz", "technique": "T1003"},
      {"signature_contains": "cobalt strike", "technique": "T1071.001"}
    ]
"""
from __future__ import annotations

from collections import Counter

# Enterprise tactics, in matrix order.
TACTICS = [
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

TECHNIQUES = {
    "T1595": ("Active Scanning", "TA0043"),
    "T1190": ("Exploit Public-Facing Application", "TA0001"),
    "T1566": ("Phishing", "TA0001"),
    "T1133": ("External Remote Services", "TA0001"),
    "T1059": ("Command and Scripting Interpreter", "TA0002"),
    "T1548": ("Abuse Elevation Control Mechanism", "TA0004"),
    "T1078": ("Valid Accounts", "TA0005"),
    "T1112": ("Modify Registry", "TA0005"),
    "T1110": ("Brute Force", "TA0006"),
    "T1087": ("Account Discovery", "TA0007"),
    "T1018": ("Remote System Discovery", "TA0007"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1021.004": ("SSH", "TA0008"),
    "T1041": ("Exfiltration Over C2 Channel", "TA0010"),
    "T1071.001": ("Web Protocols", "TA0011"),
    "T1071.004": ("DNS", "TA0011"),
    "T1105": ("Ingress Tool Transfer", "TA0011"),
    "T1486": ("Data Encrypted for Impact", "TA0040"),
}

TACTIC_BY_NAME = {
    "reconnaissance": "TA0043", "resource_development": "TA0042",
    "initial_access": "TA0001", "execution": "TA0002",
    "persistence": "TA0003", "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005", "credential_access": "TA0006",
    "discovery": "TA0007", "lateral_movement": "TA0008",
    "collection": "TA0009", "command_and_control": "TA0011",
    "exfiltration": "TA0010", "impact": "TA0040",
}

# Conservative signature heuristics for detectors that emit no ATT&CK metadata.
DEFAULT_RULES = [
    {"signature_contains": "scan", "technique": "T1046"},
    {"signature_contains": "brute", "technique": "T1110"},
    {"signature_contains": "failed password", "technique": "T1110"},
    {"signature_contains": "ssh", "technique": "T1021.004"},
    {"signature_contains": "file hosting service", "technique": "T1105"},
    {"signature_contains": "curl user-agent", "technique": "T1105"},
    {"signature_contains": "user-agent", "technique": "T1071.001"},
    {"signature_contains": "dns lookup", "technique": "T1071.004"},
]


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value]
    return [str(value)]


def _clean_technique(value: str) -> str | None:
    v = value.strip().upper()
    if not v.startswith("T"):
        return None
    if v not in TECHNIQUES and "." not in v:
        # allow unknown sub-technique IDs to roll up to their parent
        parent = v.split(".")[0]
        if parent in TECHNIQUES:
            return parent
    return v if v in TECHNIQUES else None


def techniques_for(alert: dict, extra_rules: list[dict] | None = None) -> set[str]:
    data = alert.get("data") or {}
    a = data.get("alert") or {}
    metadata = a.get("metadata") or {}
    found: set[str] = set()

    for key in ("mitre_technique_id", "mitre_technique", "technique_id"):
        for raw in _as_list(metadata.get(key)):
            # Values can be comma/space separated lists inside one string.
            for token in raw.replace(",", " ").split():
                tid = _clean_technique(token)
                if tid:
                    found.add(tid)

    sigma = data.get("sigma") or {}
    for tag in _as_list(sigma.get("tags")) + _as_list(metadata.get("sigma_tags")):
        t = str(tag).lower()
        if t.startswith("attack.t"):
            tid = _clean_technique(t.split("attack.", 1)[1])
            if tid:
                found.add(tid)

    signature = str(a.get("signature") or "").lower()
    category = str(a.get("category") or "").lower()
    for rule in list(extra_rules or []):
        needle = str(rule.get("signature_contains") or "").lower()
        if not needle:
            continue
        if needle in signature or needle in category:
            tid = _clean_technique(str(rule.get("technique") or ""))
            if tid:
                found.add(tid)
    if not found:
        for rule in DEFAULT_RULES:
            if rule["signature_contains"] in signature:
                tid = _clean_technique(rule["technique"])
                if tid:
                    found.add(tid)
    return found


def aggregate(alerts: list[dict], extra_rules: list[dict] | None = None) -> dict:
    counts: Counter = Counter()
    signatures: dict[str, Counter] = {}
    unmapped = 0

    for alert in alerts:
        data = alert.get("data") or {}
        signature = (data.get("alert") or {}).get("signature") or "alert"
        tids = techniques_for(alert, extra_rules)
        if not tids:
            unmapped += 1
            continue
        for tid in tids:
            counts[tid] += 1
            signatures.setdefault(tid, Counter())[signature] += 1

    tactic_counts: Counter = Counter()
    techniques = []
    for tid, count in counts.most_common():
        name, tactic = TECHNIQUES.get(tid, (tid, None))
        if tactic:
            tactic_counts[tactic] += count
        techniques.append({
            "id": tid, "name": name, "tactic": tactic,
            "tactic_name": dict(TACTICS).get(tactic, "Unmapped"),
            "count": count,
            "signatures": [{"signature": s, "count": n}
                           for s, n in signatures.get(tid, Counter()).most_common(5)],
        })

    matrix = []
    for tid, name in TACTICS:
        cells = [t for t in techniques if t["tactic"] == tid]
        matrix.append({
            "id": tid, "name": name, "count": tactic_counts.get(tid, 0),
            "techniques": cells,
        })

    return {
        "total_alerts": len(alerts),
        "mapped_alerts": len(alerts) - unmapped,
        "unmapped_alerts": unmapped,
        "techniques": techniques,
        "tactics": matrix,
    }
