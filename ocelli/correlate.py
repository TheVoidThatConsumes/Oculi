"""Server-side correlation + alerting for ocelli-server.

A lightweight rule engine over normalized events. When a rule matches, Ocelli
emits a *new* ``alert`` event (Suricata-shaped, so it also flows through the
gossamer ``suricata_alert_to_finding`` adapter) with clear provenance
(``source="ocelli-correlation"``). This is genuine correlation -> generated
alerts, not pass-through.

Rule shape (JSON), loaded from a rules dir or inline:

    {"id": "SSH-BRUTE-001", "title": "...", "severity": "HIGH",
     "category": "network-privilege-escalation",
     "match": {"event_type": "syslog",
               "all": [{"field": "data.message", "contains": "Failed password"}]},
     "throttle_seconds": 300}

Match conditions support operators: ``equals``, ``contains``, ``regex``,
``gte``, ``lte``, ``exists``, ``not``. ``field`` is a dot-path into the event.

Full Sigma is an optional extra; if a Sigma tool is present it can feed rules
in, but this engine does not *require* it.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

SEVERITY_TO_NUM = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def _get_field(obj: dict, path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _match_cond(cond: dict, event: dict) -> bool:
    field = cond.get("field", "")
    val = _get_field(event, field)
    neg = cond.get("not", False)
    result = _eval(cond, val)
    return (not result) if neg else result


def _eval(cond: dict, val: Any) -> bool:
    if "exists" in cond:
        return (val is not None) == bool(cond["exists"])
    if "equals" in cond:
        return val == cond["equals"]
    if "contains" in cond:
        return cond["contains"] in str(val) if val is not None else False
    if "regex" in cond:
        try:
            return re.search(cond["regex"], str(val)) is not None if val is not None else False
        except re.error:
            return False
    if "gte" in cond:
        try:
            return val is not None and float(val) >= float(cond["gte"])
        except (TypeError, ValueError):
            return False
    if "lte" in cond:
        try:
            return val is not None and float(val) <= float(cond["lte"])
        except (TypeError, ValueError):
            return False
    return False


def _rule_matches(rule: dict, event: dict) -> bool:
    m = rule.get("match", {})
    et = m.get("event_type")
    if et and event.get("event_type") != et:
        return False
    src = m.get("source")
    if src and event.get("source") != src:
        return False
    all_conds = m.get("all", [])
    any_conds = m.get("any", [])
    if all_conds and not all(_match_cond(c, event) for c in all_conds):
        return False
    if any_conds and not any(_match_cond(c, event) for c in any_conds):
        return False
    return bool(all_conds or any_conds or et or src)


class Correlator:
    def __init__(self, rules: list[dict] | None = None, sigma_dir: str | None = None):
        self.rules = list(rules or [])
        if sigma_dir:
            self.rules.extend(self._load_rules_dir(Path(sigma_dir)))
        self._last_fire: dict[str, float] = {}

    @staticmethod
    def _load_rules_dir(d: Path) -> list[dict]:
        rules = []
        if not d.is_dir():
            return rules
        for p in sorted(d.iterdir()):
            if p.suffix.lower() not in (".json", ".yaml", ".yml"):
                continue
            try:
                txt = p.read_text()
                if p.suffix.lower() == ".json":
                    obj = json.loads(txt)
                else:
                    # graceful: no hard YAML/Sigma dep; JSON-compatible subset only
                    continue
                if isinstance(obj, list):
                    rules.extend(obj)
                else:
                    rules.append(obj)
            except (json.JSONDecodeError, OSError):
                continue
        return rules

    @classmethod
    def from_dir(cls, rules_dir: str | None, sigma_dir: str | None = None) -> "Correlator":
        c = cls(sigma_dir=sigma_dir)
        if rules_dir:
            c.rules.extend(cls._load_rules_dir(Path(rules_dir)))
        return c

    def evaluate(self, event: dict, now: float | None = None) -> list[dict]:
        """Return generated alert events for any rules matching this event."""
        now = now if now is not None else time.time()
        out = []
        for rule in self.rules:
            if not _rule_matches(rule, event):
                continue
            rid = rule.get("id", "OCELLI-RULE")
            throttle = float(rule.get("throttle_seconds", 0))
            key = rid + ":" + str(event.get("host", ""))
            if throttle and (now - self._last_fire.get(key, 0.0)) < throttle:
                continue
            self._last_fire[key] = now

            sev_label = rule.get("severity", "MEDIUM").upper()
            sev_num = SEVERITY_TO_NUM.get(sev_label, 3)
            src_ip = (event.get("data") or {}).get("src_ip")
            dst_ip = (event.get("data") or {}).get("dest_ip")
            d = event.get("data") or {}
            message = (
                (d.get("message"))
                or (d.get("alert", {}) or {}).get("signature")
                or (d.get("dns", {}) or {}).get("query")
                or event.get("event_type")
            )
            # Suricata-style alert so the gossamer adapter renders it too.
            alert_event = {
                "event_type": "alert",
                "timestamp": event.get("timestamp"),
                "source": "ocelli-correlation",
                "host": event.get("host", "unknown"),
                "data": {
                    "src_ip": src_ip,
                    "dest_ip": dst_ip,
                    "proto": d.get("proto"),
                    "src_port": d.get("src_port"),
                    "dest_port": d.get("dest_port"),
                    "alert": {
                        "signature_id": rid,
                        "signature": rule.get("title", rid),
                        "category": rule.get("category", "network-threat"),
                        "severity": sev_num,
                        "metadata": {
                            "signature_severity": [sev_label.capitalize()],
                            "ocelli_rule": [rid],
                        },
                    },
                    "ocelli": {
                        "rule_id": rid,
                        "matched_on": event.get("event_type"),
                        "matched_source": event.get("source"),
                        "trigger_message": str(message)[:500],
                    },
                },
            }
            out.append(alert_event)
        return out
