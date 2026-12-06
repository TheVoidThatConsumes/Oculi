"""Server-side correlation + alerting for ocelli-server.

A lightweight rule engine over normalized events. When a rule matches, Ocelli
emits a *new* Suricata-shaped ``alert`` event with clear provenance
(``source="ocelli-correlation"``). This is genuine correlation -> generated
alerts, not pass-through.

Rule shape (JSON), loaded from a rules dir or inline:

    {"id": "SSH-BRUTE-001", "title": "...", "severity": "HIGH",
     "category": "network-privilege-escalation",
     "match": {"event_type": "syslog",
               "all": [{"field": "data.message", "contains": "Failed password"}]},
     "throttle_seconds": 300}

Two stateful rule types are also supported:

    {"id": "SSH-BRUTE-002", "type": "threshold",
     "match": {"event_type": "syslog", "all": [...]},
     "threshold": {"count": 5, "window_seconds": 300,
                   "group_by": "data.src_ip"}}

    {"id": "SCAN-THEN-EXPLOIT", "type": "sequence",
     "sequence": [
       {"event_type": "alert", "all": [{"field": "data.alert.signature",
                                        "contains": "SCAN"}]},
       {"event_type": "alert", "all": [{"field": "data.alert.signature",
                                        "contains": "EXPLOIT"}]}
     ],
     "window_seconds": 600, "group_by": "data.src_ip"}

Match conditions support operators: ``equals``, ``contains``, ``regex``,
``gte``, ``lte``, ``exists``, ``not``. ``field`` is a dot-path into the event.
Stateful windows use each event's own timestamp when it is RFC3339; otherwise
they fall back to the evaluation time.

Full Sigma is an optional extra; if a Sigma tool is present it can feed rules
in, but this engine does not *require* it.
"""
from __future__ import annotations

import json
import re
import time
from collections import deque
from datetime import datetime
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
        # Match Sigma's case-insensitive string semantics.  Suricata and Wyrm
        # signatures are frequently upper-case while local rules are not.
        return (str(cond["contains"]).lower() in str(val).lower()
                if val is not None else False)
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


def _match_block(m: dict, event: dict) -> bool:
    if not isinstance(m, dict):
        return False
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


def _rule_matches(rule: dict, event: dict) -> bool:
    return _match_block(rule.get("match", {}), event)


def _event_time(event: dict, fallback: float) -> float:
    ts = event.get("timestamp")
    if not ts:
        return fallback
    try:
        text = str(ts)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text).timestamp()
    except (ValueError, TypeError):
        return fallback


def _group_key(event: dict, group_by: str | None) -> str:
    if not group_by:
        return str(event.get("host", ""))
    value = _get_field(event, group_by)
    return "" if value is None else str(value)


class Correlator:
    MAX_STATE_GROUPS = 10_000

    def __init__(self, rules: list[dict] | None = None, sigma_dir: str | None = None):
        self.rules = list(rules or [])
        if sigma_dir:
            self.rules.extend(self._load_rules_dir(Path(sigma_dir)))
        self._last_fire: dict[str, float] = {}
        self._thresholds: dict[str, deque] = {}
        self._sequences: dict[str, dict] = {}

    @staticmethod
    def _load_rules_dir(d: Path) -> list[dict]:
        rules = []
        if not d.is_dir():
            return rules
        for p in sorted(d.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in (".json", ".yaml", ".yml"):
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

    @staticmethod
    def _rule_type(rule: dict) -> str:
        kind = str(rule.get("type", "")).lower()
        if kind in ("match", "threshold", "sequence"):
            return kind
        if rule.get("sequence"):
            return "sequence"
        if rule.get("threshold"):
            return "threshold"
        return "match"

    def _throttled(self, rule_id: str, group: str, now: float,
                   throttle: float) -> bool:
        if throttle <= 0:
            return False
        key = f"{rule_id}:{group}"
        if now - self._last_fire.get(key, 0.0) < throttle:
            return True
        self._last_fire[key] = now
        return False

    def _alert(self, rule: dict, event: dict,
               extra: dict | None = None) -> dict:
        rid = rule.get("id", "OCELLI-RULE")
        sev_label = rule.get("severity", "MEDIUM").upper()
        sev_num = SEVERITY_TO_NUM.get(sev_label, 3)
        d = event.get("data") or {}
        src_ip = d.get("src_ip")
        dst_ip = d.get("dest_ip")
        message = (
            (d.get("message"))
            or (d.get("alert", {}) or {}).get("signature")
            or (d.get("dns", {}) or {}).get("query")
            or event.get("event_type")
        )
        tags = [str(t) for t in (rule.get("tags") or [])][:40]
        try:
            confidence = max(0, min(100, int(rule.get("confidence", 70))))
        except (TypeError, ValueError):
            confidence = 70
        description = str(rule.get("description") or "")[:2000]
        references = [str(r)[:500] for r in (rule.get("references") or [])][:20]
        ocelli = {
            "rule_id": rid,
            "matched_on": event.get("event_type"),
            "matched_source": event.get("source"),
            "trigger_message": str(message)[:500],
            "tags": tags,
            "confidence": confidence,
            "description": description,
            "references": references,
        }
        if extra:
            ocelli.update(extra)
        metadata = {
            "signature_severity": [sev_label.capitalize()],
            "ocelli_rule": [rid],
            "confidence": [confidence],
        }
        tids = [t.split("attack.", 1)[1].upper() for t in tags
                if t.lower().startswith("attack.t")]
        if tids:
            metadata["mitre_technique_id"] = tids
            metadata["sigma_tags"] = tags
        if description:
            metadata["description"] = [description]
        # Suricata-style alert so the gossamer adapter renders it too.
        return {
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
                    "metadata": metadata,
                },
                "ocelli": ocelli,
            },
        }

    def _evaluate_threshold(self, rule: dict, event: dict,
                            now: float) -> list[dict]:
        if not _rule_matches(rule, event):
            return []
        th = rule.get("threshold") or {}
        try:
            window = max(1.0, float(th.get("window_seconds",
                                             rule.get("window_seconds", 300))))
            count = max(1, int(th.get("count", 5)))
        except (TypeError, ValueError):
            return []
        rid = rule.get("id", "OCELLI-RULE")
        group = _group_key(event, th.get("group_by") or rule.get("group_by"))
        key = f"{rid}:threshold:{group}"
        if key not in self._thresholds and len(self._thresholds) >= self.MAX_STATE_GROUPS:
            self._thresholds.clear()
        bucket = self._thresholds.setdefault(key, deque())
        etime = _event_time(event, now)
        bucket.append(etime)
        cutoff = etime - window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) < count:
            return []
        # Rate-limit before clearing the bucket: one alert per window burst.
        bucket.clear()
        throttle = float(rule.get("throttle_seconds", window))
        if self._throttled(rid, group, now, throttle):
            return []
        return [self._alert(rule, event, {
            "threshold": {
                "count": count,
                "window_seconds": window,
                "group": group,
            },
        })]

    def _evaluate_sequence(self, rule: dict, event: dict,
                           now: float) -> list[dict]:
        steps = rule.get("sequence") or []
        if not isinstance(steps, list) or not steps:
            return []
        try:
            window = max(1.0, float(rule.get("window_seconds", 300)))
        except (TypeError, ValueError):
            return []
        rid = rule.get("id", "OCELLI-RULE")
        group = _group_key(event, rule.get("group_by"))
        key = f"{rid}:sequence:{group}"
        etime = _event_time(event, now)
        state = self._sequences.get(key)
        if state and etime - state["last"] > window:
            state = None
        if state is None:
            if key not in self._sequences and len(self._sequences) >= self.MAX_STATE_GROUPS:
                self._sequences.clear()
            state = {"step": 0, "started": None, "last": etime}

        step = state["step"]
        if step < len(steps) and _match_block(steps[step], event):
            if step == 0:
                state["started"] = etime
            state["step"] = step + 1
            state["last"] = etime
            if state["step"] >= len(steps):
                self._sequences.pop(key, None)
                throttle = float(rule.get("throttle_seconds", window))
                if self._throttled(rid, group, now, throttle):
                    return []
                return [self._alert(rule, event, {
                    "sequence": {
                        "steps": len(steps),
                        "window_seconds": window,
                        "group": group,
                    },
                })]
            self._sequences[key] = state
            return []
        # A fresh first-step event restarts an incomplete sequence.
        if step > 0 and _match_block(steps[0], event):
            self._sequences[key] = {
                "step": 1, "started": etime, "last": etime,
            }
        return []

    def evaluate(self, event: dict, now: float | None = None) -> list[dict]:
        """Return generated alert events for any rules matching this event."""
        now = now if now is not None else time.time()
        kind = self._rule_type
        out = []
        for rule in self.rules:
            rtype = kind(rule)
            if rtype == "threshold":
                out.extend(self._evaluate_threshold(rule, event, now))
                continue
            if rtype == "sequence":
                out.extend(self._evaluate_sequence(rule, event, now))
                continue
            if not _rule_matches(rule, event):
                continue
            rid = rule.get("id", "OCELLI-RULE")
            throttle = float(rule.get("throttle_seconds", 0))
            group = _group_key(event, rule.get("group_by"))
            if self._throttled(rid, group, now, throttle):
                continue
            out.append(self._alert(rule, event))
        return out
