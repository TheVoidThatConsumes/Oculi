"""Sigma detection engine for ocelli-server.

Loads Sigma rules (YAML via PyYAML, or JSON) and evaluates them against
normalized events on ingest, emitting ``alert`` events (Suricata-shaped so the
rest of the pipeline treats them like any other alert).

Supported subset: ``detection.selection`` maps with field modifiers
``contains|startswith|endswith|re|all``, and ``condition`` of the forms
``selection``, ``a and b``, ``a and not b``, ``any of prefix*``,
``all of prefix*``. Unknown constructs skip the rule (graceful).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

try:
    import yaml
except ImportError:  # sigma disabled if PyYAML absent
    yaml = None

LEVEL_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
             "low": "LOW", "informational": "INFO", "info": "INFO"}
SEV_NUM = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def _load_file(p: Path):
    txt = p.read_text()
    if p.suffix.lower() in (".yml", ".yaml"):
        return yaml.safe_load(txt) if yaml else None
    return json.loads(txt)


def load_rules(d: str | Path) -> list[dict]:
    d = Path(d)
    rules = []
    if not d.is_dir():
        return rules
    for p in sorted(d.iterdir()):
        if p.suffix.lower() not in (".yml", ".yaml", ".json"):
            continue
        try:
            obj = _load_file(p)
        except Exception:
            continue
        for r in (obj if isinstance(obj, list) else [obj]):
            if isinstance(r, dict) and isinstance(r.get("detection"), dict) and r.get("detection", {}).get("condition"):
                rules.append(r)
    return rules


def flatten(event: dict) -> dict:
    out = {}

    def add(k, v):
        if v is None:
            return
        out[k.lower()] = v
        out[k.split(".")[-1].lower()] = v

    for k, v in event.items():
        if k == "data" and isinstance(v, dict):
            for kk, vv in v.items():
                if isinstance(vv, dict):
                    for k3, v3 in vv.items():
                        add("data.%s.%s" % (kk, k3), v3)
                add("data.%s" % kk, vv)
            continue
        add(k, v)
    return out


def _val_match(value, actual, mods) -> bool:
    if actual is None:
        return False
    a, v = str(actual), str(value)
    if "contains" in mods:
        return v.lower() in a.lower()
    if "startswith" in mods:
        return a.lower().startswith(v.lower())
    if "endswith" in mods:
        return a.lower().endswith(v.lower())
    if "re" in mods:
        try:
            return re.search(v, a) is not None
        except re.error:
            return False
    return a.lower() == v.lower()


def _match_selection(sel: dict, flat: dict) -> bool:
    if not isinstance(sel, dict):
        return False
    for key, cond in sel.items():
        field, *mods = key.split("|")
        vals = cond if isinstance(cond, list) else [cond]
        actual = flat.get(field.lower())
        if "all" in mods:
            if not all(_val_match(v, actual, mods) for v in vals):
                return False
        else:
            if not any(_val_match(v, actual, mods) for v in vals):
                return False
    return True


def evaluate(rule: dict, event: dict) -> bool:
    det = rule.get("detection", {})
    cond = str(det.get("condition", "")).strip()
    flat = flatten(event)

    def sel(name):
        s = det.get(name)
        if isinstance(s, list):
            return any(_match_selection(x, flat) for x in s if isinstance(x, dict))
        if isinstance(s, dict):
            return _match_selection(s, flat)
        return None

    if not cond:
        for k in det:
            if k != "condition":
                return bool(sel(k))
        return False
    low = cond.lower()
    if low.startswith("any of "):
        pat = cond[7:].strip().rstrip("*")
        return any(bool(sel(k)) for k in det if k != "condition" and k.startswith(pat))
    if low.startswith("all of "):
        pat = cond[7:].strip().rstrip("*")
        ks = [k for k in det if k != "condition" and k.startswith(pat)]
        return bool(ks) and all(bool(sel(k)) for k in ks)
    result = True
    for part in re.split(r"\s+and\s+", cond, flags=re.I):
        part = part.strip()
        neg = part.lower().startswith("not ")
        if neg:
            part = part[4:].strip()
        r = bool(sel(part))
        if neg:
            r = not r
        result = result and r
    return result


def to_alert(rule: dict, event: dict) -> dict:
    import zlib
    level = str(rule.get("level", "medium")).lower()
    sev = LEVEL_SEV.get(level, "MEDIUM")
    rid = str(rule.get("id") or rule.get("title") or "SIGMA")
    sig = zlib.crc32(rid.encode()) % 100000
    d = event.get("data") or {}
    tags = [str(t) for t in (rule.get("tags") or [])]
    meta = {"signature_severity": [sev.capitalize()], "sigma_rule": [rid]}
    tids = [t.split("attack.", 1)[1].upper() for t in tags
            if t.lower().startswith("attack.t")]
    tactics = [t.split("attack.", 1)[1].lower() for t in tags
               if t.lower().startswith("attack.") and not t.lower().startswith("attack.t")]
    if tids:
        meta["mitre_technique_id"] = tids
    if tactics:
        meta["mitre_tactic"] = tactics
    return {
        "event_type": "alert",
        "timestamp": event.get("timestamp"),
        "source": "sigma",
        "host": event.get("host", "unknown"),
        "data": {
            "src_ip": d.get("src_ip"), "dest_ip": d.get("dest_ip"), "proto": d.get("proto"),
            "src_port": d.get("src_port"), "dest_port": d.get("dest_port"),
            "alert": {
                "signature_id": sig,
                "signature": rule.get("title", "Sigma rule"),
                "category": "network-threat",
                "severity": SEV_NUM.get(sev, 3),
                "metadata": meta,
            },
            "sigma": {"rule": rid, "level": level, "tags": tags},
        },
    }
