"""Sigma detection engine for ocelli-server.

Loads Sigma rules (YAML via PyYAML, or JSON) and evaluates them against
normalized events on ingest, emitting ``alert`` events (Suricata-shaped so the
rest of the pipeline treats them like any other alert).

Supported subset: ``detection.selection`` maps with field modifiers
``contains|startswith|endswith|re|all``, and ``condition`` of the forms
``selection``, ``a and b``, ``a and not b``, ``any of prefix*``,
``all of prefix*``. Stateful ``timeframe`` rules with
``selection | count() > N`` or ``sum/avg/min/max(field)`` (optionally
``by field``) are handled by ``AggregationEngine``. Unknown constructs skip
the rule (graceful).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

try:
    import yaml
except ImportError:  # sigma disabled if PyYAML absent
    yaml = None

LEVEL_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
             "low": "LOW", "informational": "INFO", "info": "INFO"}
SEV_NUM = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def _load_file(p: Path) -> list:
    txt = p.read_text()
    if p.suffix.lower() in (".yml", ".yaml"):
        if not yaml:
            return []
        # Packs commonly store many rules in one multi-document YAML file.
        # safe_load() would reject the file and silently drop every rule.
        return [doc for doc in yaml.safe_load_all(txt) if doc is not None]
    obj = json.loads(txt)
    return obj if isinstance(obj, list) else [obj]


def load_rules(d: str | Path) -> list[dict]:
    d = Path(d)
    rules = []
    if d.is_file():
        files = [d] if d.suffix.lower() in (".yml", ".yaml", ".json") else []
    elif d.is_dir():
        files = [p for p in sorted(d.rglob("*"))
                 if p.is_file()
                 and p.suffix.lower() in (".yml", ".yaml", ".json")]
    else:
        return rules
    for p in files:
        try:
            docs = _load_file(p)
        except Exception:
            continue
        for r in docs:
            if isinstance(r, dict) and isinstance(
                    r.get("detection"), dict) and r.get("detection", {}).get(
                    "condition"):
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
    if "exists" in mods:
        want = str(value).strip().lower() not in ("false", "0", "no", "null")
        return (actual is not None) == want
    if actual is None:
        return False
    if "gt" in mods or "gte" in mods or "lt" in mods or "lte" in mods:
        try:
            left, right = float(actual), float(value)
        except (TypeError, ValueError):
            return False
        if "gt" in mods:
            return left > right
        if "gte" in mods:
            return left >= right
        if "lt" in mods:
            return left < right
        return left <= right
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


class _ConditionParser:
    """Small recursive-descent parser for the Sigma condition subset.

    Supports ``and``, ``or``, ``not``, parentheses, ``N of pattern*``,
    ``all of pattern*``, ``any of pattern*`` and ``... of them``.  Unsupported
    Sigma constructs raise``ValueError``; the caller treats that as non-matching
    instead of guessing.
    """

    def __init__(self, condition: str, selections: dict):
        self.tokens = re.findall(r"\(|\)|[^\s()]+", condition)
        self.pos = 0
        self.selections = selections

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end of condition")
        self.pos += 1
        return tok

    def _accept(self, word: str) -> bool:
        tok = self._peek()
        if tok is not None and tok.lower() == word:
            self.pos += 1
            return True
        return False

    def _names(self, pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return [k for k in self.selections if k != "condition"]
        prefix = pattern.rstrip("*")
        return [k for k in self.selections
                if k != "condition" and k.startswith(prefix)]

    def _selection(self, name: str):
        s = self.selections.get(name)
        if isinstance(s, list):
            return any(_match_selection(x, self._flat)
                       for x in s if isinstance(x, dict))
        if isinstance(s, dict):
            return _match_selection(s, self._flat)
        return False

    def parse(self, flat: dict) -> bool:
        self._flat = flat
        result = self._or()
        if self.pos != len(self.tokens):
            raise ValueError(f"unsupported condition syntax near {self._peek()!r}")
        return result

    def _or(self) -> bool:
        result = self._and()
        while self._accept("or"):
            result = self._and() or result
        return result

    def _and(self) -> bool:
        result = self._not()
        while self._accept("and"):
            result = self._not() and result
        return result

    def _not(self) -> bool:
        if self._accept("not"):
            return not self._not()
        return self._primary()

    def _primary(self) -> bool:
        tok = self._take()
        if tok == "(":
            result = self._or()
            if not self._accept(")"):
                raise ValueError("unbalanced parenthesis")
            return result
        if tok.lower() in ("any", "all") or tok.isdigit():
            if not self._accept("of"):
                raise ValueError("expected 'of' after quantifier")
            pattern = self._take()
            names = self._names(pattern)
            if not names:
                return False
            hits = sum(1 for n in names if self._selection(n))
            if tok.lower() == "any":
                return hits >= 1
            if tok.lower() == "all":
                return hits == len(names)
            return hits >= int(tok)
        # A bare selection name.  `pattern*` is only valid after `of`.
        return self._selection(tok)


def evaluate(rule: dict, event: dict, flat: dict | None = None) -> bool:
    det = rule.get("detection", {})
    # Sigma aggregation/timeframe rules need a stateful window. Evaluating
    # them per event would be wrong, so leave them to the threshold/sequence
    # correlator instead of emitting a false single-event match.
    if det.get("timeframe"):
        return False
    cond = str(det.get("condition", "")).strip()
    if flat is None:
        flat = flatten(event)

    if not cond:
        for k, value in det.items():
            if k == "condition":
                continue
            if isinstance(value, list):
                if any(_match_selection(x, flat) for x in value if isinstance(x, dict)):
                    return True
            elif isinstance(value, dict) and _match_selection(value, flat):
                return True
        return False
    try:
        return _ConditionParser(cond, det).parse(flat)
    except (ValueError, TypeError, AttributeError):
        return False


def rule_revision(rule: dict) -> str:
    """Stable content revision for a rule.

    Content packs carry the manifest SHA-256 as ``_content.revision``. Rules
    loaded outside a pack get a canonical hash of their own definition so the
    alert still names an immutable revision instead of a derived number.
    """
    meta = rule.get("_content")
    if isinstance(meta, dict) and meta.get("revision"):
        return str(meta["revision"])
    payload = {key: value for key, value in rule.items()
               if key != "_content"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"),
                   default=str).encode("utf-8")).hexdigest()


def to_alert(rule: dict, event: dict) -> dict:
    level = str(rule.get("level", "medium")).lower()
    sev = LEVEL_SEV.get(level, "MEDIUM")
    rid = str(rule.get("id") or rule.get("title") or "SIGMA")
    revision = rule_revision(rule)
    d = event.get("data") or {}
    tags = [str(t) for t in (rule.get("tags") or [])]
    confidence = 70
    try:
        confidence = max(0, min(100, int(rule.get("confidence", 70))))
    except (TypeError, ValueError):
        pass
    status = str(rule.get("status") or "stable")[:32]
    description = str(rule.get("description") or "")[:2000]
    references = [str(r)[:500] for r in (rule.get("references") or [])][:20]
    falsepositives = [str(f)[:300] for f in (rule.get("falsepositives") or [])][:20]
    author = str(rule.get("author") or "Ocelli")[:120]
    meta = {
        "signature_severity": [sev.capitalize()],
        "sigma_rule": [rid],
        "sigma_revision": [revision],
        "confidence": [confidence],
        "status": [status],
        "author": [author],
    }
    if description:
        meta["description"] = [description]
    if references:
        meta["references"] = references
    if falsepositives:
        meta["falsepositives"] = falsepositives
    tids = [t.split("attack.", 1)[1].upper() for t in tags
            if t.lower().startswith("attack.t")]
    tactics = [t.split("attack.", 1)[1].lower() for t in tags
               if t.lower().startswith("attack.") and not t.lower().startswith("attack.t")]
    if tids:
        meta["mitre_technique_id"] = tids
        meta["sigma_tags"] = tags
    if tactics:
        meta["mitre_tactic"] = tactics
    category = str(rule.get("category") or "").strip()
    if not category and tactics:
        category = tactics[0].replace("_", "-")
    if not category:
        category = "network-threat"
    return {
        "event_type": "alert",
        "timestamp": event.get("timestamp"),
        "source": "sigma",
        "host": event.get("host", "unknown"),
        "data": {
            "src_ip": d.get("src_ip"), "dest_ip": d.get("dest_ip"), "proto": d.get("proto"),
            "src_port": d.get("src_port"), "dest_port": d.get("dest_port"),
            "alert": {
                "signature_id": rid,
                "signature_rev": revision,
                "signature": rule.get("title", "Sigma rule"),
                "category": category,
                "severity": SEV_NUM.get(sev, 3),
                "metadata": meta,
            },
            "sigma": {
                "rule": rid, "revision": revision, "level": level,
                "tags": tags, "confidence": confidence, "status": status,
                "description": description, "author": author,
                "references": references, "falsepositives": falsepositives,
            },
        },
    }


_AGG_RE = re.compile(
    r"^\s*(?P<sel>[A-Za-z0-9_]+)\s*\|\s*"
    r"(?P<func>count|count_distinct|sum|avg|min|max)\(\s*(?P<field>[A-Za-z0-9_.]*)?\s*\)"
    r"(?:\s+by\s+(?P<group>[A-Za-z0-9_.]+))?\s*"
    r"(?P<op>>=|<=|==|=|>|<)\s*(?P<n>\d+(?:\.\d+)?)\s*$",
    re.I,
)
_DURATION_RE = re.compile(r"^(\d+)([smhd])$", re.I)


def _duration_seconds(value) -> int | None:
    m = _DURATION_RE.match(str(value or "").strip())
    if not m:
        return None
    n = int(m.group(1))
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2).lower()]


def _event_epoch(event: dict, fallback: float) -> float:
    try:
        text = str(event.get("timestamp", "")).replace("Z", "+00:00")
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        return fallback


class AggregationEngine:
    """Stateful subset of Sigma ``timeframe`` aggregation rules.

    Supported condition shapes::

        selection | count() > 5
        selection | count() by data.src_ip >= 10
        selection | sum(data.bytes) by data.src_ip > 1000000
        selection | avg(data.duration) > 30
        selection | count_distinct(data.user) by data.src_ip > 5
        selection | min(data.score) < 5
        selection | max(data.score) >= 90

    ``count()`` ignores its optional field. ``count_distinct(field)`` counts
    distinct non-null values (an Ocelli extension for spray/target analysis).
    ``sum``/``avg``/``min``/``max``
    require a numeric field; non-numeric samples are ignored. The rule must
    have ``detection.timeframe`` such as ``5m``. Unsupported conditions fall
    back to per-event evaluation (which correctly returns ``False`` for
    timeframe rules).
    """

    def __init__(self):
        self._buckets: dict[tuple, deque] = {}
        self._last_fire: dict[tuple, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def parse(rule: dict):
        det = rule.get("detection", {})
        timeframe = _duration_seconds(det.get("timeframe"))
        if not timeframe:
            return None
        m = _AGG_RE.match(str(det.get("condition", "")))
        if not m:
            return None
        selection = det.get(m.group("sel"))
        if not isinstance(selection, (dict, list)):
            return None
        func = m.group("func").lower()
        field = (m.group("field") or "").lower() or None
        if func not in ("count",) and not field:
            return None
        return {
            "selection": selection,
            "group": (m.group("group") or "").lower() or None,
            "func": func,
            "field": field,
            "op": m.group("op"),
            "threshold": float(m.group("n")),
            "timeframe": timeframe,
        }

    def matches(self, rule: dict, event: dict, now: float | None = None,
                flat: dict | None = None) -> bool:
        agg = self.parse(rule)
        if not agg:
            return evaluate(rule, event, flat=flat)
        if flat is None:
            flat = flatten(event)
        sel = agg["selection"]
        if isinstance(sel, list):
            hit = any(_match_selection(x, flat) for x in sel
                      if isinstance(x, dict))
        else:
            hit = _match_selection(sel, flat)
        if not hit:
            return False
        now = _event_epoch(event, time.time() if now is None else now)
        value = 1.0
        if agg["func"] == "count_distinct":
            raw = flat.get(agg["field"])
            if raw is None:
                return False
            value = str(raw)
        elif agg["func"] != "count":
            try:
                value = float(flat.get(agg["field"]))
            except (TypeError, ValueError):
                return False
        group = (str(flat.get(agg["group"], "")) if agg["group"] else "")
        key = (rule.get("id") or rule.get("title") or "sigma", group)
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            bucket.append((now, value))
            cutoff = now - agg["timeframe"]
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()
            values = [v for _, v in bucket]
            if agg["func"] == "count":
                metric = float(len(values))
            elif agg["func"] == "count_distinct":
                metric = float(len(set(values)))
            elif agg["func"] == "sum":
                metric = sum(values)
            elif agg["func"] == "avg":
                metric = sum(values) / len(values)
            elif agg["func"] == "min":
                metric = min(values)
            else:
                metric = max(values)
            op, n = agg["op"], agg["threshold"]
            fired = {
                ">": metric > n, ">=": metric >= n,
                "<": metric < n, "<=": metric <= n,
                "=": metric == n, "==": metric == n,
            }[op]
            if not fired:
                return False
            last = self._last_fire.get(key)
            if last is not None and now - last < agg["timeframe"]:
                return False
            self._last_fire[key] = now
            return True
