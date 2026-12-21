"""Entity risk scoring for the single-node Oculi analytics layer.

Rules emit individual alerts.  Analysts also need to know which host, user,
source address, or wireless identity is accumulating risk across detections.
This engine keeps a bounded, time-decayed score per entity and exposes the top
entities to the API/UI.

The score is intentionally explainable:

    severity weight x rule confidence x exponential time decay

No machine learning and no opaque model.  State is process-local for v1; the
API says so, and restarting the server resets the ranking.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import mitre

SEVERITY_WEIGHT = {
    "CRITICAL": 100.0,
    "HIGH": 60.0,
    "MEDIUM": 30.0,
    "LOW": 10.0,
    "INFO": 2.0,
}
SEVERITY_BY_NUM = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "INFO"}
ENTITY_FIELDS = (
    ("src_ip", "ip"), ("dest_ip", "ip"), ("peer", "ip"),
    ("remote_gateway", "ip"), ("user", "user"), ("src_user", "user"),
    ("host", "host"), ("hostname", "host"), ("mac", "mac"),
    ("bssid", "mac"), ("src_mac", "mac"), ("dest_mac", "mac"),
    ("session_id", "session"),
)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, (list, tuple, set)) else [value]


def _confidence(event: dict) -> float:
    data = event.get("data") or {}
    sigma = data.get("sigma") or {}
    raw = sigma.get("confidence")
    if raw is None:
        meta = (data.get("alert") or {}).get("metadata") or {}
        raw = (meta.get("confidence") or [70])[0] \
            if isinstance(meta.get("confidence"), list) else meta.get("confidence")
    try:
        return max(0.0, min(100.0, float(raw if raw is not None else 70))) / 100.0
    except (TypeError, ValueError):
        return 0.7


def _severity(event: dict) -> str:
    data = event.get("data") or {}
    alert = data.get("alert") or {}
    label = str(alert.get("severity_label") or "").upper()
    if label in SEVERITY_WEIGHT:
        return label
    try:
        return SEVERITY_BY_NUM.get(int(alert.get("severity")), "MEDIUM")
    except (TypeError, ValueError):
        return "MEDIUM"


def _event_epoch(event: dict, fallback: float) -> float:
    text = event.get("timestamp")
    if not text:
        return fallback
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return fallback


def entities(event: dict) -> dict[str, set[str]]:
    """Extract normalized security entities from an event without guessing."""
    out: dict[str, set[str]] = {}

    def add(kind: str, value: Any) -> None:
        if value is None:
            return
        text = str(value).strip()
        if text:
            out.setdefault(kind, set()).add(text[:200])

    top = event.get("entities")
    if isinstance(top, dict):
        for field, kind in ENTITY_FIELDS:
            add(kind, top.get(field))
    add("host", event.get("host"))
    data = event.get("data") or {}
    for field, kind in ENTITY_FIELDS:
        add(kind, data.get(field))
    for block, fields in (
        ("wifi", (("bssid", "mac"), ("src_mac", "mac"), ("dest_mac", "mac"))),
        ("honeypot", (("peer_ip", "ip"),)),
        ("vpn", (("remote_gateway", "ip"), ("peer", "ip"),
                 ("session_id", "session"))),
        ("http", (("hostname", "host"),)),
        ("dns", (("query", "domain"),)),
    ):
        nested = data.get(block)
        if isinstance(nested, dict):
            for field, kind in fields:
                add(kind, nested.get(field))
    return out


class RiskEngine:
    """Bounded, decayed entity-risk ranking."""

    MAX_ENTITIES = 5000
    HALF_LIFE_SECONDS = 12 * 3600

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._scores: dict[tuple[str, str], dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.total_alerts = 0
        self._last_save = 0.0
        self._load()

    def _load(self) -> None:
        if not self.path:
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict) or raw.get("version") != 1:
            return
        try:
            self.total_alerts = int(raw.get("total_alerts") or 0)
        except (TypeError, ValueError):
            self.total_alerts = 0
        for row in raw.get("entries") or []:
            if not isinstance(row, dict):
                continue
            kind = str(row.get("kind") or "")
            entity = str(row.get("entity") or "")
            if not kind or not entity:
                continue
            tenant = str(row.get("tenant") or "default")[:64]
            self._scores[(tenant, kind, entity)] = {
                "kind": kind, "entity": entity, "tenant": tenant,
                "score": float(row.get("score") or 0.0),
                "alerts": int(row.get("alerts") or 0),
                "first": float(row.get("first") or time.time()),
                "last": float(row.get("last") or time.time()),
                "techniques": set(str(t) for t in (row.get("techniques") or [])),
            }
        self._last_save = time.time()

    def _save_locked(self) -> None:
        if not self.path:
            return
        entries = []
        for row in self._scores.values():
            entries.append({
                "kind": row["kind"], "entity": row["entity"],
                "tenant": row.get("tenant") or "default",
                "score": float(row["score"]), "alerts": int(row["alerts"]),
                "first": float(row["first"]), "last": float(row["last"]),
                "techniques": sorted(row.get("techniques") or []),
            })
        document = {"version": 1, "total_alerts": self.total_alerts,
                    "entries": entries}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.parent / f".{self.path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(document, handle, separators=(",", ":"))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
        self._last_save = time.time()

    def _maybe_save_locked(self, now: float) -> None:
        if self.path and now - self._last_save >= 2.0:
            try:
                self._save_locked()
            except OSError:
                pass

    def _decay(self, entry: dict[str, Any], now: float) -> None:
        elapsed = max(0.0, now - float(entry.get("last", now)))
        factor = 0.5 ** (elapsed / self.HALF_LIFE_SECONDS)
        entry["score"] = float(entry.get("score", 0.0)) * factor

    def observe(self, event: dict, now: float | None = None) -> None:
        if event.get("event_type") != "alert":
            return
        current = time.time() if now is None else float(now)
        sev = _severity(event)
        contribution = SEVERITY_WEIGHT.get(sev, 30.0) * _confidence(event)
        techniques = sorted(mitre.techniques_for(event))
        tenant = str(event.get("tenant") or "default")[:64]
        groups = entities(event)
        if not groups:
            return
        with self._lock:
            self.total_alerts += 1
            for kind, values in groups.items():
                for value in values:
                    key = (tenant, kind, value)
                    entry = self._scores.get(key)
                    if entry is None:
                        entry = {
                            "kind": kind, "entity": value, "tenant": tenant,
                            "score": 0.0,
                            "alerts": 0, "first": current, "last": current,
                            "techniques": set(),
                        }
                        self._scores[key] = entry
                    else:
                        self._decay(entry, current)
                    entry["score"] += contribution
                    entry["alerts"] += 1
                    entry["last"] = current
                    entry["techniques"].update(techniques)
            if len(self._scores) > self.MAX_ENTITIES:
                ranked = sorted(
                    self._scores.items(),
                    key=lambda item: item[1].get("score", 0.0),
                )
                for key, _ in ranked[:len(self._scores) - self.MAX_ENTITIES]:
                    self._scores.pop(key, None)
            self._maybe_save_locked(current)

    def score_for(self, *values: str, now: float | None = None,
                  tenant: str | None = None) -> dict | None:
        """The highest-scoring entry among the given entity values."""
        current = time.time() if now is None else float(now)
        wanted = {str(v) for v in values if v}
        if not wanted:
            return None
        with self._lock:
            best = None
            for entry in self._scores.values():
                if entry.get("entity") not in wanted:
                    continue
                if tenant is not None and entry.get("tenant") != tenant:
                    continue
                self._decay(entry, current)
                if best is None or entry["score"] > best["score"]:
                    best = entry
            if best is None:
                return None
            return {"entity": best["entity"], "kind": best["kind"],
                    "score": round(float(best["score"]), 2),
                    "alerts": int(best["alerts"])}

    def top(self, limit: int = 10, now: float | None = None,
            tenant: str | None = None) -> list[dict]:
        current = time.time() if now is None else float(now)
        limit = max(0, min(100, int(limit)))
        with self._lock:
            for entry in self._scores.values():
                self._decay(entry, current)
            rows = sorted(
                (row for row in self._scores.values()
                 if tenant is None or row.get("tenant") == tenant),
                key=lambda x: (-x.get("score", 0.0), x.get("entity", "")))
            return [{
                "entity": row["entity"],
                "kind": row["kind"],
                "score": round(float(row["score"]), 2),
                "alerts": int(row["alerts"]),
                "first_seen": _iso(row["first"]),
                "last_seen": _iso(row["last"]),
                "techniques": sorted(row.get("techniques") or []),
            } for row in rows[:limit]]

    def snapshot(self, limit: int = 10, tenant: str | None = None) -> dict:
        return {
            "entities": self.top(limit, tenant=tenant),
            "total_alerts": self.total_alerts,
            "half_life_seconds": self.HALF_LIFE_SECONDS,
            "scope": "process",
        }


def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OSError):
        return None
