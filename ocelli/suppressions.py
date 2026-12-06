"""Durable, scoped detection suppressions/allowlists.

Suppressions are intentionally narrow: a rule id plus one alert field match.
They never disable a detector globally, and they expire unless explicitly left
open.  The file is private (0600), atomic, and process-independent so the CLI,
Web, and a restarted server see the same list.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any

HOME = Path.home()


def _state_dir() -> Path:
    if os.name == "nt":
        base = (os.environ.get("LOCALAPPDATA")
                or os.environ.get("APPDATA") or str(HOME))
    else:
        base = (os.environ.get("XDG_STATE_HOME")
                or str(HOME / ".local" / "state"))
    return Path(base) / "ocelli"


STATE = _state_dir()
CONTROL = STATE / "control"
FILE = CONTROL / "suppressions.json"
SCHEMA_VERSION = 1
OPS = ("equals", "contains", "regex", "cidr")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
_MAX_ENTRIES = 2000


def _get_field(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _alert_rule(alert: dict) -> str:
    data = alert.get("data") or {}
    sigma = data.get("sigma") or {}
    ocelli = data.get("ocelli") or {}
    alert_meta = data.get("alert") or {}
    return str(sigma.get("rule") or ocelli.get("rule_id")
               or alert_meta.get("signature_id")
               or alert_meta.get("signature") or "")


def _validate(payload: dict, *, actor: str = "") -> dict:
    if not isinstance(payload, dict):
        raise ValueError("suppression must be a JSON object")
    rule_id = str(payload.get("rule_id") or "").strip()
    if not rule_id or len(rule_id) > 120:
        raise ValueError("rule_id is required and must be at most 120 characters")
    field = str(payload.get("field") or "").strip()
    if not _FIELD_RE.match(field):
        raise ValueError("field must be a dotted alert field name")
    op = str(payload.get("op") or "equals").strip().lower()
    if op not in OPS:
        raise ValueError(f"op must be one of {OPS}")
    value = str(payload.get("value") or "").strip()
    if not value or len(value) > 500:
        raise ValueError("value is required and must be at most 500 characters")
    if op == "cidr":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError("value must be a valid CIDR network") from exc
    if op == "regex":
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regex: {exc}") from exc
    reason = str(payload.get("reason") or "")[:300]
    expires = payload.get("expires")
    if expires in (None, ""):
        expires = None
    else:
        try:
            expires = float(expires)
        except (TypeError, ValueError) as exc:
            raise ValueError("expires must be an epoch timestamp") from exc
    return {
        "id": str(payload.get("id") or uuid.uuid4().hex)[:40],
        "rule_id": rule_id,
        "field": field,
        "op": op,
        "value": value,
        "reason": reason,
        "created": float(payload.get("created") or time.time()),
        "expires": expires,
        "actor": str(actor or payload.get("actor") or "")[:200],
    }


def _load(path: Path | None = None) -> dict:
    target = Path(path) if path else FILE
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": SCHEMA_VERSION, "suppressions": []}
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read suppressions: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("version") != SCHEMA_VERSION:
        raise ValueError("unsupported suppression document")
    entries = raw.get("suppressions")
    return {"version": SCHEMA_VERSION,
            "suppressions": entries if isinstance(entries, list) else []}


def list_all(path: Path | None = None) -> list[dict]:
    now = time.time()
    entries = []
    for entry in _load(path)["suppressions"]:
        if not isinstance(entry, dict):
            continue
        if entry.get("expires") is not None and float(entry["expires"]) <= now:
            continue
        entries.append(dict(entry))
    return sorted(entries, key=lambda x: (str(x.get("rule_id")), str(x.get("id"))))


def add(payload: dict, *, actor: str = "", path: Path | None = None) -> dict:
    target = Path(path) if path else FILE
    document = _load(target)
    entry = _validate(payload, actor=actor)
    entries = [row for row in document["suppressions"]
               if isinstance(row, dict) and row.get("id") != entry["id"]]
    entries.append(entry)
    if len(entries) > _MAX_ENTRIES:
        raise ValueError("too many suppressions")
    document["suppressions"] = entries
    _write(target, document)
    return entry


def remove(entry_id: str, path: Path | None = None) -> bool:
    target = Path(path) if path else FILE
    document = _load(target)
    kept = [row for row in document["suppressions"]
            if not isinstance(row, dict) or row.get("id") != entry_id]
    if len(kept) == len(document["suppressions"]):
        return False
    document["suppressions"] = kept
    _write(target, document)
    return True


def match(alert: dict, path: Path | None = None,
          now: float | None = None) -> dict | None:
    rule = _alert_rule(alert)
    if not rule:
        return None
    current = time.time() if now is None else float(now)
    for entry in list_all(path):
        expires = entry.get("expires")
        if expires is not None and float(expires) <= current:
            continue
        if entry.get("rule_id") not in (rule, "*"):
            continue
        actual = _get_field(alert, str(entry.get("field") or ""))
        if actual is None:
            continue
        op = entry.get("op")
        value = str(entry.get("value") or "")
        text = str(actual)
        matched = False
        if op == "equals":
            matched = text.lower() == value.lower()
        elif op == "contains":
            matched = value.lower() in text.lower()
        elif op == "regex":
            try:
                matched = re.search(value, text) is not None
            except re.error:
                matched = False
        elif op == "cidr":
            try:
                network = ipaddress.ip_network(value, strict=False)
                matched = ipaddress.ip_address(text) in network
            except ValueError:
                matched = False
        if matched:
            return entry
    return None


def _write(target: Path, document: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    tmp = target.parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
