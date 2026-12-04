"""Durable, non-secret first-run setup draft.

The setup wizard lets an operator resume before the control plane is fully
configured.  This module stores only intent (hostname, timezone, network/TLS
mode, retention and backup target kind).  It never applies network or TLS
changes, never writes a service unit, and never stores passwords, tokens,
private keys or other credentials.

The on-disk format is versioned JSON with private (0600) atomic replacement.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

HOME = Path.home()


def _state_dir() -> Path:
    """Match ``ocelli init``'s XDG/AppData state-directory default."""
    if os.name == "nt":
        base = (os.environ.get("LOCALAPPDATA")
                or os.environ.get("APPDATA") or str(HOME))
    else:
        base = (os.environ.get("XDG_STATE_HOME")
                or str(HOME / ".local" / "state"))
    return Path(base) / "ocelli"


STATE = _state_dir()
CONTROL = STATE / "control"
DRAFT_FILE = CONTROL / "setup-draft.json"

SCHEMA_VERSION = 1
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650

NETWORK_MODES = ("dhcp", "static")
TLS_MODES = ("self-signed", "external", "manual")
BACKUP_TARGETS = ("local", "usb", "smb", "s3", "none")

DEFAULTS: dict[str, Any] = {
    "hostname": "",
    "timezone": "UTC",
    "network_mode": "dhcp",
    "tls_mode": "self-signed",
    "retention_days": 30,
    "backup_target": "local",
}

_WRITABLE = frozenset(DEFAULTS)
# ``save`` tolerates a loaded draft being passed straight back, but these
# metadata values are always regenerated and never trusted from the caller.
_METADATA = frozenset({"configured", "updated"})

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey",
    "privatekey", "credential", "accesskey", "secretkey", "clientsecret",
    "connectionstring", "dsn",
)


def _path(path: str | Path | None) -> Path:
    return Path(path) if path else DRAFT_FILE


def _looks_secret(key: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return any(marker in normalized for marker in _SECRET_MARKERS)


def _find_secret_key(value: Any) -> str | None:
    if isinstance(value, dict):
        for key, nested in value.items():
            if _looks_secret(key):
                return str(key)
            found = _find_secret_key(nested)
            if found:
                return found
    elif isinstance(value, list):
        for nested in value:
            found = _find_secret_key(nested)
            if found:
                return found
    return None


def _text(value: Any, limit: int) -> str:
    text = str(value if value is not None else "").strip()
    if len(text) > limit:
        raise ValueError(f"value must be at most {limit} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("value cannot contain control characters")
    return text


def _hostname(value: Any) -> str:
    raw = _text(value, 253)
    if not raw:
        return ""
    text = raw.lower().rstrip(".")
    if not text:
        raise ValueError("hostname must be a valid DNS name")
    labels = text.split(".")
    if any(not label or len(label) > 63 or not _LABEL_RE.match(label)
           for label in labels):
        raise ValueError("hostname must be a valid DNS name")
    return text


def _timezone(value: Any) -> str:
    text = _text(value, 64) or "UTC"
    try:
        ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise ValueError(f"unknown timezone: {text}") from exc
    return text


def _choice(value: Any, allowed: tuple[str, ...], field: str) -> str:
    text = _text(value, 32).lower()
    if text not in allowed:
        raise ValueError(f"{field} must be one of {allowed}")
    return text


def _retention(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("retention_days must be an integer")
    if not MIN_RETENTION_DAYS <= value <= MAX_RETENTION_DAYS:
        raise ValueError(
            f"retention_days must be between {MIN_RETENTION_DAYS} "
            f"and {MAX_RETENTION_DAYS}"
        )
    return value


def validate(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate a (possibly partial) draft and return normalized defaults.

    Unknown fields and secret-looking fields are rejected.  Missing fields
    receive safe defaults; the returned object always carries ``version: 1``.
    """
    if not isinstance(payload, dict):
        raise ValueError("setup draft must be a JSON object")
    secret = _find_secret_key(payload)
    if secret:
        raise ValueError(f"setup draft must not contain secrets: {secret}")
    unknown = set(payload) - _WRITABLE - {"version"}
    if unknown:
        raise ValueError(f"unknown setup draft field: {sorted(unknown)[0]}")
    if "version" in payload and payload["version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported setup draft version: {payload['version']}")

    draft = dict(DEFAULTS)
    if "hostname" in payload:
        draft["hostname"] = _hostname(payload["hostname"])
    if "timezone" in payload:
        draft["timezone"] = _timezone(payload["timezone"])
    if "network_mode" in payload:
        draft["network_mode"] = _choice(
            payload["network_mode"], NETWORK_MODES, "network_mode")
    if "tls_mode" in payload:
        draft["tls_mode"] = _choice(
            payload["tls_mode"], TLS_MODES, "tls_mode")
    if "retention_days" in payload:
        draft["retention_days"] = _retention(payload["retention_days"])
    if "backup_target" in payload:
        draft["backup_target"] = _choice(
            payload["backup_target"], BACKUP_TARGETS, "backup_target")
    return {"version": SCHEMA_VERSION, **draft}


def _default_document() -> dict[str, Any]:
    return {
        "version": SCHEMA_VERSION,
        **DEFAULTS,
        "configured": False,
        "updated": None,
    }


def load(path: str | Path | None = None) -> dict[str, Any]:
    """Load the saved draft, or safe defaults when none has been saved."""
    target = _path(path)
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _default_document()
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read setup draft: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("setup draft must be a JSON object")
    if raw.get("version") != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported setup draft version: {raw.get('version')!r}")
    fields = {key: raw[key] for key in _WRITABLE if key in raw}
    normalized = validate(fields)
    updated = raw.get("updated")
    try:
        updated = float(updated) if updated is not None else None
    except (TypeError, ValueError):
        updated = None
    return {
        **normalized,
        "configured": bool(raw.get("configured", True)),
        "updated": updated,
    }


def save(payload: dict[str, Any], path: str | Path | None = None) -> dict[str, Any]:
    """Validate and atomically persist the draft as a private 0600 file.

    ``save`` merges a partial payload into the current draft so the wizard can
    save one stage at a time.  Only validated, whitelisted fields are written;
    a caller-provided ``configured``/``updated`` value is ignored.
    """
    if not isinstance(payload, dict):
        raise ValueError("setup draft must be a JSON object")
    secret = _find_secret_key(payload)
    if secret:
        raise ValueError(f"setup draft must not contain secrets: {secret}")
    unknown = set(payload) - _WRITABLE - _METADATA - {"version"}
    if unknown:
        raise ValueError(f"unknown setup draft field: {sorted(unknown)[0]}")
    if "version" in payload and payload["version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported setup draft version: {payload['version']}")

    target = _path(path)
    try:
        current = load(target)
    except ValueError:
        # A corrupt draft must not block a deliberate replacement save.
        current = _default_document()
    merged = {key: current.get(key, DEFAULTS[key]) for key in _WRITABLE}
    for key in _WRITABLE:
        if key in payload:
            merged[key] = payload[key]
    normalized = validate(merged)

    document = {
        **normalized,
        "configured": True,
        "updated": time.time(),
    }
    _write_atomic(target, document)
    return document


def _write_atomic(target: Path, document: dict[str, Any]) -> None:
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    tmp = parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def clear(path: str | Path | None = None) -> bool:
    """Remove the saved draft; return True when a file was deleted.

    Clearing a draft has no effect on the live network, listener, certificates
    or services.
    """
    try:
        _path(path).unlink()
        return True
    except FileNotFoundError:
        return False
