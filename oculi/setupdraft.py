"""Durable, non-secret first-run setup draft.

The setup wizard lets an operator resume before the control plane is fully
configured.  This module stores only intent (hostname, timezone, network/TLS
mode, retention and backup target kind).  It never applies network or TLS
changes, never writes a service unit, and never stores passwords, tokens,
private keys or other credentials.

The on-disk format is versioned JSON with private (0600) atomic replacement.
Both the original flat draft fields and the staged Web shape are accepted; the
staged sections are validated independently and never applied by this module.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

HOME = Path.home()


def _state_dir() -> Path:
    """Match ``oculi init``'s XDG/AppData state-directory default."""
    if os.name == "nt":
        base = (os.environ.get("LOCALAPPDATA")
                or os.environ.get("APPDATA") or str(HOME))
    else:
        base = (os.environ.get("XDG_STATE_HOME")
                or str(HOME / ".local" / "state"))
    return Path(base) / "oculi"


STATE = _state_dir()
CONTROL = STATE / "control"
DRAFT_FILE = CONTROL / "setup-draft.json"

SCHEMA_VERSION = 1
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650

NETWORK_MODES = ("dhcp", "static")
TLS_MODES = ("self-signed", "external", "manual")
BACKUP_TARGETS = ("local", "usb", "smb", "s3", "none")

FLAT_FIELDS = (
    "hostname", "timezone", "network_mode", "tls_mode",
    "retention_days", "backup_target",
)
SECTION_FIELDS = ("tls", "data", "protection")

FLAT_DEFAULTS: dict[str, Any] = {
    "hostname": "",
    "timezone": "UTC",
    "network_mode": "dhcp",
    "tls_mode": "self-signed",
    "retention_days": 30,
    "backup_target": "local",
}

SECTION_DEFAULTS: dict[str, dict[str, Any]] = {
    "tls": {
        "enabled": False,
        "mode": "self-signed",
        "hostname": "",
        "listen_host": "127.0.0.1",
        "port": 443,
        "cert_path": "",
    },
    "data": {
        "retention_days": 30,
        "storage_backend": "",
    },
    "protection": {
        "enabled": False,
        "offsite_kind": "none",
        "offsite_endpoint": "",
        "offsite_bucket": "",
        "offsite_region": "",
        "offsite_path": "",
    },
}

DEFAULTS: dict[str, Any] = {**FLAT_DEFAULTS, **SECTION_DEFAULTS}

_WRITABLE = frozenset(DEFAULTS)
# ``save`` tolerates a loaded draft being passed straight back, but these
# metadata values are always regenerated and never trusted from the caller.
_METADATA = frozenset({"configured", "updated"})

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.:\-\[\]]{1,253}$")
_BACKEND_RE = re.compile(r"^[A-Za-z0-9_-]{0,64}$")
_REGION_RE = re.compile(r"^[A-Za-z0-9-]{0,64}$")
_SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey",
    "privatekey", "credential", "accesskey", "secretkey", "clientsecret",
    "connectionstring", "dsn",
)

_TLS_STAGE_MODES = ("self-signed", "existing", "disabled")
_OFFSITE_KINDS = ("none", "smb", "s3", "usb")


def _path(path: str | Path | None) -> Path:
    return Path(path) if path else DRAFT_FILE


def _copy(value: Any) -> Any:
    return json.loads(json.dumps(value))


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


def _bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a boolean")
    return value


def _int(value: Any, field: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer")
    if not low <= value <= high:
        raise ValueError(f"{field} must be between {low} and {high}")
    return value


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


def _host(value: Any, field: str, limit: int = 253) -> str:
    text = _text(value, limit)
    if not text:
        return ""
    if text.lower().startswith(("http://", "https://")) or "/" in text \
            or "\\" in text or any(c.isspace() for c in text) \
            or not _HOST_RE.match(text):
        raise ValueError(f"{field} must be a hostname or IP address")
    return text.lower().rstrip(".")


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
    return _int(value, "retention_days", MIN_RETENTION_DAYS,
                MAX_RETENTION_DAYS)


def _no_private_material(value: str, field: str) -> str:
    if "-----BEGIN" in value or "PRIVATE KEY" in value.upper():
        raise ValueError(f"{field} must be a path or reference, not key material")
    return value


def _validate_tls(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("tls draft must be a JSON object")
    unknown = set(value) - set(SECTION_DEFAULTS["tls"])
    if unknown:
        raise ValueError(f"unknown tls draft field: {sorted(unknown)[0]}")
    out = _copy(SECTION_DEFAULTS["tls"])
    if "enabled" in value:
        out["enabled"] = _bool(value["enabled"], "tls.enabled")
    if "mode" in value:
        out["mode"] = _choice(value["mode"], _TLS_STAGE_MODES, "tls.mode")
    if "hostname" in value:
        out["hostname"] = _host(value["hostname"], "tls.hostname")
    if "listen_host" in value:
        out["listen_host"] = _host(value["listen_host"], "tls.listen_host", 64) \
            or "127.0.0.1"
    if "port" in value:
        out["port"] = _int(value["port"], "tls.port", 1, 65535)
    if "cert_path" in value:
        out["cert_path"] = _no_private_material(
            _text(value["cert_path"], 512), "tls.cert_path")
    if out["enabled"] and out["mode"] == "disabled":
        raise ValueError("tls.mode cannot be disabled while tls.enabled is true")
    return out


def _validate_data(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("data draft must be a JSON object")
    unknown = set(value) - set(SECTION_DEFAULTS["data"])
    if unknown:
        raise ValueError(f"unknown data draft field: {sorted(unknown)[0]}")
    out = _copy(SECTION_DEFAULTS["data"])
    if "retention_days" in value:
        out["retention_days"] = _retention(value["retention_days"])
    if "storage_backend" in value:
        backend = _text(value["storage_backend"], 64)
        if not _BACKEND_RE.match(backend):
            raise ValueError(
                "data.storage_backend must use letters, numbers, dash, or underscore")
        out["storage_backend"] = backend
    return out


def _endpoint(value: Any, kind: str) -> str:
    text = _text(value, 512)
    if not text:
        return ""
    if kind == "smb":
        if "://" in text or "/" in text or "\\" in text \
                or any(c.isspace() for c in text):
            raise ValueError(
                "protection.offsite_endpoint for SMB must be a host or IP address")
        return text
    if any(c.isspace() for c in text):
        raise ValueError("protection.offsite_endpoint cannot contain whitespace")
    candidate = text if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text) \
        else f"https://{text}"
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError("protection.offsite_endpoint is not a valid URL") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("protection.offsite_endpoint must use HTTP or HTTPS")
    if not parsed.hostname or parsed.username or parsed.password \
            or parsed.query or parsed.fragment:
        raise ValueError(
            "protection.offsite_endpoint must not contain credentials, "
            "a query string, or a fragment")
    return text


def _validate_protection(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("protection draft must be a JSON object")
    unknown = set(value) - set(SECTION_DEFAULTS["protection"])
    if unknown:
        raise ValueError(f"unknown protection draft field: {sorted(unknown)[0]}")
    out = _copy(SECTION_DEFAULTS["protection"])
    if "enabled" in value:
        out["enabled"] = _bool(value["enabled"], "protection.enabled")
    if "offsite_kind" in value:
        out["offsite_kind"] = _choice(
            value["offsite_kind"], _OFFSITE_KINDS, "protection.offsite_kind")
    kind = out["offsite_kind"]
    if "offsite_endpoint" in value:
        out["offsite_endpoint"] = _endpoint(value["offsite_endpoint"], kind)
    if "offsite_bucket" in value:
        out["offsite_bucket"] = _text(value["offsite_bucket"], 255)
    if "offsite_region" in value:
        region = _text(value["offsite_region"], 64)
        if region and not _REGION_RE.match(region):
            raise ValueError(
                "protection.offsite_region must use letters, numbers, or dashes")
        out["offsite_region"] = region
    if "offsite_path" in value:
        path = _text(value["offsite_path"], 512)
        if ".." in path:
            raise ValueError("protection.offsite_path must not contain '..'")
        out["offsite_path"] = path
    if not out["enabled"] and kind != "none":
        raise ValueError(
            "protection.offsite_kind must be none while protection.enabled is false")
    if kind != "s3":
        out["offsite_region"] = ""
    return out


def validate(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate a (possibly partial) draft and return normalized defaults.

    Unknown fields and secret-looking fields are rejected.  Missing fields
    receive safe defaults; the returned object always carries ``version: 1``
    and both the flat compatibility fields and the staged sections.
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

    draft = _copy(FLAT_DEFAULTS)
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

    if "tls" in payload:
        tls = _validate_tls(payload["tls"])
        draft["hostname"] = tls["hostname"] or draft["hostname"]
        draft["tls_mode"] = {
            "self-signed": "self-signed",
            "existing": "external",
            "disabled": "manual",
        }[tls["mode"]]
    else:
        tls = _copy(SECTION_DEFAULTS["tls"])
        tls["enabled"] = bool(draft["hostname"])
        tls["hostname"] = draft["hostname"]
        tls["mode"] = {
            "self-signed": "self-signed",
            "external": "existing",
            "manual": "disabled",
        }[draft["tls_mode"]]

    if "data" in payload:
        data = _validate_data(payload["data"])
        draft["retention_days"] = data["retention_days"]
    else:
        data = _copy(SECTION_DEFAULTS["data"])
        data["retention_days"] = draft["retention_days"]

    if "protection" in payload:
        protection = _validate_protection(payload["protection"])
        draft["backup_target"] = ("local" if protection["offsite_kind"] == "none"
                                  else protection["offsite_kind"])
    else:
        protection = _copy(SECTION_DEFAULTS["protection"])
        protection["offsite_kind"] = (
            draft["backup_target"] if draft["backup_target"] in _OFFSITE_KINDS
            else "none")
        protection["enabled"] = protection["offsite_kind"] != "none"

    return {
        "version": SCHEMA_VERSION,
        **draft,
        "tls": tls,
        "data": data,
        "protection": protection,
    }


def _default_document() -> dict[str, Any]:
    return {
        "version": SCHEMA_VERSION,
        **_copy(FLAT_DEFAULTS),
        **_copy(SECTION_DEFAULTS),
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
    save one stage at a time.  Nested stage objects merge field-by-field.
    Only validated, whitelisted fields are written; a caller-provided
    ``configured``/``updated`` value is ignored.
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
    # Validate the incoming fragment before merging so an invalid flat value
    # cannot be masked by a previously derived nested section.
    validate({key: value for key, value in payload.items()
              if key not in _METADATA})
    try:
        current = load(target)
    except ValueError:
        # A corrupt draft must not block a deliberate replacement save.
        current = _default_document()
    merged: dict[str, Any] = {
        key: current.get(key, FLAT_DEFAULTS[key]) for key in FLAT_FIELDS
    }
    for section in SECTION_FIELDS:
        existing = current.get(section)
        merged[section] = dict(existing) if isinstance(existing, dict) \
            else dict(SECTION_DEFAULTS[section])
    for key in FLAT_FIELDS:
        if key in payload:
            merged[key] = payload[key]
    for section in SECTION_FIELDS:
        if section not in payload:
            continue
        if not isinstance(payload[section], dict):
            raise ValueError(f"{section} draft must be a JSON object")
        merged[section].update(payload[section])
    # A caller using the flat compatibility fields expects those values to win
    # over a previously derived section.  Keep unrelated nested fields (such as
    # the storage backend) intact while keeping the two views consistent.
    if "tls" not in payload:
        if "hostname" in payload:
            merged["tls"]["hostname"] = merged["hostname"]
        if "tls_mode" in payload:
            merged["tls"]["mode"] = {
                "self-signed": "self-signed",
                "external": "existing",
                "manual": "disabled",
            }[merged["tls_mode"]]
        if "hostname" in payload:
            merged["tls"]["enabled"] = bool(merged["hostname"])
    if "data" not in payload and "retention_days" in payload:
        merged["data"]["retention_days"] = merged["retention_days"]
    if "protection" not in payload and "backup_target" in payload:
        backup_target = merged["backup_target"]
        merged["protection"]["offsite_kind"] = (
            backup_target if backup_target in _OFFSITE_KINDS else "none")
        merged["protection"]["enabled"] = merged["protection"]["offsite_kind"] != "none"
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


APPLY_LISTENER_MIN_PORT = 1024


def apply_to_config(draft: dict[str, Any],
                    config_path: str | Path) -> dict[str, Any]:
    """Merge the safe intent of a saved draft into the live config.

    Network/TLS values that could lock the operator out (non-loopback
    listener, privileged port, certificate paths) stay with the installer and
    are reported as skipped. The merged config is validated before it
    replaces the live file, a private backup is kept, and the draft is
    cleared on success.
    """
    import ipaddress
    from . import config as config_mod

    if not isinstance(draft, dict) or not draft.get("configured"):
        raise ValueError("no saved setup draft to apply")
    tls = draft.get("tls") if isinstance(draft.get("tls"), dict) else {}
    data = draft.get("data") if isinstance(draft.get("data"), dict) else {}

    path = Path(config_path).expanduser()
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read server config: {exc}") from exc
    if not isinstance(cfg, dict):
        raise ValueError("server config must be a JSON object")

    applied: list[str] = []
    skipped: list[str] = []

    days = data.get("retention_days")
    if days is not None:
        try:
            days = int(days)
        except (TypeError, ValueError):
            days = 0
        if MIN_RETENTION_DAYS <= days <= MAX_RETENTION_DAYS:
            cfg.setdefault("storage", {})["retention_days"] = days
            applied.append(f"storage.retention_days={days}")
        else:
            skipped.append("retention_days is out of range")

    backend = str(data.get("storage_backend") or "").strip().lower()
    if backend:
        if backend in ("sqlite", "postgres"):
            cfg.setdefault("storage", {})["backend"] = backend
            applied.append(f"storage.backend={backend}")
        else:
            skipped.append(f"storage backend {backend!r} is not applied here")

    hostname = str(tls.get("hostname") or "").strip()
    if hostname:
        cfg.setdefault("web", {})["canonical_host"] = hostname
        applied.append(f"web.canonical_host={hostname}")

    host = str(tls.get("listen_host") or "").strip()
    try:
        port = int(tls.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if host or port:
        try:
            loopback = ipaddress.ip_address(host).is_loopback if host else False
        except ValueError:
            loopback = host == "localhost"
        if loopback and port >= APPLY_LISTENER_MIN_PORT:
            cfg["http_listen"] = f"{host}:{port}"
            applied.append(f"http_listen={host}:{port}")
        else:
            skipped.append(
                "listener not changed: a loopback host and port >= 1024 "
                "are required")
    if str(tls.get("cert_path") or "").strip():
        skipped.append("certificate path belongs to `oculi tls`")

    if not applied:
        return {"applied": [], "skipped": skipped,
                "restart_required": False, "backup": None}

    probe = path.with_name(path.name + ".apply-probe")
    # The merged config can hold a DSN password: never create it readable.
    fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(cfg, indent=2) + "\n")
    try:
        config_mod.load(probe)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"the merged config is invalid: {exc}") from exc
    finally:
        probe.unlink(missing_ok=True)

    stamp = time.strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.backup-{stamp}")
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(path.read_bytes())

    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    clear()
    return {"applied": applied, "skipped": skipped,
            "restart_required": True, "backup": str(backup)}
