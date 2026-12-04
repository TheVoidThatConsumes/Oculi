"""Write-only credentials for SMB/S3 protection targets.

Secrets live in the Ocelli state directory, never in ``protection.json`` and
never in a response body.  The API can report whether a secret is present, but
there is deliberately no read-back path through the control plane.
"""
from __future__ import annotations

import json
import os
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
SECRETS_FILE = CONTROL / "protection-credentials.json"

SCHEMA_VERSION = 1
KINDS = ("smb", "s3")
_ALLOWED = {
    "smb": frozenset({"password"}),
    "s3": frozenset({"secret_key"}),
}
_LABEL = {"smb": "password", "s3": "secret_key"}


def _text(value: Any, field: str) -> str:
    text = str(value if value is not None else "")
    if not text:
        raise ValueError(f"{field} cannot be empty")
    if len(text) > 4096:
        raise ValueError(f"{field} is too long")
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError(f"{field} cannot contain control characters")
    return text


def _load(path: Path | None = None) -> dict[str, Any]:
    target = Path(path) if path else SECRETS_FILE
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": SCHEMA_VERSION}
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read protection credentials: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("version") != SCHEMA_VERSION:
        raise ValueError("unsupported protection credentials document")
    return raw


def save(kind: str, credentials: Any, path: Path | None = None) -> dict[str, Any]:
    """Store one write-only secret for ``kind``; never return the secret."""
    kind = str(kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError("kind must be smb or s3")
    if not isinstance(credentials, dict):
        raise ValueError("credentials must be a JSON object")
    allowed = _ALLOWED[kind]
    unknown = set(credentials) - allowed
    if unknown:
        raise ValueError(f"unsupported {kind} credential field: {sorted(unknown)[0]}")
    if not credentials:
        raise ValueError(f"{kind} credentials cannot be empty")
    normalized = {key: _text(value, f"{kind}.{key}")
                  for key, value in credentials.items()}
    target = Path(path) if path else SECRETS_FILE
    try:
        document = _load(target)
    except ValueError:
        document = {"version": SCHEMA_VERSION}
    record = document.get(kind) if isinstance(document.get(kind), dict) else {}
    record.update(normalized)
    record["updated"] = time.time()
    document[kind] = record
    document["version"] = SCHEMA_VERSION
    _write_atomic(target, document)
    return status(kind, path)


def status(kind: str | None = None, path: Path | None = None) -> dict[str, Any]:
    """Return presence flags, never the stored values."""
    try:
        document = _load(path)
    except ValueError:
        document = {"version": SCHEMA_VERSION}

    def one(name: str) -> dict[str, Any]:
        record = document.get(name) if isinstance(document.get(name), dict) else {}
        return {_LABEL[name]: bool(record.get(_LABEL[name]))}

    if kind is not None:
        name = str(kind).strip().lower()
        if name not in KINDS:
            raise ValueError("kind must be smb or s3")
        return one(name)
    return {name: one(name) for name in KINDS}


def get(kind: str, path: Path | None = None) -> dict[str, str]:
    """Internal read path for a transport adapter; never expose over HTTP."""
    name = str(kind or "").strip().lower()
    if name not in KINDS:
        raise ValueError("kind must be smb or s3")
    document = _load(path)
    record = document.get(name) if isinstance(document.get(name), dict) else {}
    return {key: str(record[key]) for key in _ALLOWED[name] if record.get(key)}


def clear(path: Path | None = None) -> bool:
    target = Path(path) if path else SECRETS_FILE
    try:
        target.unlink()
        return True
    except FileNotFoundError:
        return False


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
