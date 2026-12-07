"""Offline per-user recovery codes for SSO password resets.

A code is shown once when generated and stored offline by the operator. The
server keeps only a SHA-256 hash, so copying the recovery file does not reveal
a usable credential. This is a breakglass path for deployments without SMTP,
not a replacement for normal identity-provider recovery.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path


def default_path() -> Path:
    return Path.home() / ".config" / "ocelli" / "sso-recovery.json"


def _path(path: str | Path | None = None) -> Path:
    return Path(path).expanduser() if path else default_path()


def _digest(code: str) -> str:
    return "sha256:" + hashlib.sha256(
        str(code or "").strip().encode("utf-8")).hexdigest()


def _read(path: str | Path | None = None) -> dict:
    try:
        data = json.loads(_path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    if data.get("version") != 2 or not isinstance(data.get("users"), dict):
        return {}
    return data


def _key(username: str) -> str:
    return str(username or "").strip().lower()


def _write(target: Path, data: dict) -> None:
    temp = target.with_name(target.name + ".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")
    os.chmod(temp, 0o600)
    os.replace(temp, target)


def status(path: str | Path | None = None,
           username: str | None = None) -> dict:
    data = _read(path)
    users = data.get("users") or {}
    result = {
        "configured": bool(users),
        "users": sorted(users),
        "path": str(_path(path)),
    }
    if username:
        record = users.get(_key(username)) or {}
        result["user"] = {
            "username": _key(username),
            "configured": bool(record.get("hash")),
            "created": record.get("created"),
            "rotated": record.get("rotated"),
        }
    return result


def rotate(path: str | Path | None = None, username: str | None = None,
           code: str | None = None) -> tuple[str, dict]:
    """Replace one user's recovery code and return the plaintext once."""
    key = _key(username)
    if not key:
        raise ValueError("username is required")
    target = _path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    code = str(code or secrets.token_urlsafe(32))
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    data = _read(target)
    users = data.setdefault("users", {})
    previous = users.get(key) or {}
    users[key] = {
        "hash": _digest(code),
        "created": previous.get("created") or now,
        "rotated": now,
    }
    data["version"] = 2
    _write(target, data)
    return code, status(target, key)


def verify(path: str | Path | None, username: str | None,
           code: str | None) -> bool:
    users = _read(path).get("users") or {}
    record = users.get(_key(username)) or {}
    stored = str(record.get("hash") or "")
    if not stored or not code:
        return False
    return hmac.compare_digest(stored, _digest(code))


def disable(path: str | Path | None = None,
            username: str | None = None) -> bool:
    target = _path(path)
    if not username:
        try:
            target.unlink()
            return True
        except FileNotFoundError:
            return False
    data = _read(target)
    users = data.get("users") or {}
    key = _key(username)
    if key not in users:
        return False
    users.pop(key, None)
    if not users:
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        return True
    data["users"] = users
    _write(target, data)
    return True


def consume(path: str | Path | None = None,
            username: str | None = None) -> bool:
    """Invalidate one user's recovery code after a successful reset."""
    return disable(path, username)
