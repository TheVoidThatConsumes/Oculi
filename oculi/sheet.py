"""Signed capability tokens for device-side VPN sheet delivery.

The token is the only credential a device needs: it names one profile,
expires quickly, and can be bound to one client address. The PSK never
enters the token; the artifact is fetched from Wyrmwood on first view.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

DEFAULT_TTL = 600
MAX_TTL = 3600


class SheetTokenError(ValueError):
    """An invalid, expired or misdirected sheet token."""

    def __init__(self, message: str, reason: str = "invalid"):
        super().__init__(message)
        self.reason = reason


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_key(path: str | Path) -> bytes:
    """Read the signing key, creating it with 0600 on first use."""
    path = Path(path)
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = secrets.token_bytes(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return load_key(path)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    if len(data) < 32:
        raise SheetTokenError(f"sheet signing key is too short: {path}")
    return data


def mint(key: bytes, profile_id: str, name: str, *, ttl: int = DEFAULT_TTL,
         ip: str | None = None, now: float | None = None) -> str:
    ttl = max(30, min(int(ttl), MAX_TTL))
    at = time.time() if now is None else float(now)
    payload = {"p": str(profile_id), "n": str(name)[:64], "e": int(at) + ttl}
    if ip:
        payload["i"] = str(ip)
    body = _b64(json.dumps(payload, separators=(",", ":"),
                          sort_keys=True).encode())
    sig = hmac.new(key, body.encode(), hashlib.sha256).digest()
    return f"{body}.{_b64(sig)}"


def verify(key: bytes, token: str, *, ip: str | None = None,
           now: float | None = None) -> dict:
    try:
        body, sig = str(token or "").split(".", 1)
        expected = hmac.new(key, body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_unb64(sig), expected):
            raise SheetTokenError("invalid sheet token")
        payload = json.loads(_unb64(body))
    except SheetTokenError:
        raise
    except Exception as exc:  # noqa: BLE001 - any decode failure is invalid
        raise SheetTokenError("invalid sheet token") from exc
    if not isinstance(payload, dict) or not payload.get("p") or not payload.get("n"):
        raise SheetTokenError("invalid sheet token")
    now = time.time() if now is None else float(now)
    if int(payload.get("e") or 0) < now:
        raise SheetTokenError("this link has expired", "expired")
    bound = payload.get("i")
    if bound and ip and str(bound) != str(ip):
        raise SheetTokenError("this link is bound to another address",
                              "address")
    return payload
