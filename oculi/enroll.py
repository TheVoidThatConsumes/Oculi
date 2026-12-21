"""One-time enrollment codes for VPN credentials.

A device opens the stable ``/enroll`` page and redeems a short, unambiguous
code. Only the SHA-256 of each code is stored, entries expire quickly and a
code is single use. The PSK never enters the code or the URL.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
CODE_LEN = 8
DEFAULT_TTL = 600
MAX_TTL = 3600
_LOCK = threading.RLock()


class EnrollError(ValueError):
    """An unknown, expired, used or misdirected enrollment code."""

    def __init__(self, message: str, reason: str = "unknown"):
        super().__init__(message)
        self.reason = reason


def new_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LEN))


def normalize(code: str) -> str:
    return "".join(ch for ch in str(code or "").upper() if ch.isalnum())


def code_hash(code: str) -> str:
    return hashlib.sha256(normalize(code).encode()).hexdigest()


class EnrollStore:
    """Small file-backed store: ``{sha256(code): record}`` at mode 0600."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh, sort_keys=True)
        except Exception:
            os.close(fd)
            raise
        os.replace(tmp, self.path)

    def mint(self, profile_id: str, name: str, *, ttl: int = DEFAULT_TTL,
             ip: str | None = None, kind: str = "",
             now: float | None = None) -> tuple[str, int]:
        """Create a code and return ``(code, expires_at_epoch)``."""
        ttl = max(60, min(int(ttl), MAX_TTL))
        at = time.time() if now is None else float(now)
        code = new_code()
        with _LOCK:
            data = {k: v for k, v in self._load().items()
                    if float((v or {}).get("e", 0)) > at}
            data[code_hash(code)] = {
                "p": str(profile_id), "n": str(name)[:64],
                "e": int(at) + ttl, "i": str(ip) if ip else None,
                "k": str(kind)[:40], "c": False,
            }
            self._save(data)
        return code, int(at) + ttl

    def lookup(self, code: str, *, ip: str | None = None,
               now: float | None = None) -> dict:
        """Validate a code and return its record without consuming it."""
        at = time.time() if now is None else float(now)
        key = code_hash(code)
        with _LOCK:
            data = self._load()
            record = data.get(key)
            if not isinstance(record, dict):
                raise EnrollError("unknown code", "unknown")
            if record.get("c"):
                raise EnrollError("this code was already used", "used")
            if int(record.get("e", 0)) < at:
                data.pop(key, None)
                self._save(data)
                raise EnrollError("this code has expired", "expired")
            if record.get("i") and ip and str(record["i"]) != str(ip):
                raise EnrollError("this code is bound to another address",
                                 "address")
            return dict(record)

    def consume(self, code: str) -> bool:
        """Mark a code used. Returns False when it was already used."""
        key = code_hash(code)
        with _LOCK:
            data = self._load()
            record = data.get(key)
            if not isinstance(record, dict) or record.get("c"):
                return False
            record["c"] = True
            data[key] = record
            self._save(data)
            return True
