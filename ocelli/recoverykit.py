"""One-time download tokens for the encrypted offline recovery kit.

The kit itself is produced by enterprise/free/backup/ocelli-recovery-kit.sh.
This module never reads or returns the kit passphrase; it only hands the
encrypted archive to an authenticated administrator once.
"""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from pathlib import Path
from typing import Any

HOME = Path.home()
BASE = HOME / ".local" / "state" / "ocelli-backup" / "recovery"

_lock = threading.Lock()
_tokens: dict[str, dict[str, Any]] = {}


def latest() -> Path | None:
    if not BASE.is_dir():
        return None
    kits = sorted(BASE.glob("ocelli-recovery-*.tar.gz.gpg"),
                  key=lambda p: p.stat().st_mtime, reverse=True)
    return kits[0] if kits else None


def issue(actor: str, ttl: int = 300) -> dict[str, Any]:
    global _tokens
    kit = latest()
    if kit is None:
        raise FileNotFoundError("no recovery kit has been generated")
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        _tokens = {k: v for k, v in _tokens.items()
                   if v["expires"] > now}
        _tokens[token] = {"path": str(kit), "actor": actor,
                          "expires": now + ttl}
    digest = hashlib.sha256(kit.read_bytes()).hexdigest()
    return {
        "id": kit.name,
        "download_url": f"/api/v1/admin/protection/recovery-kit/{token}",
        "expires": int(now + ttl),
        "sha256": digest,
    }


def consume(token: str, actor: str) -> Path | None:
    now = time.time()
    with _lock:
        item = _tokens.pop(str(token or ""), None)
    if not item or item["expires"] < now or item["actor"] != actor:
        return None
    path = Path(item["path"])
    if not path.is_file():
        return None
    return path
