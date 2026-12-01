"""Authentication + role-based access control for ocelli-server.

Stdlib-only, offline. Passwords are hashed with PBKDF2-HMAC-SHA256. Sessions
are opaque random tokens (in-memory; optional persistence is not required for
a self-hosted single-box deployment). Roles map to actions; ``admin`` is ``*``.

Auth is only *enforced* when at least one user is configured (or `require_auth`
is true); a single-user localhost box stays usable, and mTLS (`tls.client_auth`)
remains available independently at the TLS layer.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any

ROLES = ("admin", "analyst", "viewer", "agent")

# action sets per role. admin gets everything.
ROLE_ACTIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "analyst": {"read", "ingest", "alert_ack", "save_search", "search"},
    "viewer": {"read", "search"},
    "agent": {"ingest"},
}

_PBKDF2_ITERS = 200_000


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), _PBKDF2_ITERS
    ).hex()
    return digest, salt


def verify_password(password: str, digest: str, salt: str) -> bool:
    try:
        computed, _ = hash_password(password, salt)
    except ValueError:
        return False
    return hmac.compare_digest(computed, digest)


class Auth:
    def __init__(self, users_file: str | Path | None = None, require_auth: bool = False):
        self.users_file = Path(users_file) if users_file else None
        self.require_auth = require_auth
        self._users: dict[str, dict[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self.reload_users()

    def reload_users(self) -> None:
        self._users = {}
        if self.users_file and self.users_file.exists():
            try:
                data = json.loads(self.users_file.read_text())
                items = data if isinstance(data, list) else data.get("users", [])
                for u in items:
                    if "username" in u:
                        self._users[u["username"]] = u
            except (json.JSONDecodeError, OSError):
                pass

    @property
    def has_users(self) -> bool:
        return bool(self._users)

    @property
    def enforced(self) -> bool:
        return self.require_auth or self.has_users

    def authenticate(self, username: str, password: str) -> str | None:
        """Return a session token on success, None on failure."""
        u = self._users.get(username)
        if not u:
            return None
        if not verify_password(password, u.get("hash", ""), u.get("salt", "")):
            return None
        token = secrets.token_urlsafe(32)
        self._sessions[token] = {
            "username": username,
            "role": u.get("role", "viewer"),
            "created": time.time(),
        }
        return token

    def logout(self, token: str) -> None:
        self._sessions.pop(token, None)

    def session(self, token: str | None) -> dict[str, Any] | None:
        if not token:
            return None
        s = self._sessions.get(token)
        if s:
            return s
        # Persistent API tokens (agent ships, long-lived integrations).
        for u in self._users.values():
            if token in (u.get("tokens") or []):
                return {
                    "username": u["username"],
                    "role": u.get("role", "viewer"),
                    "created": 0.0,
                    "persistent": True,
                }
        return None

    def issue_token(self, username: str) -> str:
        """Create and persist a non-expiring API token for ``username``."""
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        token = secrets.token_urlsafe(32)
        u.setdefault("tokens", []).append(token)
        self.save_users()
        return token

    def set_password(self, username: str, password: str) -> None:
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        digest, salt = hash_password(password)
        u["hash"], u["salt"] = digest, salt
        self.save_users()

    def authorized(self, token: str | None, action: str) -> bool:
        """If auth isn't enforced, allow. Otherwise check session + role."""
        if not self.enforced:
            return True
        s = self.session(token)
        if not s:
            return False
        actions = ROLE_ACTIONS.get(s.get("role", "viewer"), set())
        return "*" in actions or action in actions

    def list_users(self) -> list[dict[str, Any]]:
        return [
            {"username": u["username"], "role": u.get("role", "viewer"),
             "tokens": len(u.get("tokens") or [])}
            for u in self._users.values()
        ]

    def add_user(self, username: str, password: str, role: str = "viewer") -> None:
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        digest, salt = hash_password(password)
        self._users[username] = {"username": username, "hash": digest, "salt": salt, "role": role}

    def save_users(self) -> None:
        if not self.users_file:
            return
        self.users_file.parent.mkdir(parents=True, exist_ok=True)
        self.users_file.write_text(json.dumps(list(self._users.values()), indent=2))


class RateLimiter:
    """In-memory failed-attempt limiter (per key, monotonic clock)."""

    def __init__(self, max_failures: int = 5, window: float = 300.0, block: float = 300.0):
        self.max_failures = max_failures
        self.window = window
        self.block = block
        self._failures: dict[str, list[float]] = {}
        self._blocked: dict[str, float] = {}

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        until = self._blocked.get(key, 0.0)
        if until > now:
            return False, int(until - now) + 1
        return True, 0

    def fail(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        stamps = [t for t in self._failures.get(key, []) if now - t < self.window]
        stamps.append(now)
        if len(stamps) >= self.max_failures:
            self._blocked[key] = now + self.block
            self._failures.pop(key, None)
        else:
            self._failures[key] = stamps

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)
        self._blocked.pop(key, None)
