"""Authentication + role-based access control for oculi-server.

Stdlib-only, offline. Passwords are hashed with PBKDF2-HMAC-SHA256. Optional
per-user TOTP MFA adds a single-use code step after the password; recovery
codes are hashed. Sessions are opaque random tokens (in-memory; optional
persistence is not required for a self-hosted single-box deployment). Roles
map to actions; ``admin`` is ``*``.

Auth is only *enforced* when at least one user is configured (or `require_auth`
is true); a single-user localhost box stays usable, and mTLS (`tls.client_auth`)
remains available independently at the TLS layer.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import threading
import threading
import time
from pathlib import Path
from typing import Any

from . import mfa

ROLES = ("admin", "analyst", "viewer", "agent")

# action sets per role. admin gets everything.
ROLE_ACTIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "analyst": {"read", "alert_ack", "case_edit", "save_search"},
    "viewer": {"read"},
    "agent": {"ingest"},
}

# New passwords use the current OWASP-recommended PBKDF2-SHA256 work factor.
# Existing users created before this change have no ``iterations`` field and
# are verified with the legacy count, then upgraded on the next password set.
_PBKDF2_ITERS = 600_000
_LEGACY_PBKDF2_ITERS = 200_000

_USERNAME_MAX = 200
_TENANT_MAX = 64


def validate_username(username: str) -> str:
    """Validate a local/SCIM username without excluding email principals."""
    text = str(username or "")
    if not text:
        raise ValueError("username is required")
    if len(text) > _USERNAME_MAX:
        raise ValueError(f"username must be at most {_USERNAME_MAX} characters")
    if text != text.strip():
        raise ValueError("username cannot have leading or trailing whitespace")
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in text):
        raise ValueError("username cannot contain whitespace or control characters")
    return text


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    return role


def validate_tenant(tenant: str | None) -> str:
    text = str(tenant or "default").strip() or "default"
    if len(text) > _TENANT_MAX:
        raise ValueError(f"tenant must be at most {_TENANT_MAX} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("tenant cannot contain control characters")
    return text


def hash_password(password: str, salt: str | None = None,
                  iterations: int = _PBKDF2_ITERS) -> tuple[str, str]:
    if not isinstance(password, str) or len(password) > 1024:
        raise ValueError("password must be a string of at most 1024 characters")
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), int(iterations)
    ).hex()
    return digest, salt


def verify_password(password: str, digest: str, salt: str,
                    iterations: int = _PBKDF2_ITERS) -> bool:
    try:
        computed, _ = hash_password(password, salt, iterations)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(computed, digest)


def hash_token(token: str) -> str:
    return "sha256:" + hashlib.sha256(token.encode()).hexdigest()


def token_matches(stored: str, token: str) -> bool:
    if stored.startswith("sha256:"):
        return hmac.compare_digest(stored[7:], hashlib.sha256(token.encode()).hexdigest())
    return hmac.compare_digest(stored, token)


class Auth:
    def __init__(self, users_file: str | Path | None = None,
                 require_auth: bool = False, session_ttl: int = 86400,
                 allow_external: bool = False):
        self.users_file = Path(users_file) if users_file else None
        self.require_auth = require_auth
        self.allow_external = bool(allow_external)
        self.session_ttl = int(session_ttl)
        self._users: dict[str, dict[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        # Sessions survive a restart. The file stores only SHA-256 digests of
        # the bearer tokens, so a leaked file cannot be replayed as a login.
        self._sessions_file = (
            self.users_file.parent / "sessions.json"
            if self.users_file else None)
        self._persisted: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._mfa_lock = threading.Lock()
        self.load_error: str | None = None
        self._users_mtime_ns: int | None = None
        self._credentials: dict[str, tuple] = {}
        # Hash -> username index for persistent API tokens, so an unknown
        # bearer token does not force an O(users x tokens) sha256 scan per
        # request. Rebuilt on reload/save.
        self._token_index: dict[str, str] = {}
        self.reload_users()
        self._load_sessions()

    @staticmethod
    def _session_key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def _load_sessions(self) -> None:
        if not self._sessions_file:
            return
        try:
            raw = json.loads(self._sessions_file.read_text())
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        now = time.time()
        for key, record in raw.items():
            if not isinstance(record, dict):
                continue
            if (self.session_ttl > 0
                    and now - float(record.get("created", 0)) > self.session_ttl):
                continue
            self._persisted[key] = record

    def _save_sessions(self) -> None:
        if not self._sessions_file:
            return
        with self._lock:
            now = time.time()
            data = {
                key: record for key, record in self._persisted.items()
                if self.session_ttl <= 0
                or now - float(record.get("created", 0)) <= self.session_ttl
            }
            self._persisted = data
            tmp = self._sessions_file.with_name(
                self._sessions_file.name + ".tmp")
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "w") as fh:
                        json.dump(data, fh, sort_keys=True)
                except Exception:
                    os.close(fd)
                    raise
                os.replace(tmp, self._sessions_file)
            except OSError:
                try:
                    tmp.unlink()
                except OSError:
                    pass

    def _remember_session(self, token: str,
                          record: dict[str, Any]) -> None:
        self._sessions[token] = record
        self._persisted[self._session_key(token)] = record
        self._save_sessions()

    def _drop_session(self, token: str) -> None:
        self._sessions.pop(token, None)
        self._persisted.pop(self._session_key(token), None)

    def reload_if_changed(self) -> None:
        """Reload users.json after a CLI password/user/token change.

        The server is long-running while `oculi user` edits the file from a
        separate process.  Without this, a just-reset password keeps failing
        until the service is restarted.
        """
        if not self.users_file:
            return
        try:
            st = self.users_file.stat()
        except OSError:
            return
        if self._users_mtime_ns == st.st_mtime_ns:
            return
        before = dict(self._credentials)
        self.reload_users()
        changed = {
            name for name in before.keys() | self._credentials.keys()
            if before.get(name) != self._credentials.get(name)
        }
        # A password/role/MFA change must not leave older browser sessions for
        # that user authenticated against the previous credentials.  Internal
        # MFA step updates also touch users.json but do not change identity.
        def _external_stale(record: dict[str, Any]) -> bool:
            # An external session is governed by its IdP subject: end it only
            # when the account mapped to that subject is disabled, re-roled, or
            # re-tenanted. An unmapped subject is not itself stale: it is the
            # normal state for an external login whose subject has no SCIM
            # mapping (see external_login). A same-named local account is
            # deliberately not inherited.
            subject = str(record.get("subject") or "")
            if not subject:
                return False
            for candidate in self._users.values():
                ext = candidate.get("external_id")
                if ext and hmac.compare_digest(str(ext), subject):
                    return bool(candidate.get("disabled")) or (
                        candidate.get("role") != record.get("role")
                        or candidate.get("tenant") != record.get("tenant"))
            return False

        dropped = False
        for token, session in list(self._sessions.items()):
            if session.get("external"):
                if _external_stale(session):
                    self._drop_session(token)
                    dropped = True
                continue
            if session.get("username") in changed:
                self._drop_session(token)
                dropped = True
        # Sessions persisted by an earlier process hold the same authority as
        # in-memory sessions. A role/tenant/password/MFA change must sweep them
        # too, or a persisted-but-not-yet-loaded session keeps its old state.
        for key, record in list(self._persisted.items()):
            if record.get("external"):
                if _external_stale(record):
                    self._persisted.pop(key, None)
                    dropped = True
                continue
            if record.get("username") in changed:
                self._persisted.pop(key, None)
                dropped = True
        if dropped:
            self._save_sessions()

    def reload_users(self) -> None:
        """Load users, recording a configuration error instead of silently
        clearing authentication.

        A missing file is allowed for first-run/bootstrap.  A file that exists
        but cannot be read or parsed must fail closed: treating it as "no users"
        would disable RBAC and expose the SIEM.
        """
        self._users = {}
        self._credentials = {}
        self.load_error = None
        self._users_mtime_ns = None
        if not self.users_file or not self.users_file.exists():
            return
        try:
            self._users_mtime_ns = self.users_file.stat().st_mtime_ns
        except OSError:
            pass
        try:
            os.chmod(self.users_file, 0o600)
        except OSError:
            pass
        try:
            data = json.loads(self.users_file.read_text())
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                items = data.get("users", [])
            else:
                raise ValueError("users file must be a JSON array or object")
            if not isinstance(items, list):
                raise ValueError("users file 'users' value must be an array")
            for u in items:
                if isinstance(u, dict) and u.get("username"):
                    self._users[str(u["username"])] = u
            self._credentials = {
                str(u["username"]): (
                    u.get("hash"), u.get("salt"), u.get("iterations"),
                    u.get("role", "viewer"),
                    u.get("tenant", "default"),
                    bool(u.get("disabled")),
                    bool((u.get("mfa") or {}).get("enabled")),
                )
                for u in self._users.values()
            }
            self._rebuild_token_index()
        except (json.JSONDecodeError, OSError, ValueError) as exc:
            self.load_error = f"cannot load users file {self.users_file}: {exc}"

    def _rebuild_token_index(self) -> None:
        """Map each persisted token hash to its owning username."""
        index: dict[str, str] = {}
        for u in self._users.values():
            name = str(u["username"])
            for stored in (u.get("tokens") or []):
                s = str(stored)
                # New tokens are stored as "sha256:<hex>". Legacy plaintext
                # tokens (pre-hash) are keyed by their hash so the same
                # O(1) lookup works for both.
                index[s if s.startswith("sha256:") else hash_token(s)] = name
        self._token_index = index

    @property
    def has_users(self) -> bool:
        return bool(self._users)

    @property
    def enforced(self) -> bool:
        # A configured file that exists means the operator intends auth to be
        # active, even if it is empty or malformed.  Missing files are allowed
        # only for first-run setup unless require_auth is set.
        return (
            self.require_auth
            or self.has_users
            or bool(self.users_file and self.users_file.exists())
        )

    @property
    def startup_error(self) -> str | None:
        """Return a fatal startup reason, or None when auth is usable."""
        if self.load_error:
            return self.load_error
        if self.enforced and not self.has_users and not self.allow_external:
            return (
                "authentication is enforced but no users exist; "
                f"run `oculi user add --username admin --role admin` "
                f"with --users-file {self.users_file} and restart"
            )
        return None

    def authenticate(self, username: str, password: str,
                     otp: str | None = None) -> str | None:
        """Return a session token on success, None on failure."""
        return self.authenticate_ex(username, password, otp)[1]

    def authenticate_ex(self, username: str, password: str,
                        otp: str | None = None) -> tuple[str, str | None]:
        """Authenticate and distinguish MFA states.

        Returns ``(status, token)`` where status is ``ok``,
        ``invalid_credentials``, ``mfa_required`` or ``invalid_otp``.
        A missing OTP after a valid password is not a failed attempt.
        """
        self.reload_if_changed()
        u = self._users.get(username)
        if not u or u.get("disabled"):
            return "invalid_credentials", None
        current_iterations = int(u.get("iterations", _LEGACY_PBKDF2_ITERS))
        if not verify_password(
            password, u.get("hash", ""), u.get("salt", ""), current_iterations
        ):
            return "invalid_credentials", None
        if current_iterations < _PBKDF2_ITERS:
            # Transparently upgrade legacy hashes on successful login.
            digest, salt = hash_password(password)
            u["hash"], u["salt"] = digest, salt
            u["iterations"] = _PBKDF2_ITERS
            self.save_users()
        record = u.get("mfa") or {}
        if record.get("enabled"):
            if not otp:
                return "mfa_required", None
            with self._mfa_lock:
                # Re-read in case a CLI update replaced our cached user.
                u = self._users.get(username) or u
                record = u.get("mfa") or {}
                try:
                    step = mfa.verify(str(record.get("secret", "")), otp)
                except Exception:
                    step = None
                if step is not None and step > int(record.get("last_step", -1)):
                    record["last_step"] = step
                    u["mfa"] = record
                    self.save_users()
                else:
                    recovery = list(record.get("recovery") or [])
                    index = mfa.match_recovery(recovery, otp)
                    if index is None:
                        return "invalid_otp", None
                    recovery.pop(index)
                    record["recovery"] = recovery
                    u["mfa"] = record
                    self.save_users()
        token = secrets.token_urlsafe(32)
        self._remember_session(token, {
            "username": username,
            "role": u.get("role", "viewer"),
            "tenant": u.get("tenant", "default"),
            "created": time.time(),
            "mfa": bool(record.get("enabled")),
        })
        return "ok", token

    def external_login(self, username: str, role: str = "viewer",
                       tenant: str = "default", *, subject: str | None = None,
                       sid: str | None = None) -> str:
        """Create an in-memory session for an externally authenticated user.

        OIDC/SAML users are not written to users.json; the identity provider
        owns their credentials and lifecycle.  If SCIM has provisioned the
        user locally, its role/tenant/disabled state is authoritative so
        deprovisioning takes effect immediately.
        """
        username = str(username)[:200]
        # External identities are mapped only by an explicit subject. Matching
        # on preferred_username lets an IdP user named "admin" inherit a local
        # breakglass admin account (and its MFA policy).
        local = None
        if subject:
            for candidate in self._users.values():
                mapped = candidate.get("external_id")
                if mapped and hmac.compare_digest(str(mapped), str(subject)):
                    local = candidate
                    break
        if local:
            if local.get("disabled"):
                raise ValueError("user is disabled")
            username = str(local.get("username") or username)[:200]
            role = local.get("role", role)
            tenant = local.get("tenant", tenant)
        else:
            # No subject mapping: still honour a disabled account with the same
            # name (deprovisioning). Its role is deliberately not inherited.
            same = self._users.get(username)
            if same is not None and same.get("disabled"):
                raise ValueError("user is disabled")
        if role not in ROLES:
            role = "viewer"
        token = secrets.token_urlsafe(32)
        self._remember_session(token, {
            "username": username,
            "role": role,
            "tenant": str(tenant or "default")[:64],
            "created": time.time(),
            "mfa": False,
            "external": True,
            "subject": str(subject)[:200] if subject else None,
            "sid": str(sid)[:200] if sid else None,
        })
        return token

    def logout_external(self, *, subject: str | None = None,
                        sid: str | None = None) -> int:
        """Revoke external sessions by OIDC subject or session id."""
        if not subject and not sid:
            return 0
        removed = 0
        for token, session in list(self._sessions.items()):
            if not session.get("external"):
                continue
            if ((subject and session.get("subject") == subject)
                    or (sid and session.get("sid") == sid)):
                self._drop_session(token)
                removed += 1
        for key, record in list(self._persisted.items()):
            if not record.get("external"):
                continue
            if ((subject and record.get("subject") == subject)
                    or (sid and record.get("sid") == sid)):
                self._persisted.pop(key, None)
                removed += 1
        if removed:
            self._save_sessions()
        return removed

    def upsert_scim_user(self, username: str, role: str = "viewer",
                         tenant: str = "default", *, active: bool = True,
                         email: str | None = None,
                         external_id: str | None = None) -> dict[str, Any]:
        """Create/update a SCIM-provisioned user without a usable password.

        SSO remains the credential path; the random hash makes local password
        login impossible until an operator sets one explicitly.
        """
        username = validate_username(username)
        role = validate_role(role)
        tenant = validate_tenant(tenant)
        email = (str(email).strip()[:320] if email else None)
        external_id = (str(external_id).strip()[:200]
                       if external_id is not None else None)
        if external_id and any(ord(c) < 32 or ord(c) == 127
                               for c in external_id):
            raise ValueError("external_id cannot contain control characters")
        u = self._users.get(username)
        old_external_id = u.get("external_id") if u is not None else None
        if u is None:
            digest, salt = hash_password(secrets.token_urlsafe(32))
            u = {
                "username": username, "hash": digest, "salt": salt,
                "iterations": _PBKDF2_ITERS, "role": role,
                "tenant": tenant, "source": "scim",
            }
            self._users[username] = u
        u["role"] = role
        u["tenant"] = tenant
        u["email"] = email
        if external_id:
            u["external_id"] = external_id
        u["disabled"] = not active
        u["source"] = "scim"
        self._credentials[username] = (
            u.get("hash"), u.get("salt"), u.get("iterations"),
            u.get("role", "viewer"), u.get("tenant", "default"),
            bool(u.get("disabled")),
            bool((u.get("mfa") or {}).get("enabled")),
        )
        if old_external_id and old_external_id != u.get("external_id"):
            # Subject reassigned (or removed): revoke sessions bound to the
            # previous subject so a recycled IdP subject cannot keep
            # authorizing as this account.
            self.logout_external(subject=str(old_external_id))
        if not active:
            self._clear_sessions(username)
            # Deactivating revokes persistent tokens; re-activation must not
            # restore them.
            u["tokens"] = []
        self.save_users()
        return self.scim_user(username)

    def scim_user(self, username: str) -> dict[str, Any]:
        u = self._users.get(username)
        if not u:
            raise KeyError(username)
        return {
            "username": u["username"],
            "role": u.get("role", "viewer"),
            "tenant": u.get("tenant", "default"),
            "active": not bool(u.get("disabled")),
            "email": u.get("email"),
            "external_id": u.get("external_id"),
        }

    def prepare_mfa(self, username: str) -> tuple[str, str, list[str]]:
        """Generate enrollment values without enabling MFA.

        Nothing is persisted until :meth:`confirm_mfa`, so an operator can
        store the recovery codes first and an aborted enrollment leaves no
        half-enabled factor behind.
        """
        username = validate_username(username)
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        if (u.get("mfa") or {}).get("enabled"):
            raise ValueError("MFA is already enabled for that user")
        secret = mfa.new_secret()
        codes = mfa.new_recovery_codes()
        return secret, mfa.provisioning_uri(username, secret), codes

    def confirm_mfa(self, username: str, secret: str,
                    codes: list[str]) -> None:
        """Persist a prepared enrollment after the codes were stored."""
        username = validate_username(username)
        mfa.code_at(str(secret))  # rejects a malformed secret
        clean = [str(c).strip() for c in (codes or []) if str(c).strip()]
        if not clean:
            raise ValueError("at least one recovery code is required")
        with self._lock:
            u = self._users.get(username)
            if not u:
                raise ValueError(f"no such user: {username}")
            if (u.get("mfa") or {}).get("enabled"):
                raise ValueError("MFA is already enabled for that user")
            previous = u.get("mfa")
            u["mfa"] = {
                "enabled": True,
                "secret": str(secret),
                "last_step": -1,
                "recovery": [mfa.hash_recovery(code) for code in clean],
            }
            try:
                self.save_users()
            except Exception:
                if previous is None:
                    u.pop("mfa", None)
                else:
                    u["mfa"] = previous
                raise
            self._clear_sessions(username)

    def enable_mfa(self, username: str) -> tuple[str, str, list[str]]:
        """Enable TOTP for a user and return secret, URI and recovery codes.

        This is the CLI/API contract.  HTTP/API callers should use
        :meth:`enroll_mfa`, which returns the same one-time values as a named
        object.  Enabling MFA invalidates every existing browser session.
        """
        secret, uri, codes = self.prepare_mfa(username)
        self.confirm_mfa(username, secret, codes)
        return secret, uri, codes

    def enroll_mfa(self, username: str) -> dict[str, Any]:
        """API-friendly MFA enrollment.

        Returns the base32 secret, provisioning URI and recovery codes exactly
        once.  Neither the secret nor the codes are returned by status/list
        calls after this point.
        """
        username = validate_username(username)
        secret, uri, codes = self.enable_mfa(username)
        return {
            "username": username,
            "enabled": True,
            "secret": secret,
            "provisioning_uri": uri,
            "recovery_codes": codes,
        }

    def disable_mfa(self, username: str) -> None:
        username = validate_username(username)
        with self._lock:
            u = self._users.get(username)
            if not u:
                raise ValueError(f"no such user: {username}")
            if not (u.get("mfa") or {}).get("enabled"):
                raise ValueError("MFA is not enabled for that user")
            previous = u.pop("mfa", None)
            try:
                self.save_users()
            except Exception:
                if previous is not None:
                    u["mfa"] = previous
                raise
            self._clear_sessions(username)

    def regenerate_recovery(self, username: str) -> list[str]:
        username = validate_username(username)
        with self._lock:
            u = self._users.get(username)
            if not u:
                raise ValueError(f"no such user: {username}")
            record = u.get("mfa") or {}
            if not record.get("enabled"):
                raise ValueError("MFA is not enabled for that user")
            previous = list(record.get("recovery") or [])
            codes = mfa.new_recovery_codes()
            record["recovery"] = [mfa.hash_recovery(code) for code in codes]
            u["mfa"] = record
            try:
                self.save_users()
            except Exception:
                record["recovery"] = previous
                u["mfa"] = record
                raise
            # A recovery-code rotation is a credential change: force a fresh
            # login rather than leaving older browser sessions authenticated.
            self._clear_sessions(username)
            return codes

    def mfa_status(self, username: str) -> dict[str, Any]:
        username = validate_username(username)
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        record = u.get("mfa") or {}
        return {
            "enabled": bool(record.get("enabled")),
            "recovery_codes": len(record.get("recovery") or []),
        }

    def logout(self, token: str) -> None:
        if token and self._session_key(token) in self._persisted:
            self._drop_session(token)
            self._save_sessions()
        else:
            self._sessions.pop(token, None)

    def session(self, token: str | None) -> dict[str, Any] | None:
        if not token:
            return None
        self.reload_if_changed()
        s = self._sessions.get(token)
        if not s:
            # A session persisted by an earlier process is loaded lazily.
            record = self._persisted.get(self._session_key(token))
            if record is not None:
                user = self._users.get(str(record.get("username") or ""))
                if record.get("external"):
                    stale = (user is not None and user.get("disabled"))
                else:
                    # A persisted session is re-validated against the current
                    # user on every access, so a role/tenant/MFA change that
                    # happened in another process (CLI) invalidates it here.
                    stale = (user is None or user.get("disabled")
                             or user.get("role", "viewer") != record.get("role")
                             or user.get("tenant", "default") != record.get(
                                 "tenant", "default")
                             or bool((user.get("mfa") or {}).get("enabled"))
                                != bool(record.get("mfa")))
                if stale:
                    self._persisted.pop(self._session_key(token), None)
                    self._save_sessions()
                else:
                    self._sessions[token] = s = record
        if s:
            if (self.session_ttl > 0
                    and time.time() - float(s.get("created", 0)) > self.session_ttl):
                self._drop_session(token)
                self._save_sessions()
                return None
            return s
        # Persistent API tokens (agent ships, long-lived integrations).
        # Looked up by hash index: an unknown bearer token must not force an
        # O(users x tokens) sha256 scan on every request.
        uname = self._token_index.get(hash_token(token))
        if uname:
            u = self._users.get(uname)
            if u and not u.get("disabled"):
                return {
                    "username": u["username"],
                    "role": u.get("role", "viewer"),
                    "tenant": u.get("tenant", "default"),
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
        u.setdefault("tokens", []).append(hash_token(token))
        self.save_users()
        return token

    def _enabled_admins(self, excluding: str | None = None) -> int:
        return sum(
            1 for name, candidate in self._users.items()
            if name != excluding
            and candidate.get("role") == "admin"
            and not candidate.get("disabled")
        )

    def update_user(self, username: str, *, role: str | None = None,
                    tenant: str | None = None, email: str | None = None,
                    display_name: str | None = None,
                    disabled: bool | None = None) -> dict[str, Any]:
        username = validate_username(username)
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        new_role = validate_role(role) if role is not None else u.get("role")
        new_tenant = validate_tenant(tenant) if tenant is not None else None
        new_disabled = bool(disabled) if disabled is not None else bool(
            u.get("disabled"))
        if (u.get("role") == "admin" and not u.get("disabled")
                and (new_role != "admin" or new_disabled)
                and self._enabled_admins(excluding=username) == 0):
            raise ValueError("cannot remove the last enabled admin")
        identity_changed = bool(
            (role is not None and new_role != u.get("role"))
            or (new_tenant is not None
                and new_tenant != u.get("tenant", "default"))
        )
        if role is not None:
            u["role"] = new_role
        if tenant is not None:
            u["tenant"] = new_tenant
        if email is not None:
            u["email"] = str(email).strip()[:320]
        if display_name is not None:
            u["display_name"] = str(display_name).strip()[:200]
        if disabled is not None:
            u["disabled"] = new_disabled
            if new_disabled:
                if u.get("external_id"):
                    self.logout_external(subject=str(u["external_id"]))
                self._clear_sessions(username)
                # Disabling revokes persistent tokens; re-enabling must not
                # restore them.
                u["tokens"] = []
        if identity_changed:
            # A role or tenant change invalidates existing sessions so the new
            # scope takes effect immediately.
            self._clear_sessions(username)
        self.save_users()
        return self.scim_user(username)

    def set_password(self, username: str, password: str,
                     revoke_tokens: bool = False) -> None:
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        digest, salt = hash_password(password)
        u["hash"], u["salt"] = digest, salt
        u["iterations"] = _PBKDF2_ITERS
        # A password change invalidates existing browser sessions for that
        # user.  Persistent agent/integration tokens are explicit credentials;
        # an operator can revoke them too when responding to compromise.
        if u.get("external_id"):
            self.logout_external(subject=str(u["external_id"]))
        self._clear_sessions(username)
        if revoke_tokens:
            u["tokens"] = []
        self.save_users()

    def _clear_sessions(self, username: str) -> int:
        removed = 0
        for token, session in list(self._sessions.items()):
            if session.get("username") == username:
                self._drop_session(token)
                removed += 1
        # Sessions persisted by an earlier process hold the same authority.
        for key, record in list(self._persisted.items()):
            if record.get("username") == username:
                self._persisted.pop(key, None)
                removed += 1
        if removed:
            self._save_sessions()
        return removed

    def set_disabled(self, username: str, disabled: bool = True) -> None:
        username = validate_username(username)
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        if (disabled and u.get("role") == "admin" and not u.get("disabled")
                and self._enabled_admins(excluding=username) == 0):
            raise ValueError("cannot disable the last enabled admin")
        u["disabled"] = bool(disabled)
        if disabled:
            if u.get("external_id"):
                self.logout_external(subject=str(u["external_id"]))
            self._clear_sessions(username)
            u["tokens"] = []
        self.save_users()

    def delete_user(self, username: str, *,
                    actor: str | None = None) -> dict[str, Any]:
        """Delete a local account and invalidate its sessions/tokens.

        Safeguards: the account must exist, the server refuses to remove the
        last enabled ``admin``, and an API caller that identifies itself as the
        target is refused as a self-delete.  ``users.json`` is replaced
        atomically by :meth:`save_users`.
        """
        username = validate_username(username)
        with self._lock:
            u = self._users.get(username)
            if not u:
                raise ValueError(f"no such user: {username}")
            if actor is not None and str(actor) == username:
                raise ValueError("cannot delete your own account")
            if (u.get("role") == "admin" and not u.get("disabled")):
                enabled_admins = sum(
                    1 for candidate in self._users.values()
                    if candidate.get("role") == "admin"
                    and not candidate.get("disabled")
                )
                if enabled_admins <= 1:
                    raise ValueError("cannot delete the last enabled admin")

            removed = self._users.pop(username)
            previous_credentials = self._credentials.pop(username, None)
            try:
                self.save_users()
            except Exception:
                # Keep the in-memory view consistent with the last durable
                # users.json when the atomic replace fails.
                self._users[username] = removed
                if previous_credentials is not None:
                    self._credentials[username] = previous_credentials
                raise
            revoked = self._clear_sessions(username)
            return {
                "username": username,
                "deleted": True,
                "sessions_revoked": revoked,
            }

    def revoke_token(self, username: str, token: str | None = None) -> int:
        """Remove one token, or all tokens when token is None."""
        u = self._users.get(username)
        if not u:
            raise ValueError(f"no such user: {username}")
        tokens = list(u.get("tokens") or [])
        if token is None:
            removed = len(tokens)
            u["tokens"] = []
        else:
            u["tokens"] = [t for t in tokens if not token_matches(t, token)]
            removed = len(tokens) - len(u["tokens"])
            if removed == 0:
                raise ValueError("token not found for that user")
        self.save_users()
        return removed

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
             "tenant": u.get("tenant", "default"),
             "tokens": len(u.get("tokens") or []),
             "mfa": bool((u.get("mfa") or {}).get("enabled")),
             "disabled": bool(u.get("disabled"))}
            for u in self._users.values()
        ]

    def add_user(self, username: str, password: str, role: str = "viewer",
                 tenant: str = "default", *, replace: bool = False) -> None:
        username = validate_username(username)
        role = validate_role(role)
        tenant = validate_tenant(tenant)
        existing = self._users.get(username)
        if existing is not None and not replace:
            raise ValueError(f"user already exists: {username}")
        if (existing is not None
                and existing.get("role") == "admin"
                and not existing.get("disabled")
                and role != "admin"
                and self._enabled_admins(excluding=username) == 0):
            raise ValueError("cannot remove the last enabled admin")
        digest, salt = hash_password(password)
        self._users[username] = {
            "username": username, "hash": digest, "salt": salt,
            "iterations": _PBKDF2_ITERS, "role": role,
            "tenant": tenant,
        }

    def save_users(self) -> None:
        if not self.users_file:
            return
        self.users_file.parent.mkdir(parents=True, exist_ok=True)
        # Unique temp name: the server may persist an MFA step while a CLI
        # process is changing a password in the same directory.
        tmp = self.users_file.with_name(
            f".{self.users_file.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        )
        # Never persist a newly issued token in plaintext.  Existing legacy
        # tokens are converted on the next save and remain usable via the
        # compatibility matcher until then.
        for u in self._users.values():
            u["tokens"] = [
                t if str(t).startswith("sha256:") else hash_token(str(t))
                for t in (u.get("tokens") or [])
            ]
        self._rebuild_token_index()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(list(self._users.values()), indent=2))
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.users_file)
            os.chmod(self.users_file, 0o600)
            try:
                dir_fd = os.open(self.users_file.parent, os.O_RDONLY)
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


class TokenBucketLimiter:
    """Small in-memory token bucket for HTTP request rate limiting.

    Keys are caller-selected (normally client IP + route class).  This is a
    process-local abuse control, not a distributed quota; a reverse proxy must
    still enforce its own limits.
    """

    def __init__(self, per_minute: float = 600, burst: int = 120):
        self.rate = max(0.0, float(per_minute)) / 60.0
        self.burst = max(1, int(burst))
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()
        self._last_prune = 0.0

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        if self.rate <= 0:
            return False, 60
        with self._lock:
            tokens, last = self._buckets.get(key, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + max(0.0, now - last) * self.rate)
            if tokens < 1.0:
                self._buckets[key] = (tokens, now)
                return False, max(1, math.ceil((1.0 - tokens) / self.rate))
            self._buckets[key] = (tokens - 1.0, now)
            # Prune at most once per second: rebuilding the whole dict on every
            # request past the threshold would turn the limiter itself into a
            # per-request O(n) cost under a >10k-source attack.
            if len(self._buckets) > 10_000 and now - self._last_prune > 1.0:
                self._last_prune = now
                cutoff = now - 300
                self._buckets = {
                    k: v for k, v in self._buckets.items() if v[1] >= cutoff
                }
            return True, 0


class RateLimiter:
    """In-memory failed-attempt limiter (per key, monotonic clock)."""

    def __init__(self, max_failures: int = 5, window: float = 300.0, block: float = 300.0):
        self.max_failures = max_failures
        self.window = window
        self.block = block
        self._failures: dict[str, list[float]] = {}
        self._blocked: dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        if len(self._failures) + len(self._blocked) <= 10_000:
            return
        self._failures = {
            k: [t for t in v if now - t < self.window]
            for k, v in self._failures.items()
        }
        self._failures = {k: v for k, v in self._failures.items() if v}
        self._blocked = {k: v for k, v in self._blocked.items() if v > now}

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        key = str(key)[:300]
        with self._lock:
            self._prune(now)
            until = self._blocked.get(key, 0.0)
            if until > now:
                return False, int(until - now) + 1
            return True, 0

    def fail(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        key = str(key)[:300]
        with self._lock:
            stamps = [t for t in self._failures.get(key, []) if now - t < self.window]
            stamps.append(now)
            if len(stamps) >= self.max_failures:
                self._blocked[key] = now + self.block
                self._failures.pop(key, None)
            else:
                self._failures[key] = stamps
            self._prune(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._blocked.pop(key, None)
