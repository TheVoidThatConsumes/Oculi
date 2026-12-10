"""Small Keycloak Admin REST client for first-party account management.

Ocelli authenticates humans through Keycloak, so password lifecycle belongs to
Keycloak too.  This module talks to a dedicated confidential service-account
client (``auth.oidc.admin``) instead of storing the master-realm admin
password in the server configuration.  The service account only needs the
realm-management roles ``view-users``, ``query-users``, and ``manage-users``.
"""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen


def last_admin_blocked(target: dict, admin_emails: set[str],
                       local_admin_count: int,
                       sso_users: list[dict]) -> bool:
    """True when disabling/deleting this SSO user would remove the last admin.

    Only emails in ``admin_emails`` receive the Ocelli admin role. Local
    enabled admins and other enabled admin-email SSO users keep the deployment
    recoverable.
    """
    if not isinstance(target, dict) or target.get("enabled") is False:
        return False
    email = str(target.get("email") or "").strip().lower()
    if not email or email not in admin_emails:
        return False
    if local_admin_count > 0:
        return False
    target_id = str(target.get("id") or "")
    for user in sso_users or []:
        if not isinstance(user, dict):
            continue
        if str(user.get("id") or "") == target_id:
            continue
        if user.get("enabled") is False:
            continue
        if str(user.get("email") or "").strip().lower() in admin_emails:
            return False
    return True


class KeycloakAdminError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = int(status or 0)


class KeycloakAdmin:
    def __init__(self, oidc_cfg: dict):
        cfg = dict(oidc_cfg or {})
        admin = dict(cfg.get("admin") or {})
        self.enabled = bool(admin.get("enabled"))
        if not self.enabled:
            raise KeycloakAdminError("Keycloak admin API is not enabled")
        self.issuer = str(cfg.get("issuer", "")).rstrip("/")
        self.client_id = str(admin.get("client_id", "")).strip()
        self.secret_file = str(admin.get("client_secret_file", "")).strip()
        self.secret_credential = str(admin.get("client_secret_credential", "")).strip()
        self.credential_file = str(admin.get("client_secret_credential_file", "")).strip()
        self.secret = str(admin.get("client_secret", "")).strip()
        self.timeout = float(admin.get("timeout", 30))
        self.cafile = str(admin.get("cafile") or cfg.get("cafile") or "").strip()
        if not self.issuer or "/realms/" not in self.issuer:
            raise KeycloakAdminError("OIDC issuer must end in /realms/<realm>")
        if not self.client_id:
            raise KeycloakAdminError("auth.oidc.admin.client_id is required")
        if not self.secret and self.secret_file:
            try:
                path = os.path.expandvars(os.path.expanduser(self.secret_file))
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as fh:
                        self.secret = fh.read().strip()
            except OSError as exc:
                raise KeycloakAdminError(
                    f"cannot read Keycloak admin client secret: {exc}") from exc
        if not self.secret and self.secret_credential and self.credential_file:
            try:
                path = os.path.expandvars(os.path.expanduser(self.credential_file))
                out = subprocess.run(
                    ["systemd-creds", "--user", "decrypt",
                     f"--name={self.secret_credential}", path, "-"],
                    check=True, capture_output=True, text=True,
                )
                self.secret = out.stdout.strip()
            except (OSError, subprocess.SubprocessError) as exc:
                raise KeycloakAdminError(
                    f"cannot decrypt Keycloak admin credential: {exc}") from exc
        if not self.secret:
            raise KeycloakAdminError("Keycloak admin client secret is missing")
        root, realm = self.issuer.rsplit("/realms/", 1)
        self.realm = realm.strip("/")
        base = str(admin.get("base_url") or "").rstrip("/")
        if base:
            self.admin_base = f"{base}/admin/realms/{quote(self.realm, safe='')}"
            self.token_url = f"{base}/realms/{quote(self.realm, safe='')}/protocol/openid-connect/token"
        else:
            self.admin_base = f"{root}/admin/realms/{quote(self.realm, safe='')}"
            self.token_url = f"{self.issuer}/protocol/openid-connect/token"
        self._access_token = ""
        self._expires_at = 0.0

    def _check_url(self, url: str) -> str:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        local = host in ("localhost", "127.0.0.1", "::1")
        if parsed.scheme != "https" and not (local and parsed.scheme == "http"):
            raise KeycloakAdminError("Keycloak admin calls require HTTPS")
        return url

    def _ssl_context(self):
        if self.cafile:
            return ssl.create_default_context(cafile=self.cafile)
        return ssl.create_default_context()

    def _read_json(self, req: Request) -> dict:
        try:
            with urlopen(req, timeout=self.timeout,
                         context=self._ssl_context()) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw else {}
        except HTTPError as exc:
            detail = ""
            try:
                payload = json.loads(exc.read().decode() or "{}")
                detail = str(payload.get("error_description")
                             or payload.get("error") or "")[:240]
            except (ValueError, UnicodeDecodeError):
                pass
            raise KeycloakAdminError(
                f"Keycloak admin HTTP {exc.code}"
                + (f": {detail}" if detail else ""), exc.code) from exc
        except KeycloakAdminError:
            raise
        except Exception as exc:
            raise KeycloakAdminError(
                f"Keycloak admin request failed: {exc}") from exc

    def _token(self, force: bool = False) -> str:
        if not force and self._access_token and time.time() < self._expires_at:
            return self._access_token
        body = urlencode({
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.secret,
        }).encode()
        req = Request(
            self._check_url(self.token_url), data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Accept": "application/json"},
        )
        data = self._read_json(req)
        token = str(data.get("access_token") or "")
        if not token:
            raise KeycloakAdminError("Keycloak did not return an admin token")
        self._access_token = token
        try:
            ttl = max(30, int(data.get("expires_in", 60)))
        except (TypeError, ValueError):
            ttl = 60
        self._expires_at = time.time() + ttl - 10
        return token

    def _request(self, method: str, path: str, body: dict | None = None):
        token = self._token()
        data = None
        headers = {"Authorization": f"Bearer {token}",
                   "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = Request(self._check_url(self.admin_base + path), data=data,
                      headers=headers, method=method)
        try:
            with urlopen(req, timeout=self.timeout,
                         context=self._ssl_context()) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw else None
        except HTTPError as exc:
            detail = ""
            try:
                payload = json.loads(exc.read().decode() or "{}")
                detail = str(payload.get("errorMessage")
                             or payload.get("error_description")
                             or payload.get("error") or "")[:240]
            except (ValueError, UnicodeDecodeError):
                pass
            raise KeycloakAdminError(
                f"Keycloak admin HTTP {exc.code}"
                + (f": {detail}" if detail else ""), exc.code) from exc
        except KeycloakAdminError:
            raise
        except Exception as exc:
            raise KeycloakAdminError(
                f"Keycloak admin request failed: {exc}") from exc

    def list_users(self, max_users: int = 200) -> list[dict]:
        limit = max(1, min(int(max_users), 500))
        users = self._request(
            "GET", f"/users?briefRepresentation=false&max={limit}") or []
        return users if isinstance(users, list) else []

    def get_user(self, user_id: str) -> dict | None:
        if not user_id:
            return None
        try:
            user = self._request(
                "GET", f"/users/{quote(str(user_id), safe='')}")
        except KeycloakAdminError as exc:
            if exc.status == 404:
                return None
            raise
        return user if isinstance(user, dict) else None

    def find_user(self, username: str) -> dict | None:
        username = str(username or "").strip()
        if not username:
            return None
        query = urlencode({"username": username, "exact": "true",
                           "briefRepresentation": "false"})
        users = self._request("GET", f"/users?{query}") or []
        if isinstance(users, list) and users:
            return users[0]
        return None

    def reset_password(self, user_id: str, password: str,
                       temporary: bool = False) -> None:
        self._request(
            "PUT", f"/users/{quote(str(user_id), safe='')}/reset-password",
            {"type": "password", "value": str(password),
             "temporary": bool(temporary)},
        )

    def logout_user(self, user_id: str) -> None:
        """Revoke all Keycloak sessions for a user."""
        if not user_id:
            return
        self._request(
            "POST", f"/users/{quote(str(user_id), safe='')}/logout")

    def set_enabled(self, user_id: str, enabled: bool) -> None:
        self._request(
            "PUT", f"/users/{quote(str(user_id), safe='')}",
            {"enabled": bool(enabled)},
        )

    def create_user(self, username: str, email: str = "",
                    password: str = "", enabled: bool = True) -> dict:
        username = str(username or "").strip()
        if not username:
            raise KeycloakAdminError("username is required")
        payload = {
            "username": username,
            "enabled": bool(enabled),
            "email": str(email or "").strip() or None,
            "emailVerified": False,
        }
        self._request("POST", "/users", payload)
        user = self.find_user(username)
        if not user:
            raise KeycloakAdminError("Keycloak did not return the created user")
        if password:
            self.reset_password(user["id"], password)
        return user

    def delete_user(self, user_id: str) -> None:
        self._request("DELETE", f"/users/{quote(str(user_id), safe='')}")

    def clear_bruteforce(self, user_id: str) -> None:
        self._request(
            "DELETE",
            f"/attack-detection/brute-force/users/{quote(str(user_id), safe='')}")
