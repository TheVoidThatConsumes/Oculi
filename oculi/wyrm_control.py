"""Client for the Wyrmwood local profile control API.

The API is loopback-only by default. Split deployments may use a private LAN
address, but public addresses and redirects are refused. The bearer token is
read from a file and is never logged or returned.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import stat
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

_PROFILE_ID = re.compile(r"^[a-f0-9]{32}$")
_PROFILE_NAME = re.compile(r"^[A-Za-z0-9_. -]{1,64}$")
_KINDS = {"ikev2-psk", "ikev2-psk-android", "wireguard"}
_METADATA_FIELDS = (
    "id", "name", "kind", "endpoint", "revision", "created_at",
    "expires_at", "consumed_at", "revoked", "rotated_to", "rotated_from",
)


def _public_profile(profile) -> dict:
    """Project upstream metadata onto the agreed non-secret schema.

    The upstream is trusted to follow the contract, but Oculi still refuses to
    relay fields outside the schema. A regression upstream must not turn this
    proxy into a credential leak.
    """
    if not isinstance(profile, dict):
        raise WyrmControlError("Wyrmwood returned invalid profile metadata", 502)
    return {key: profile.get(key) for key in _METADATA_FIELDS}


_PEER_LIMIT = 32
_PEER_NAME = 64


def _public_peers(value) -> list[str]:
    """Bound and sanitize connected peer identities from the control API.

    Absent or empty means unknown; callers must never infer an identity from
    sa_count. Non-string entries are ignored rather than stringified.
    """
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        if len(out) >= _PEER_LIMIT:
            break
        if not isinstance(item, str):
            continue
        name = item.strip()[:_PEER_NAME]
        if name and name not in out:
            out.append(name)
    return out


_ACTION_STEPS = 16


def _public_action(action: dict) -> dict:
    """Project an enforcer result onto the agreed metadata fields."""
    steps = []
    for step in (action.get("steps") or [])[:_ACTION_STEPS]:
        if not isinstance(step, dict):
            continue
        steps.append({"step": str(step.get("step") or "")[:64],
                      "ok": bool(step.get("ok")),
                      "detail": str(step.get("detail") or "")[:200]})
    return {
        "action_id": str(action.get("action_id") or "")[:64],
        "target": str(action.get("target") or "")[:128],
        "state": str(action.get("state") or "")[:32],
        "applied_at": action.get("applied_at"),
        "expires_at": action.get("expires_at"),
        "undo": bool(action.get("undo")),
        "steps": steps,
    }


class WyrmControlError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = int(status or 0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WyrmControl:
    def __init__(self, cfg: dict | None):
        cfg = dict(cfg or {})
        self.base_url = str(
            cfg.get("base_url") or "http://127.0.0.1:6666/api/v1").rstrip("/")
        # Actions may live on a different edge (for example the router
        # agent) than profile management.
        self.actions_base_url = (
            str(cfg.get("actions_base_url") or "").strip().rstrip("/")
            or self.base_url)
        self.token_file = str(cfg.get("token_file") or "").strip()
        self.timeout = max(2.0, min(float(cfg.get("timeout", 10)), 30.0))
        self.enabled = bool(cfg.get("enabled", True))
        self._validate_base()
        self.token = ""
        if self.token_file:
            token_path = Path(os.path.expandvars(
                os.path.expanduser(self.token_file)))
            try:
                info = token_path.stat()
            except OSError:
                info = None
            if info is not None:
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("wyrm.token_file must be a regular file")
                if os.name == "posix" and info.st_mode & 0o077:
                    raise ValueError(
                        "wyrm.token_file must not be readable or writable by "
                        "group or others")
                try:
                    self.token = token_path.read_text(encoding="utf-8").strip()
                except OSError:
                    self.token = ""
        self.actions_token = self.token
        actions_token_file = str(cfg.get("actions_token_file") or "").strip()
        if actions_token_file:
            path = Path(os.path.expandvars(actions_token_file)).expanduser()
            try:
                mode = stat.S_IMODE(path.stat().st_mode)
            except OSError as exc:
                raise ValueError(f"wyrm.actions_token_file unreadable: {exc}")
            if mode & 0o077:
                raise ValueError(
                    "wyrm.actions_token_file must not be readable or writable "
                    "by group or others")
            self.actions_token = path.read_text(encoding="utf-8").strip()
        self.configured = bool(self.enabled and self.token)
        handlers: list = [_NoRedirect]
        cafile = str(cfg.get("cafile") or "").strip()
        if cafile:
            # A private CA (for example the router agent's) is explicit
            # configuration, never a disabled certificate check.
            ca_path = Path(cafile).expanduser()
            if not ca_path.is_file():
                raise ValueError(f"wyrm.cafile not found: {ca_path}")
            import ssl
            handlers.append(urllib.request.HTTPSHandler(
                context=ssl.create_default_context(cafile=str(ca_path))))
        self.opener = urllib.request.build_opener(*handlers)

    def _validate_base(self) -> None:
        parts = urlsplit(self.base_url)
        if parts.scheme not in ("http", "https"):
            raise ValueError("wyrm.base_url must be http or https")
        if not parts.hostname or parts.username or parts.password:
            raise ValueError("wyrm.base_url must not contain credentials")
        host = parts.hostname
        try:
            addresses = {ipaddress.ip_address(host)}
        except ValueError:
            try:
                addresses = {ipaddress.ip_address(info[4][0])
                             for info in socket.getaddrinfo(
                                 host, parts.port or 80,
                                 type=socket.SOCK_STREAM)}
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"wyrm.base_url host cannot be resolved: {host}") from exc
        if not addresses:
            raise ValueError("wyrm.base_url host has no address")
        for address in addresses:
            if not (address.is_loopback or address.is_private):
                raise ValueError(
                    "wyrm.base_url must be loopback or a private LAN address")

    def _url(self, path: str, base_url: str | None = None) -> str:
        base = (base_url or self.base_url).rstrip("/")
        # Edge APIs may expose the action root directly (…/wyrm-router/actions)
        # while the local control API prefixes it (/api/v1/actions/...).
        if path.startswith("/actions/") and base.endswith("/actions"):
            path = path[len("/actions"):]
        return base + (path if path.startswith("/") else "/" + path)

    def _request(self, method: str, path: str, body: dict | None = None,
                 base_url: str | None = None, token: str | None = None):
        if not self.configured:
            raise WyrmControlError(
                "Wyrmwood local control API is not configured", 501)
        data = None
        headers = {"Authorization": f"Bearer {token or self.token}",
                   "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            self._url(path, base_url), data=data, headers=headers, method=method)
        try:
            return self.opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            message = "Wyrmwood rejected the request"
            try:
                payload = json.loads(exc.read(4096) or b"{}")
                if isinstance(payload, dict) and payload.get("error"):
                    message = str(payload["error"])[:500]
            except (ValueError, OSError):
                pass
            if exc.code in (401, 403):
                # An upstream token failure is not an Oculi session failure.
                # Returning 401 here would make the Web client sign the admin
                # out instead of showing a configuration error.
                message = "Wyrmwood rejected the local control token"
                raise WyrmControlError(message, 502) from exc
            raise WyrmControlError(message, exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise WyrmControlError(
                "Wyrmwood local control API is unreachable", 503) from exc

    def _json(self, method: str, path: str, body: dict | None = None,
              base_url: str | None = None, token: str | None = None):
        with self._request(method, path, body, base_url, token) as response:
            try:
                return json.loads(response.read() or b"{}")
            except ValueError as exc:
                raise WyrmControlError(
                    "Wyrmwood returned invalid JSON", 502) from exc

    @staticmethod
    def _profile_id(profile_id: str) -> str:
        value = str(profile_id or "").strip().lower()
        if not _PROFILE_ID.fullmatch(value):
            raise WyrmControlError("invalid profile id", 400)
        return value

    def list_profiles(self) -> list[dict]:
        payload = self._json("GET", "/vpn/profiles")
        rows = payload.get("profiles") if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            return []
        return [_public_profile(row) for row in rows]

    def issue_profile(self, name: str, kind: str,
                      ttl_seconds: int = 86400) -> dict:
        name = str(name or "").strip()
        kind = str(kind or "").strip()
        if not _PROFILE_NAME.fullmatch(name):
            raise WyrmControlError("invalid profile name", 400)
        if kind not in _KINDS:
            raise WyrmControlError("invalid profile kind", 400)
        ttl_seconds = max(60, min(int(ttl_seconds), 7 * 86400))
        payload = self._json("POST", "/vpn/profiles", {
            "name": name, "kind": kind, "ttl_seconds": ttl_seconds})
        profile = payload.get("profile") if isinstance(payload, dict) else None
        if not isinstance(profile, dict):
            raise WyrmControlError("Wyrmwood returned no profile", 502)
        return _public_profile(profile)

    def rotate_profile(self, profile_id: str,
                       ttl_seconds: int = 86400) -> dict:
        profile_id = self._profile_id(profile_id)
        ttl_seconds = max(60, min(int(ttl_seconds), 7 * 86400))
        payload = self._json("POST", f"/vpn/profiles/{profile_id}/rotate", {
            "ttl_seconds": ttl_seconds})
        if not isinstance(payload, dict) or not isinstance(
                payload.get("profile"), dict):
            raise WyrmControlError("Wyrmwood returned no rotated profile", 502)
        return {
            "profile": _public_profile(payload["profile"]),
            "rotated_from": payload.get("rotated_from"),
        }

    def delete_profile(self, profile_id: str) -> dict:
        profile_id = self._profile_id(profile_id)
        payload = self._json("DELETE", f"/vpn/profiles/{profile_id}")
        if not isinstance(payload, dict):
            raise WyrmControlError("Wyrmwood returned invalid revoke response", 502)
        return {
            "id": str(payload.get("id") or profile_id),
            "revoked": bool(payload.get("revoked")),
        }

    def open_artifact(self, profile_id: str):
        profile_id = self._profile_id(profile_id)
        return self._request("GET", f"/vpn/profiles/{profile_id}/artifact")

    _ACTIONS = ("block", "unblock", "deauth", "quarantine")

    def action_capabilities(self) -> list[str]:
        payload = self._json("GET", "/actions/capabilities", base_url=self.actions_base_url, token=self.actions_token)
        rows = payload.get("capabilities") if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            return []
        return [str(x) for x in rows if str(x) in self._ACTIONS]

    def start_action(self, kind: str, payload: dict) -> dict:
        if kind not in self._ACTIONS:
            raise WyrmControlError("invalid action", 400)
        body = {key: payload.get(key) for key in
                ("target", "action_id", "mac", "bssid", "vlan", "ttl_s",
                 "reason", "ticket") if payload.get(key) is not None}
        result = self._json("POST", f"/actions/{kind}", body, base_url=self.actions_base_url, token=self.actions_token)
        if not isinstance(result, dict):
            raise WyrmControlError("Wyrmwood returned an invalid action result",
                                   502)
        return _public_action(result)

    def action_status(self, action_id: str) -> dict:
        value = str(action_id or "")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
            raise WyrmControlError("invalid action id", 400)
        result = self._json("GET", f"/actions/{value}", base_url=self.actions_base_url, token=self.actions_token)
        if not isinstance(result, dict):
            raise WyrmControlError("Wyrmwood returned an invalid action", 502)
        return _public_action(result)

    def verify_vpn(self) -> dict:
        """Ask the local Wyrmwood control API to prove VPN liveness."""
        payload = self._json("POST", "/vpn/verify", {})
        if not isinstance(payload, dict):
            raise WyrmControlError("Wyrmwood returned invalid VPN verification", 502)
        fields = ("state", "live_state", "provider", "peer_count",
                  "connected_peer_count", "sa_count", "checked_at", "error")
        result = {key: payload.get(key) for key in fields}
        result["connected_peers"] = _public_peers(
            payload.get("connected_peers"))
        return result

    def health(self) -> dict:
        return self._json("GET", "/health")
