"""Minimal SCIM 2.0 user provisioning for Ocelli.

The identity provider owns credentials; Ocelli stores the role, tenant and
active flag.  Deleting a SCIM user deactivates it and revokes its sessions, so
OIDC/SAML login is blocked immediately.  This implements the subset needed by
Keycloak, Entra ID and Okta: Users create/read/update/patch/delete plus
ServiceProviderConfig and filtering by userName.
"""
from __future__ import annotations

import base64
import datetime
import hmac
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .auth import Auth, ROLES

BASE = "/scim/v2"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
EXT_SCHEMA = "urn:ietf:params:scim:schemas:extension:ocelli:2.0:User"

_FILTER = re.compile(r'^\s*userName\s+eq\s+"([^"]*)"\s*$', re.IGNORECASE)


class SCIMError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type


def _id(username: str) -> str:
    return base64.urlsafe_b64encode(username.encode()).decode().rstrip("=")


def _username(resource_id: str) -> str:
    try:
        raw = base64.urlsafe_b64decode(
            unquote(resource_id) + "=" * (-len(resource_id) % 4))
        name = raw.decode()
    except (ValueError, UnicodeDecodeError) as exc:
        raise SCIMError(404, "User not found") from exc
    if not name or _id(name) != resource_id:
        raise SCIMError(404, "User not found")
    return name


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _email(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item.get("value"):
                return str(item["value"])
    return None


def _external_id(body: dict[str, Any]) -> str | None:
    value = body.get("externalId")
    ext = body.get(EXT_SCHEMA)
    if value is None and isinstance(ext, dict):
        value = ext.get("external_id") or ext.get("externalId")
    if value is None:
        return None
    return str(value).strip()[:200]


def _groups(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                name = item.get("display") or item.get("value")
            else:
                name = item
            if name:
                out.append(str(name))
    return out


class SCIM:
    def __init__(self, auth: Auth, cfg: dict[str, Any]):
        self.auth = auth
        self.cfg = dict(cfg or {})
        self.default_role = str(self.cfg.get("default_role", "viewer"))
        if self.default_role not in ROLES:
            self.default_role = "viewer"
        self.default_tenant = str(self.cfg.get("default_tenant", "default"))
        self.group_roles = {
            str(k): str(v) for k, v in (self.cfg.get("group_roles") or {}).items()
            if str(v) in ROLES
        }
        token = self.cfg.get("token")
        if not token and self.cfg.get("token_env"):
            token = os.environ.get(str(self.cfg["token_env"]))
        if not token and self.cfg.get("token_file"):
            try:
                token = Path(str(self.cfg["token_file"])).read_text().strip()
            except OSError as exc:
                raise ValueError(f"cannot read SCIM token file: {exc}") from exc
        self.token = str(token or "")
        if self.cfg.get("enabled") and not self.token:
            raise ValueError("SCIM is enabled but no bearer token is configured")

    def authorized(self, headers: Any) -> bool:
        value = headers.get("Authorization", "") if headers else ""
        scheme, _, presented = value.partition(" ")
        if scheme.lower() != "bearer" or not presented:
            return False
        return bool(self.token) and hmac.compare_digest(presented, self.token)

    def _role_for(self, groups: list[str], fallback: str | None = None) -> str:
        for group in groups:
            if group in self.group_roles:
                return self.group_roles[group]
        return fallback or self.default_role

    def _resource(self, username: str) -> dict[str, Any]:
        u = self.auth.scim_user(username)
        role = u["role"]
        body = {
            "schemas": [USER_SCHEMA],
            "id": _id(username),
            "userName": username,
            "name": {"formatted": username},
            "displayName": username,
            "active": u["active"],
            "groups": [{"value": role, "display": role}],
            "meta": {"resourceType": "User", "location": f"{BASE}/Users/{_id(username)}",
                     "lastModified": _now()},
            EXT_SCHEMA: {"role": role, "tenant": u["tenant"]},
        }
        if u.get("email"):
            body["emails"] = [{"value": u["email"], "primary": True}]
        if u.get("external_id"):
            body["externalId"] = u["external_id"]
        return body

    def _parse(self, body: dict[str, Any], *, existing: str | None = None
               ) -> tuple[str, str, str, bool, str | None]:
        username = str(body.get("userName") or existing or "").strip()
        if not username:
            raise SCIMError(400, "userName is required", "invalidValue")
        ext = body.get(EXT_SCHEMA) if isinstance(body.get(EXT_SCHEMA), dict) else {}
        groups = _groups(body.get("groups"))
        current_role = None
        current_tenant = None
        if existing:
            try:
                cur = self.auth.scim_user(existing)
                current_role, current_tenant = cur["role"], cur["tenant"]
            except KeyError:
                pass
        role = self._role_for(
            groups, str(ext.get("role") or current_role or self.default_role))
        tenant = str(ext.get("tenant") or current_tenant
                     or self.default_tenant)[:64] or "default"
        active = body.get("active", True)
        if not isinstance(active, bool):
            raise SCIMError(400, "active must be a boolean", "invalidValue")
        return username, role, tenant, active, _email(body.get("emails"))

    def _apply_patch(self, username: str, body: dict[str, Any]) -> dict[str, Any]:
        cur = self.auth.scim_user(username)
        role, tenant, active = cur["role"], cur["tenant"], cur["active"]
        email = cur.get("email")
        operations = body.get("Operations")
        if not isinstance(operations, list):
            raise SCIMError(400, "Operations must be an array", "invalidValue")
        for op in operations:
            if not isinstance(op, dict):
                raise SCIMError(400, "invalid patch operation", "invalidValue")
            action = str(op.get("op", "")).lower()
            path = str(op.get("path") or "")
            value = op.get("value")
            if not path and isinstance(value, dict):
                if "active" in value:
                    if not isinstance(value["active"], bool):
                        raise SCIMError(400, "active must be a boolean",
                                        "invalidValue")
                    active = value["active"]
                if "groups" in value:
                    role = self._role_for(_groups(value["groups"]), role)
                if "emails" in value:
                    email = _email(value["emails"]) or email
                ext = value.get(EXT_SCHEMA)
                if isinstance(ext, dict):
                    role = str(ext.get("role") or role)
                    if role not in ROLES:
                        raise SCIMError(400, "invalid role", "invalidValue")
                    tenant = str(ext.get("tenant") or tenant)[:64]
                continue
            key = path.lower()
            if key == "active":
                if not isinstance(value, bool):
                    raise SCIMError(400, "active must be a boolean", "invalidValue")
                active = value
            elif key == "groups":
                role = self._role_for(_groups(value), role)
            elif key == "emails":
                email = _email(value) or email
            elif key in ("username", "name.givenname", "name.familyname",
                         "displayname"):
                if key == "username" and action in ("replace", "add"):
                    raise SCIMError(400, "userName rename is not supported")
            elif key in (f"{EXT_SCHEMA.lower()}.role", "role"):
                role = str(value)
            elif key in (f"{EXT_SCHEMA.lower()}.tenant", "tenant"):
                tenant = str(value)[:64]
            elif action == "remove" and key in ("groups",):
                role = self.default_role
            else:
                raise SCIMError(400, f"unsupported patch path: {path}",
                                "invalidPath")
        if role not in ROLES:
            raise SCIMError(400, "invalid role", "invalidValue")
        return self.auth.upsert_scim_user(
            username, role, tenant, active=active, email=email)

    def handle(self, method: str, path: str, query: dict[str, list[str]],
               body: Any) -> tuple[int, dict[str, Any], dict[str, str]]:
        rel = path[len(BASE):] if path.startswith(BASE) else path
        rel = rel.strip("/")
        pieces = rel.split("/") if rel else []
        if method == "GET" and pieces == ["ServiceProviderConfig"]:
            return 200, {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": {"supported": True},
                "bulk": {"supported": False, "maxOperations": 0,
                         "maxPayloadSize": 0},
                "filter": {"supported": True, "maxResults": 200},
                "changePassword": {"supported": False},
                "sort": {"supported": False},
                "etag": {"supported": False},
                "authenticationSchemes": [{
                    "type": "oauthbearertoken", "name": "Bearer token",
                    "description": "Static SCIM bearer token",
                    "specUri": "https://www.rfc-editor.org/info/rfc6750",
                    "primary": True,
                }],
            }, {}
        if method == "GET" and pieces == ["ResourceTypes"]:
            return 200, {
                "schemas": [LIST_SCHEMA],
                "totalResults": 1,
                "Resources": [{
                    "id": "User", "name": "User",
                    "endpoint": "/Users",
                    "schema": USER_SCHEMA,
                    "schemaExtensions": [{"schema": EXT_SCHEMA, "required": False}],
                }],
            }, {}
        if method == "GET" and pieces == ["Users"]:
            users = self.auth.list_users()
            flt = (query.get("filter") or [""])[0]
            if flt:
                match = _FILTER.match(flt)
                if not match:
                    raise SCIMError(400, "unsupported filter", "invalidFilter")
                want = match.group(1)
                users = [u for u in users if u["username"] == want]
            users.sort(key=lambda u: u["username"])
            total = len(users)
            try:
                start = max(1, int((query.get("startIndex") or ["1"])[0]))
                count = max(0, min(200, int((query.get("count") or ["100"])[0])))
            except ValueError as exc:
                raise SCIMError(400, "invalid pagination", "invalidValue") from exc
            page = users[start - 1:start - 1 + count]
            return 200, {
                "schemas": [LIST_SCHEMA],
                "totalResults": total,
                "startIndex": start,
                "itemsPerPage": len(page),
                "Resources": [self._resource(u["username"]) for u in page],
            }, {}
        if pieces and pieces[0] == "Users":
            if len(pieces) == 1 and method == "POST":
                if not isinstance(body, dict):
                    raise SCIMError(400, "body must be an object", "invalidValue")
                username, role, tenant, active, email = self._parse(body)
                if any(u["username"] == username for u in self.auth.list_users()):
                    raise SCIMError(409, "user already exists", "uniqueness")
                self.auth.upsert_scim_user(
                    username, role, tenant, active=active, email=email,
                    external_id=_external_id(body))
                return 201, self._resource(username), {
                    "Location": f"{BASE}/Users/{_id(username)}"}
            if len(pieces) != 2:
                raise SCIMError(404, "not found")
            username = _username(pieces[1])
            try:
                cur = self.auth.scim_user(username)
            except KeyError as exc:
                raise SCIMError(404, "User not found") from exc
            if method == "GET":
                return 200, self._resource(username), {}
            if method in ("PUT", "PATCH"):
                if not isinstance(body, dict):
                    raise SCIMError(400, "body must be an object", "invalidValue")
                if method == "PATCH":
                    self._apply_patch(username, body)
                else:
                    name, role, tenant, active, email = self._parse(
                        body, existing=username)
                    if name != username:
                        raise SCIMError(400, "userName rename is not supported")
                    self.auth.upsert_scim_user(
                        username, role, tenant, active=active, email=email,
                        external_id=_external_id(body))
                return 200, self._resource(username), {}
            if method == "DELETE":
                self.auth.upsert_scim_user(
                    username, cur["role"], cur["tenant"], active=False,
                    email=cur.get("email"))
                return 204, {}, {}
        raise SCIMError(404, "not found")
