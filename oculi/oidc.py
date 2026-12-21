"""Optional OIDC authorization-code login for Oculi.

Uses only the standard library plus ``cryptography`` (already an Oculi
dependency) for RS256/ES256 ID-token verification.  Discovery and JWKS are
fetched lazily; a provider outage must not prevent the local server from
starting or local password login from working.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.exceptions import InvalidSignature

from .auth import ROLES


class OIDCError(Exception):
    pass


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _jwk_key(jwk: dict, alg: str):
    if jwk.get("kty") == "RSA":
        n = int.from_bytes(_b64decode(jwk["n"]), "big")
        e = int.from_bytes(_b64decode(jwk["e"]), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        x = int.from_bytes(_b64decode(jwk["x"]), "big")
        y = int.from_bytes(_b64decode(jwk["y"]), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raise OIDCError(f"unsupported JWK/alg combination: {jwk.get('kty')}/{alg}")


def _claim_values(claims: dict, path: str) -> list[str]:
    """Read a claim by dotted path, flattened to strings.

    Identity providers nest roles (``realm_access.roles`` in Keycloak) and a
    role claim is often a list; both shapes have to work.
    """
    node = claims
    for part in str(path or "").split("."):
        if not part:
            continue
        if not isinstance(node, dict):
            return []
        node = node.get(part)
    if node is None:
        return []
    if isinstance(node, (list, tuple)):
        return [str(item) for item in node
                if item is not None and str(item).strip()]
    text = str(node).strip()
    return [text] if text else []


class _CheckedRedirect(HTTPRedirectHandler):
    """Reject a redirect the original request could not have targeted."""

    def __init__(self, check):
        self._check = check

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._check(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class OIDCClient:
    def __init__(self, cfg: dict):
        self.cfg = dict(cfg or {})
        self.issuer = str(self.cfg.get("issuer", "")).rstrip("/")
        self.client_id = str(self.cfg.get("client_id", ""))
        self.client_secret = str(self.cfg.get("client_secret", ""))
        self.redirect_uri = str(self.cfg.get("redirect_uri", ""))
        self.scopes = str(self.cfg.get("scopes", "openid profile email"))
        self.password_login = bool(self.cfg.get("password_login", False))
        self.allow_insecure = bool(self.cfg.get("allow_insecure_http", False))
        self.timeout = float(self.cfg.get("timeout", 20))
        self.default_role = str(self.cfg.get("default_role", "viewer"))
        self.admin_emails = {
            str(x).lower() for x in (self.cfg.get("admin_emails") or [])
        }
        self.username_claim = str(self.cfg.get("username_claim", "preferred_username"))
        self.role_claim = str(self.cfg.get("role_claim", "role"))
        self.role_map = dict(self.cfg.get("role_map") or {})
        self.tenant_claim = str(self.cfg.get("tenant_claim", "tenant"))
        self.default_tenant = str(self.cfg.get("default_tenant", "default"))
        self._discovery = None
        self._discovery_at = 0.0
        self._jwks = None
        self._jwks_at = 0.0
        self._pending: dict[str, dict] = {}
        self._lock = threading.Lock()
        if not self.issuer or not self.client_id or not self.redirect_uri:
            raise OIDCError(
                "auth.oidc requires issuer, client_id, and redirect_uri")

    @property
    def name(self) -> str:
        return str(self.cfg.get("name", "SSO"))

    def public_config(self) -> dict:
        return {"enabled": True, "name": self.name,
                "password_login": self.password_login}

    # ---- HTTP / discovery -------------------------------------------------
    def _check_url(self, url: str) -> str:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        local = host in ("localhost", "127.0.0.1", "::1")
        if p.scheme != "https" and not (self.allow_insecure and local):
            raise OIDCError(
                "OIDC endpoints must be HTTPS (allow_insecure_http is only "
                "permitted for loopback providers)")
        return url

    def _fetch_json(self, url: str, data: dict | None = None) -> dict:
        url = self._check_url(url)
        headers = {"Accept": "application/json"}
        body = None
        if data is not None:
            body = urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = Request(url, data=body, headers=headers)
        # Every redirect hop is validated before it is followed; the post-check
        # below alone would be too late.
        opener = build_opener(_CheckedRedirect(self._check_url))
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                if resp.status != 200:
                    raise OIDCError(f"provider returned HTTP {resp.status}")
                self._check_url(resp.geturl())
                return json.loads(resp.read().decode())
        except HTTPError as exc:
            detail = ""
            try:
                payload = json.loads(exc.read().decode() or "{}")
                detail = str(payload.get("error_description") or
                             payload.get("error") or "")[:240]
            except (ValueError, UnicodeDecodeError):
                pass
            suffix = (": " + detail) if detail else ""
            raise OIDCError(
                f"provider returned HTTP {exc.code}{suffix}") from exc
        except OIDCError:
            raise
        except Exception as exc:
            raise OIDCError(f"OIDC request failed: {exc}") from exc

    def discovery(self) -> dict:
        if self._discovery and time.time() - self._discovery_at < 300:
            return self._discovery
        endpoint = (self.cfg.get("authorization_endpoint")
                    and self.cfg.get("token_endpoint")
                    and self.cfg.get("jwks_uri"))
        if endpoint:
            doc = {
                "authorization_endpoint": self.cfg["authorization_endpoint"],
                "token_endpoint": self.cfg["token_endpoint"],
                "jwks_uri": self.cfg["jwks_uri"],
                "issuer": self.issuer,
            }
        else:
            doc = self._fetch_json(
                self.issuer + "/.well-known/openid-configuration")
        if str(doc.get("issuer", "")).rstrip("/") != self.issuer:
            raise OIDCError("OIDC issuer mismatch in discovery document")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not doc.get(key):
                raise OIDCError(f"OIDC discovery is missing {key}")
        self._discovery, self._discovery_at = doc, time.time()
        return doc

    def jwks(self) -> dict:
        if self._jwks and time.time() - self._jwks_at < 300:
            return self._jwks
        doc = self._fetch_json(self.discovery()["jwks_uri"])
        if not isinstance(doc.get("keys"), list):
            raise OIDCError("OIDC JWKS has no keys")
        self._jwks, self._jwks_at = doc, time.time()
        return doc

    # ---- authorization flow ----------------------------------------------
    def start(self, next_path: str = "/", state_prefix: str = "") -> dict:
        doc = self.discovery()
        state = state_prefix + secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = _b64encode(hashlib.sha256(verifier.encode()).digest())
        now = time.time()
        with self._lock:
            self._pending = {
                k: v for k, v in self._pending.items() if v["expires"] > now
            }
            self._pending[state] = {
                "nonce": nonce, "verifier": verifier,
                "expires": now + 600, "next": next_path,
            }
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": self.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        sep = "&" if "?" in doc["authorization_endpoint"] else "?"
        return {
            "state": state,
            "url": doc["authorization_endpoint"] + sep + urlencode(params),
        }

    def consume(self, state: str) -> dict:
        with self._lock:
            pending = self._pending.pop(str(state or ""), None)
        if not pending or pending["expires"] < time.time():
            raise OIDCError("OIDC state is missing or expired")
        return pending

    def exchange(self, code: str, verifier: str, nonce: str) -> dict:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "code_verifier": verifier,
        }
        if self.client_secret:
            data["client_secret"] = self.client_secret
        token = self._fetch_json(self.discovery()["token_endpoint"], data)
        id_token = token.get("id_token")
        if not isinstance(id_token, str):
            raise OIDCError("provider did not return an id_token")
        return self.verify_id_token(id_token, nonce)

    def password_grant(self, username: str, password: str,
                       otp: str | None = None) -> dict:
        """Exchange an operator-entered password with Keycloak.

        This is the OIDC Direct Access Grant. It keeps Keycloak authoritative
        for credentials while avoiding a second browser login page. It is
        opt-in with ``auth.oidc.password_login`` because ROPC is deprecated
        by OAuth 2.1 and should only be used on a trusted first-party login
        surface.
        """
        username = str(username or "").strip()
        password = str(password or "")
        if not username or not password:
            raise OIDCError("username and password are required")
        if not self.password_login:
            raise OIDCError("OIDC password login is disabled")
        data = {
            "grant_type": "password",
            "client_id": self.client_id,
            "username": username,
            "password": password,
            "scope": self.scopes,
        }
        if self.client_secret:
            data["client_secret"] = self.client_secret
        if otp:
            data["otp"] = str(otp)
        token = self._fetch_json(self.discovery()["token_endpoint"], data)
        id_token = token.get("id_token")
        if not isinstance(id_token, str):
            raise OIDCError("provider did not return an id_token")
        return self._verify_jwt(id_token, nonce=None, require_exp=True)

    def _verify_jwt(self, token: str, *, nonce: str | None = None,
                    require_exp: bool = True, _retry: bool = True) -> dict:
        parts = token.split(".")
        if len(parts) != 3:
            raise OIDCError("malformed JWT")
        try:
            header = json.loads(_b64decode(parts[0]))
            claims = json.loads(_b64decode(parts[1]))
            signature = _b64decode(parts[2])
        except Exception as exc:
            raise OIDCError("malformed JWT") from exc
        alg = header.get("alg")
        if alg not in ("RS256", "ES256"):
            raise OIDCError(f"unsupported JWT algorithm: {alg}")
        keys = self.jwks().get("keys") or []
        kid = header.get("kid")
        candidates = [k for k in keys if not kid or k.get("kid") == kid]
        if not candidates and len(keys) == 1:
            candidates = keys
        if not candidates:
            raise OIDCError("no matching JWKS key for JWT")
        signing_input = (parts[0] + "." + parts[1]).encode()
        verified = False
        for jwk in candidates:
            try:
                key = _jwk_key(jwk, alg)
                if alg == "RS256":
                    key.verify(signature, signing_input,
                               padding.PKCS1v15(), hashes.SHA256())
                else:
                    key.verify(signature, signing_input,
                               ec.ECDSA(hashes.SHA256()))
                verified = True
                break
            except (InvalidSignature, ValueError, KeyError, OIDCError):
                continue
        if not verified and _retry:
            # Key rotation is common; refresh JWKS once before failing.
            self._jwks = None
            return self._verify_jwt(token, nonce=nonce,
                                    require_exp=require_exp, _retry=False)
        if not verified:
            raise OIDCError("JWT signature verification failed")
        now = time.time()
        if str(claims.get("iss", "")).rstrip("/") != self.issuer:
            raise OIDCError("JWT issuer mismatch")
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        aud_values = [str(x) for x in auds]
        if self.client_id not in aud_values:
            raise OIDCError("JWT audience mismatch")
        azp = claims.get("azp")
        if azp is not None and str(azp) != self.client_id:
            raise OIDCError("JWT authorized-party mismatch")
        if len(set(aud_values)) > 1 and not azp:
            raise OIDCError("JWT has multiple audiences without azp")
        try:
            if require_exp and claims.get("exp") is None:
                raise OIDCError("JWT is missing exp")
            if claims.get("exp") is not None and float(claims["exp"]) + 60 < now:
                raise OIDCError("JWT has expired")
            if claims.get("nbf") is not None and float(claims["nbf"]) - 60 > now:
                raise OIDCError("JWT is not yet valid")
        except (TypeError, ValueError) as exc:
            raise OIDCError("JWT has invalid time claims") from exc
        if nonce is not None:
            if not claims.get("nonce") or not secrets.compare_digest(
                    str(claims["nonce"]), str(nonce)):
                raise OIDCError("JWT nonce mismatch")
        return claims

    def verify_id_token(self, token: str, nonce: str,
                        _retry: bool = True) -> dict:
        return self._verify_jwt(token, nonce=nonce, require_exp=True,
                                _retry=_retry)

    def verify_logout_token(self, token: str) -> dict:
        """Validate an OIDC back-channel logout token."""
        claims = self._verify_jwt(token, nonce=None, require_exp=False)
        if "nonce" in claims:
            raise OIDCError("logout token must not contain a nonce")
        events = claims.get("events")
        if not isinstance(events, dict) or (
                "http://schemas.openid.net/event/backchannel-logout"
                not in events):
            raise OIDCError("logout token is missing the back-channel event")
        if not claims.get("sub") and not claims.get("sid"):
            raise OIDCError("logout token has neither sub nor sid")
        if not claims.get("jti"):
            raise OIDCError("logout token is missing jti")
        try:
            iat = float(claims.get("iat", 0))
        except (TypeError, ValueError) as exc:
            raise OIDCError("logout token has invalid iat") from exc
        if iat + 600 < time.time():
            raise OIDCError("logout token is too old")
        return claims

    # ---- identity mapping -------------------------------------------------
    def identity(self, claims: dict) -> dict:
        email = str(claims.get("email", "")).strip()
        username = str(claims.get(self.username_claim) or email
                       or claims.get("sub") or "").strip()
        if not username:
            raise OIDCError("provider identity has no usable username")
        # Try every value in the claim, in order: a mapped name wins, then
        # a value that is already an Oculi role.
        role = self.default_role
        for candidate in _claim_values(claims, self.role_claim):
            mapped = self.role_map.get(candidate)
            if mapped:
                role = mapped
                break
            if candidate in ROLES:
                role = candidate
                break
        if (email.lower() in self.admin_emails
                and claims.get("email_verified") is True):
            role = "admin"
        if role not in ROLES:
            role = "viewer"
        tenant = str(claims.get(self.tenant_claim) or self.default_tenant)
        tenant = "".join(c for c in tenant[:64]
                         if c.isalnum() or c in "_.:-") or self.default_tenant
        return {"username": username[:200], "role": role, "tenant": tenant,
                "email": email}
