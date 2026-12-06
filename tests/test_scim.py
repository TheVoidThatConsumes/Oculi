"""SCIM provisioning and external-session lifecycle tests."""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ocelli.auth import Auth
from ocelli.oidc import OIDCClient, OIDCError
from ocelli.scim import SCIM, SCIMError, USER_SCHEMA, EXT_SCHEMA


def _scim(tmp_path: Path) -> tuple[Auth, SCIM]:
    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    scim = SCIM(auth, {
        "enabled": True, "token": "scim-secret",
        "default_role": "viewer", "default_tenant": "default",
        "group_roles": {"ocelli-admins": "admin", "ocelli-analysts": "analyst"},
    })
    return auth, scim


def test_scim_requires_token(tmp_path: Path):
    _, scim = _scim(tmp_path)
    assert not scim.authorized({})
    assert not scim.authorized({"Authorization": "Bearer wrong"})
    assert scim.authorized({"Authorization": "Bearer scim-secret"})


def test_scim_create_get_filter_and_disable(tmp_path: Path):
    auth, scim = _scim(tmp_path)
    body = {
        "schemas": [USER_SCHEMA],
        "userName": "alice@example.com",
        "externalId": "idp-subject-alice",
        "emails": [{"value": "alice@example.com", "primary": True}],
        "groups": [{"display": "ocelli-admins"}],
        EXT_SCHEMA: {"tenant": "tenant-a"},
    }
    status, resource, headers = scim.handle(
        "POST", "/scim/v2/Users", {}, body)
    assert status == 201
    assert headers["Location"].startswith("/scim/v2/Users/")
    assert resource["userName"] == "alice@example.com"
    assert resource["externalId"] == "idp-subject-alice"
    assert resource["active"] is True
    u = auth.scim_user("alice@example.com")
    assert u["role"] == "admin" and u["tenant"] == "tenant-a"
    assert u["active"] is True

    status, listing, _ = scim.handle(
        "GET", "/scim/v2/Users", {"filter": ['userName eq "alice@example.com"']}, None)
    assert status == 200 and listing["totalResults"] == 1

    # PATCH deactivation revokes sessions and blocks OIDC login.
    token = auth.external_login("alice@example.com", "viewer", "default",
                                subject="idp-subject-alice")
    assert auth.session(token)
    status, resource, _ = scim.handle(
        "PATCH", f"/scim/v2/Users/{_id('alice@example.com')}", {},
        {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
         "Operations": [{"op": "replace", "path": "active", "value": False}]})
    assert status == 200 and resource["active"] is False
    assert auth.session(token) is None
    with pytest.raises(ValueError):
        auth.external_login("alice@example.com",
                            subject="idp-subject-alice")

    # DUPLICATE create is rejected.
    with pytest.raises(SCIMError) as exc:
        scim.handle("POST", "/scim/v2/Users", {}, body)
    assert exc.value.status == 409


def test_scim_put_changes_role_and_delete_deactivates(tmp_path: Path):
    auth, scim = _scim(tmp_path)
    scim.handle("POST", "/scim/v2/Users", {}, {"userName": "bob"})
    rid = _id("bob")
    status, resource, _ = scim.handle("PUT", f"/scim/v2/Users/{rid}", {}, {
        "userName": "bob", "groups": [{"value": "ocelli-analysts"}],
        EXT_SCHEMA: {"tenant": "tenant-b"}})
    assert status == 200
    assert auth.scim_user("bob")["role"] == "analyst"
    assert auth.scim_user("bob")["tenant"] == "tenant-b"
    status, _, _ = scim.handle("DELETE", f"/scim/v2/Users/{rid}", {}, None)
    assert status == 204
    assert auth.scim_user("bob")["active"] is False


def test_scim_filter_and_unknown_paths(tmp_path: Path):
    _, scim = _scim(tmp_path)
    with pytest.raises(SCIMError):
        scim.handle("GET", "/scim/v2/Users", {"filter": ["bad"]}, None)
    with pytest.raises(SCIMError):
        scim.handle("GET", "/scim/v2/Users/not-valid", {}, None)
    assert scim.handle("GET", "/scim/v2/ServiceProviderConfig", {}, None)[0] == 200


def test_http_scim_endpoint(tmp_path: Path):
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from ocelli.correlate import Correlator
    from ocelli.server import _build_handler
    from ocelli.storage import Storage

    auth, scim = _scim(tmp_path)
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(
        storage, auth, Correlator(), None, [], {}, tmp_path, [], scim=scim)
    handler.tls = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(method, path, body=None, token=None):
        raw = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=raw, method=method)
        if raw is not None:
            req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    try:
        assert call("GET", "/scim/v2/Users")[0] == 401
        status, created = call(
            "POST", "/scim/v2/Users",
            {"userName": "cara", "groups": [{"display": "ocelli-analysts"}]},
            token="scim-secret")
        assert status == 201 and created["userName"] == "cara"
        assert auth.scim_user("cara")["role"] == "analyst"
        assert call("GET", "/scim/v2/Users", token="scim-secret")[0] == 200
        rid = _id("cara")
        status, patched = call(
            "PATCH", f"/scim/v2/Users/{rid}",
            {"Operations": [{"op": "replace", "path": "active", "value": False}]},
            token="scim-secret")
        assert status == 200 and patched["active"] is False
        assert call("DELETE", f"/scim/v2/Users/{rid}", token="scim-secret")[0] == 204
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_http_backchannel_logout(tmp_path: Path):
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request
    from http.server import ThreadingHTTPServer

    from ocelli.correlate import Correlator
    from ocelli.server import _build_handler
    from ocelli.storage import Storage

    class FakeOIDC:
        cfg = {"disable_local": False}

        def verify_logout_token(self, token):
            if token != "good":
                raise OIDCError("bad token")
            return {"sub": "subject-1"}

    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    session = auth.external_login("alice", subject="subject-1")
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(
        storage, auth, Correlator(), None, [], {}, tmp_path, [],
        oidc=FakeOIDC())
    handler.tls = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def post(token):
        raw = urllib.parse.urlencode({"logout_token": token}).encode()
        req = urllib.request.Request(base + "/auth/oidc/logout", data=raw)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    try:
        assert post("bad") == 400
        assert auth.session(session)
        assert post("good") == 200
        assert auth.session(session) is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def _id(username: str) -> str:
    return base64.urlsafe_b64encode(username.encode()).decode().rstrip("=")


# ---- OIDC back-channel logout ------------------------------------------------

def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _int_b64(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def _client(public_jwk: dict) -> OIDCClient:
    client = OIDCClient({
        "issuer": "https://idp.example", "client_id": "ocelli",
        "redirect_uri": "https://ocelli.example/auth/oidc/callback",
        "authorization_endpoint": "https://idp.example/authorize",
        "token_endpoint": "https://idp.example/token",
        "jwks_uri": "https://idp.example/jwks",
    })
    client._fetch_json = lambda url, data=None: {"keys": [public_jwk]}
    return client


def _signed(key, claims: dict) -> str:
    header = {"alg": "RS256", "kid": "k1", "typ": "logout+jwt"}
    signing = (_b64(json.dumps(header, separators=(",", ":")).encode())
               + "." + _b64(json.dumps(claims, separators=(",", ":")).encode()))
    sig = key.sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing + "." + _b64(sig)


def test_oidc_logout_token_verification(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1", "n": _int_b64(nums.n),
           "e": _int_b64(nums.e)}
    client = _client(jwk)
    now = time.time()
    claims = {
        "iss": "https://idp.example", "aud": "ocelli", "iat": now,
        "jti": "logout-1", "sub": "subject-1",
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
    }
    token = _signed(key, claims)
    verified = client.verify_logout_token(token)
    assert verified["sub"] == "subject-1"

    with pytest.raises(OIDCError):
        client.verify_logout_token(_signed(key, {**claims, "nonce": "n"}))
    bad_events = {k: v for k, v in claims.items() if k != "events"}
    with pytest.raises(OIDCError):
        client.verify_logout_token(_signed(key, bad_events))
    with pytest.raises(OIDCError):
        client.verify_logout_token(token[:-4] + "AAAA")

    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    session = auth.external_login("alice", subject="subject-1")
    assert auth.session(session)
    assert auth.logout_external(subject="subject-1") == 1
    assert auth.session(session) is None
