"""OIDC unit tests using a locally generated RSA key (no network)."""
from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from oculi.auth import Auth
from oculi.correlate import Correlator
from oculi.oidc import OIDCClient, OIDCError
from oculi.server import (_build_handler, _client_is_loopback,
                           _safe_idp_path, _safe_next_path)
from oculi.storage import Storage


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _int_b64(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def _client(public_jwk: dict, token: str | None = None) -> OIDCClient:
    client = OIDCClient({
        "issuer": "https://idp.example",
        "client_id": "oculi",
        "redirect_uri": "https://oculi.example/auth/oidc/callback",
        "authorization_endpoint": "https://idp.example/authorize",
        "token_endpoint": "https://idp.example/token",
        "jwks_uri": "https://idp.example/jwks",
        "default_role": "viewer",
        "admin_emails": ["admin@example.com"],
    })

    def fake(url, data=None):
        if url.endswith("/jwks"):
            return {"keys": [public_jwk]}
        if url.endswith("/token"):
            return {"id_token": token}
        raise AssertionError(url)

    client._fetch_json = fake  # type: ignore[method-assign]
    return client


def _signed(key, claims: dict, kid: str = "k1") -> str:
    header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
    signing = (_b64(json.dumps(header, separators=(",", ":")).encode())
               + "." + _b64(json.dumps(claims, separators=(",", ":")).encode()))
    signature = key.sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing + "." + _b64(signature)


def test_oidc_start_consume_and_identity():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1", "alg": "RS256",
           "n": _int_b64(nums.n), "e": _int_b64(nums.e)}
    client = _client(jwk)
    flow = client.start("/cases")
    assert flow["url"].startswith("https://idp.example/authorize?")
    assert "code_challenge_method=S256" in flow["url"]
    pending = client.consume(flow["state"])
    assert pending["next"] == "/cases"
    with pytest.raises(OIDCError):
        client.consume(flow["state"])

    now = time.time()
    claims = {
        "iss": "https://idp.example", "aud": "oculi",
        "exp": now + 300, "iat": now, "nonce": "nonce-1",
        "preferred_username": "alice", "email": "admin@example.com",
        "email_verified": True,
        "role": "analyst", "tenant": "tenant-a",
    }
    token = _signed(key, claims)
    verified = client.verify_id_token(token, "nonce-1")
    identity = client.identity(verified)
    assert identity == {"username": "alice", "role": "admin",
                        "tenant": "tenant-a", "email": "admin@example.com"}


def test_oidc_exchange_and_reject_bad_nonce():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1",
           "n": _int_b64(nums.n), "e": _int_b64(nums.e)}
    now = time.time()
    claims = {
        "iss": "https://idp.example", "aud": ["oculi"],
        "exp": now + 300, "nonce": "good-nonce",
        "sub": "subject-1", "preferred_username": "bob",
    }
    token = _signed(key, claims)
    client = _client(jwk, token)
    assert client.exchange("code", "verifier", "good-nonce")["sub"] == "subject-1"
    with pytest.raises(OIDCError):
        client.verify_id_token(token, "wrong-nonce")
    bad = _signed(key, {**claims, "aud": "someone-else"})
    with pytest.raises(OIDCError):
        client.verify_id_token(bad, "good-nonce")


def test_oidc_local_http_discovery_token_and_jwks():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1",
           "n": _int_b64(nums.n), "e": _int_b64(nums.e)}
    state = {"issuer": "", "token": ""}

    class IdP(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/openid-configuration":
                body = json.dumps({
                    "issuer": state["issuer"],
                    "authorization_endpoint": state["issuer"] + "/authorize",
                    "token_endpoint": state["issuer"] + "/token",
                    "jwks_uri": state["issuer"] + "/jwks",
                }).encode()
            elif self.path == "/jwks":
                body = json.dumps({"keys": [jwk]}).encode()
            else:
                self.send_response(404); self.end_headers(); return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({"id_token": state["token"]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), IdP)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        state["issuer"] = f"http://127.0.0.1:{server.server_address[1]}"
        client = OIDCClient({
            "issuer": state["issuer"], "client_id": "oculi",
            "redirect_uri": "http://127.0.0.1/callback",
            "allow_insecure_http": True,
        })
        flow = client.start("/")
        pending = client.consume(flow["state"])
        now = time.time()
        state["token"] = _signed(key, {
            "iss": state["issuer"], "aud": "oculi", "exp": now + 300,
            "nonce": pending["nonce"], "preferred_username": "local-user",
        })
        claims = client.exchange("code", pending["verifier"],
                                 pending["nonce"])
        assert claims["preferred_username"] == "local-user"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_http_oidc_start_callback_and_session(tmp_path: Path):
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    class FakeOIDC:
        cfg = {"disable_local": False}
        flows = 0

        def public_config(self):
            return {"enabled": True, "name": "Test IdP"}

        def start(self, next_path="/", state_prefix=""):
            FakeOIDC.flows += 1
            return {"state": f"{state_prefix}state-{FakeOIDC.flows}",
                    "url": "https://idp.example/auth"}

        def consume(self, state):
            if state not in ("state-1", "state-2"):
                raise OIDCError("bad state")
            return {"verifier": "v", "nonce": "n", "next": "/"}

        def exchange(self, code, verifier, nonce):
            return {"email": "alice@example.com"}

        def identity(self, claims):
            return {"username": "alice", "role": "viewer",
                    "tenant": "default", "email": claims["email"]}

    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [], oidc=FakeOIDC())
    handler.tls = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(NoRedirect)

    def get(path, cookie=None):
        req = urllib.request.Request(base + path)
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    try:
        status, headers, _ = get("/auth/oidc/start")
        assert status == 302 and headers["Location"] == "https://idp.example/auth"
        assert "oculi_oidc=state-1" in headers.get("Set-Cookie", "")

        # A second tab must not overwrite the first flow's state.
        status, headers, _ = get("/auth/oidc/start",
                                 cookie="oculi_oidc=state-1")
        assert status == 302
        assert "oculi_oidc=state-1.state-2" in headers.get("Set-Cookie", "")

        status, headers, body = get(
            "/auth/oidc/callback?state=state-1&code=abc",
            cookie="oculi_oidc=state-1.state-2")
        assert status == 302
        cookie = headers.get("Set-Cookie", "")
        assert "oculi_session=" in cookie
        token = cookie.split("oculi_session=", 1)[1].split(";", 1)[0]
        assert auth.session(token)["username"] == "alice"

        status, _, _ = get("/events", cookie=f"oculi_session={token}")
        assert status == 200

        # A stale flow retries once, then shows a clean error page.
        status, headers, _ = get("/auth/oidc/callback?state=bad&code=x",
                                 cookie="oculi_oidc=bad")
        assert status == 302
        assert "/auth/oidc/start?next=%2F" in headers["Location"]
        assert "oculi_oidc_retry=1" in headers.get("Set-Cookie", "")
        status, _, body = get(
            "/auth/oidc/callback?state=bad&code=x",
            cookie="oculi_oidc=bad; oculi_oidc_retry=1")
        assert status == 401
        assert b"Sign in again" in body

        # A retry-prefixed state cannot loop even if the browser drops the
        # retry cookie between redirects.
        status, _, body = get(
            "/auth/oidc/callback?state=retry-bad&code=x",
            cookie="oculi_oidc=bad")
        assert status == 401
        assert b"Sign in again" in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_idp_proxy_keeps_one_origin(tmp_path: Path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Upstream(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = (f"{self.path}|{self.headers.get('X-Forwarded-Proto')}|"
                    f"{self.headers.get('Cookie', '')}|"
                    f"{self.headers.get('Authorization', '')}").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    handler.tls = False
    handler.idp_upstream = f"http://127.0.0.1:{upstream.server_address[1]}"
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        with urllib.request.urlopen(
                base + "/signin/realms/oculi?x=1", timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == b"/signin/realms/oculi?x=1|http||"
        req = urllib.request.Request(
            base + "/signin/resources/theme.css",
            headers={"Cookie": "oculi_session=secret; KEYCLOAK_SESSION=keep",
                     "Authorization": "Bearer app-token"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.read() == (
                b"/signin/resources/theme.css|http|KEYCLOAK_SESSION=keep|")
        for blocked in (
            "/signin/realms/master/protocol/openid-connect/token",
            "/signin/admin/realms/master",
            "/signin/realms/other/protocol/openid-connect/auth",
        ):
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(base + blocked, timeout=5)
            assert exc.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=3)
        storage.close()


def test_external_session_carries_tenant(tmp_path: Path):
    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    token = auth.external_login("alice", "analyst", "tenant-a")
    session = auth.session(token)
    assert session["tenant"] == "tenant-a"
    assert session["external"] is True
    assert auth.authorized(token, "read")
    assert not auth.authorized(token, "user_manage")


def test_oidc_password_grant_is_opt_in_and_uses_keycloak_direct_grant():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1", "alg": "RS256",
           "n": _int_b64(nums.n), "e": _int_b64(nums.e)}
    now = time.time()
    token = _signed(key, {
        "iss": "https://idp.example", "aud": "oculi",
        "exp": now + 300, "iat": now,
        "preferred_username": "alice", "email": "alice@example.com",
    })
    client = _client(jwk, token)
    with pytest.raises(OIDCError):
        client.password_grant("alice", "secret")
    client.password_login = True
    calls: list[tuple[str, dict]] = []

    def fake(url, data=None):
        calls.append((url, data or {}))
        if url.endswith("/jwks"):
            return {"keys": [jwk]}
        if url.endswith("/token"):
            return {"id_token": token}
        raise AssertionError(url)

    client._fetch_json = fake  # type: ignore[method-assign]
    claims = client.password_grant("alice", "secret", "123456")
    assert claims["preferred_username"] == "alice"
    assert calls[-2][1]["grant_type"] == "password"
    assert calls[-2][1]["username"] == "alice"
    assert calls[-2][1]["otp"] == "123456"
    assert calls[-1][0].endswith("/jwks")


def test_safe_next_path_rejects_header_and_absolute_injection():
    for value in ("/", "/events", "/events?range=24h", "/cases/42"):
        assert _safe_next_path(value) == value
    for value in (
        "//evil.example", "/\\evil.example", "https://evil.example",
        "/\r\nX-Audit: yes", "/%0d%0aX-Audit:%20yes", "/ok\nSet-Cookie: x=y",
        "", None, "events",
    ):
        assert _safe_next_path(value) == "/"


def test_safe_idp_path_only_publishes_the_oculi_realm():
    assert _safe_idp_path("/signin/realms/oculi") == "/signin/realms/oculi"
    assert (_safe_idp_path("/signin/realms/oculi/protocol/openid-connect/auth")
            == "/signin/realms/oculi/protocol/openid-connect/auth")
    assert (_safe_idp_path("/signin/resources/abc/theme.css")
            == "/signin/resources/abc/theme.css")
    for value in (
        "/signin/realms/master/.well-known/openid-configuration",
        "/signin/admin/realms/master",
        "/signin/realms/other/protocol/openid-connect/auth",
        "/signin/realms/oculi/../../admin/realms/master",
        "/signin/realms/oculi/%2e%2e/%2e%2e/admin",
        "/signin/resources/../admin",
        "/signin/realms/oculi\\..\\admin",
    ):
        assert _safe_idp_path(value) is None
    issuer = "https://oculi.example/signin/realms/site-a"
    assert (_safe_idp_path("/signin/realms/site-a/protocol/openid-connect/auth",
                          issuer)
            == "/signin/realms/site-a/protocol/openid-connect/auth")
    assert _safe_idp_path("/signin/realms/site-b/protocol", issuer) is None


def test_client_loopback_classification():
    assert _client_is_loopback("127.0.0.1")
    assert _client_is_loopback("::1")
    assert not _client_is_loopback("10.0.0.5")
    assert not _client_is_loopback("")


def test_admin_email_mapping_requires_a_verified_email():
    client = _client({})
    base = {"sub": "s1", "preferred_username": "alice",
            "email": "admin@example.com"}
    assert client.identity(base)["role"] == "viewer"
    assert client.identity({**base, "email_verified": False})["role"] == "viewer"
    assert client.identity({**base, "email_verified": True})["role"] == "admin"


def test_multi_audience_token_requires_matching_azp():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1",
           "n": _int_b64(nums.n), "e": _int_b64(nums.e)}
    now = time.time()
    base = {"iss": "https://idp.example", "aud": ["oculi", "other"],
            "exp": now + 300, "iat": now, "sub": "s1",
            "nonce": "nonce-1"}
    client = _client(jwk)
    with pytest.raises(OIDCError):
        client.verify_id_token(_signed(key, base), "nonce-1")
    with pytest.raises(OIDCError):
        client.verify_id_token(_signed(key, {**base, "azp": "other"}), "nonce-1")
    claims = client.verify_id_token(
        _signed(key, {**base, "azp": "oculi"}), "nonce-1")
    assert claims["sub"] == "s1"


def test_identity_reads_nested_role_claims():
    client = OIDCClient({
        "issuer": "https://idp.example", "client_id": "oculi",
        "redirect_uri": "https://oculi.example/auth/oidc/callback",
        "role_claim": "realm_access.roles", "default_role": "viewer",
    })
    ident = client.identity({
        "sub": "s1", "preferred_username": "someone",
        "realm_access": {"roles": ["offline_access", "analyst"]},
    })
    assert ident["role"] == "analyst"


def test_identity_maps_configured_role_names():
    client = OIDCClient({
        "issuer": "https://idp.example", "client_id": "oculi",
        "redirect_uri": "https://oculi.example/auth/oidc/callback",
        "role_claim": "realm_access.roles",
        "role_map": {"oculi-admin": "admin"}, "default_role": "viewer",
    })
    ident = client.identity({
        "sub": "s1", "preferred_username": "x",
        "realm_access": {"roles": ["oculi-admin"]},
    })
    assert ident["role"] == "admin"
    fallback = client.identity({"sub": "s2", "preferred_username": "y",
                                "realm_access": {"roles": ["unrelated"]}})
    assert fallback["role"] == "viewer"


def test_fetch_rejects_a_redirect_to_an_untrusted_host():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://example.com/steal")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = OIDCClient({
            "issuer": "https://idp.example", "client_id": "oculi",
            "redirect_uri": "https://oculi.example/cb",
            "allow_insecure_http": True,  # loopback is allowed for the test
        })
        with pytest.raises(OIDCError):
            client._fetch_json(
                f"http://127.0.0.1:{server.server_address[1]}/start")
    finally:
        server.shutdown()
        server.server_close()
