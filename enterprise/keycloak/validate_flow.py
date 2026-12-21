#!/usr/bin/env python3
"""End-to-end OIDC validation against a real Keycloak container.

What this proves:
  * Oculi discovery, authorization-code + PKCE, token exchange, JWKS
    signature verification, and identity mapping against Keycloak;
  * the browser flow reaches the dashboard with an Oculi session;
  * Keycloak-initiated back-channel logout revokes the Oculi session.

Requires Docker. The disposable Keycloak container is removed unless --keep.
"""
from __future__ import annotations

import argparse
import base64
import html
import http.cookiejar
import json
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from oculi.auth import Auth  # noqa: E402
from oculi.correlate import Correlator  # noqa: E402
from oculi.oidc import OIDCClient  # noqa: E402
from oculi.server import _build_handler  # noqa: E402
from oculi.storage import Storage  # noqa: E402

KC_NAME = "oculi-keycloak-validate"
KC_PORT = 18080
KC = f"http://127.0.0.1:{KC_PORT}"
REALM = "oculi"
USER = "alice"
PASSWORD = secrets.token_urlsafe(18)
ADMIN_PASSWORD = secrets.token_urlsafe(18)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(method: str, url: str, *, data: bytes | None = None,
            headers: dict | None = None, opener=None, timeout: float = 10):
    req = urllib.request.Request(url, data=data, method=method)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    if opener is not None:
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def wait_http(url: str, timeout: float = 120) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status < 500:
                    return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {url}")


def start_keycloak() -> None:
    subprocess.run(["docker", "rm", "-f", KC_NAME], capture_output=True)
    subprocess.run([
        "docker", "run", "-d", "--name", KC_NAME,
        "-p", f"127.0.0.1:{KC_PORT}:8080",
        "--add-host=host.docker.internal:host-gateway",
        "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
        "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={ADMIN_PASSWORD}",
        "quay.io/keycloak/keycloak:26.0@sha256:09a381c715ab0b111835b70f2905955274843a219c6f27efb348e4d9f4086858", "start-dev",
    ], check=True, capture_output=True)
    wait_http(f"{KC}/realms/master")


def admin_token() -> str:
    body = urllib.parse.urlencode({
        "grant_type": "password", "client_id": "admin-cli",
        "username": "admin", "password": ADMIN_PASSWORD,
    }).encode()
    with request("POST", f"{KC}/realms/master/protocol/openid-connect/token",
                 data=body, timeout=60,
                 headers={"Content-Type": "application/x-www-form-urlencoded"}) as r:
        return json.loads(r.read())["access_token"]


def admin(method: str, path: str, token: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {token}",
               "Content-Type": "application/json"}
    try:
        return request(method, f"{KC}/admin{path}", data=data, headers=headers,
                       timeout=60)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return exc
        raise


def configure_keycloak(redirect_uri: str) -> tuple[str, str]:
    print("   admin token")
    token = admin_token()
    try:
        admin("DELETE", f"/realms/{REALM}", token).close()
    except Exception:
        pass
    print("   create realm")
    admin("POST", "/realms", token, {
        "realm": REALM, "enabled": True, "sslRequired": "NONE",
        "registrationAllowed": False,
    }).close()
    # Keycloak 26 defaults new realms to the VERIFY_PROFILE required action;
    # the disposable test user has no profile to complete.
    try:
        with admin("GET", f"/realms/{REALM}/authentication/required-actions",
                   token) as resp:
            actions = json.loads(resp.read())
        for action in actions:
            if action.get("alias") == "VERIFY_PROFILE":
                action["enabled"] = False
                action["defaultAction"] = False
                admin("PUT",
                      f"/realms/{REALM}/authentication/required-actions/"
                      "VERIFY_PROFILE", token, action).close()
    except Exception:
        pass
    print("   create client")
    admin("POST", f"/realms/{REALM}/clients", token, {
        "clientId": "oculi", "enabled": True, "publicClient": True,
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "protocol": "openid-connect",
        "redirectUris": [redirect_uri],
        "webOrigins": ["+"],
        "attributes": {
            "pkce.code.challenge.method": "S256",
            # Keycloak runs in a container: loopback is the container itself.
            "backchannel.logout.url": (
                "http://host.docker.internal:"
                + str(urllib.parse.urlparse(redirect_uri).port)
                + "/auth/oidc/logout"),
            "backchannel.logout.session.required": "true",
        },
    }).close()
    print("   create user (password hashing can take a few seconds)")
    with admin("POST", f"/realms/{REALM}/users", token, {
        "username": USER, "enabled": True, "email": "alice@example.com",
        "emailVerified": True, "requiredActions": [],
        "credentials": [{"type": "password", "value": PASSWORD,
                         "temporary": False}],
    }) as resp:
        _ = resp.read()
    with admin("GET", f"/realms/{REALM}/users?username={USER}", token) as resp:
        user_id = json.loads(resp.read())[0]["id"]
    return token, user_id


def parse_form(page: str) -> tuple[str, dict[str, str]]:
    action = re.search(r'<form[^>]+action="([^"]+)"', page, re.I)
    if not action:
        raise RuntimeError("Keycloak login page has no form action")
    action_url = html.unescape(action.group(1))
    fields: dict[str, str] = {}
    for match in re.finditer(r'<input([^>]+)>', page, re.I):
        attrs = match.group(1)
        name = re.search(r'name="([^"]+)"', attrs, re.I)
        value = re.search(r'value="([^"]*)"', attrs, re.I)
        if name:
            fields[html.unescape(name.group(1))] = html.unescape(
                value.group(1) if value else "")
    fields["username"] = USER
    fields["password"] = PASSWORD
    return action_url, fields


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true",
                        help="keep the Keycloak container for inspection")
    parser.add_argument("--reuse", action="store_true",
                        help="reuse an already-running validate container")
    parser.add_argument("--browser", action="store_true",
                        help="use a real Chromium browser via Playwright")
    args = parser.parse_args()
    if not subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        print("FAIL: docker is not available", file=sys.stderr)
        return 2

    oculi_port = free_port()
    redirect_uri = f"http://127.0.0.1:{oculi_port}/auth/oidc/callback"
    tmp = Path(tempfile.mkdtemp(prefix="oculi-keycloak-"))
    storage = None
    server = None
    try:
        print("1. starting Keycloak")
        if args.reuse:
            running = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", KC_NAME],
                capture_output=True, text=True).stdout.strip()
            if running != "true":
                start_keycloak()
            else:
                wait_http(f"{KC}/realms/master")
        else:
            start_keycloak()
        print("2. provisioning realm/client/user")
        admin_token_value, user_id = configure_keycloak(redirect_uri)

        client = OIDCClient({
            "issuer": f"{KC}/realms/{REALM}",
            "client_id": "oculi",
            "redirect_uri": redirect_uri,
            "allow_insecure_http": True,
            "default_role": "analyst",
            "default_tenant": "tenant-a",
        })
        auth = Auth(tmp / "users.json", require_auth=True,
                    allow_external=True)
        storage = Storage(tmp / "events.db")
        handler = _build_handler(
            storage, auth, Correlator(), None, [], {}, tmp, [],
            oidc=client)
        handler.tls = False
        # Bind all interfaces so the Keycloak container can reach the
        # back-channel endpoint through host.docker.internal. This is a
        # disposable test server on an ephemeral port.
        server = ThreadingHTTPServer(("0.0.0.0", oculi_port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        base = f"http://127.0.0.1:{oculi_port}"
        browser = None
        driver = None
        if args.browser:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.chrome.service import Service
            from selenium.webdriver.common.by import By
            from selenium.webdriver.support.ui import WebDriverWait

            print("3. running authorization-code flow in Chromium")
            options = Options()
            options.binary_location = "/usr/bin/chromium"
            options.add_argument("--headless=new")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-dev-shm-usage")
            driver = webdriver.Chrome(
                service=Service("/usr/bin/chromedriver"), options=options)
            driver.get(base + "/auth/oidc/start?next=/events")
            WebDriverWait(driver, 30).until(
                lambda d: d.find_elements(By.ID, "username"))
            driver.find_element(By.ID, "username").send_keys(USER)
            driver.find_element(By.ID, "password").send_keys(PASSWORD)
            driver.find_element(By.ID, "kc-login").click()
            WebDriverWait(driver, 30).until(
                lambda d: "/events" in d.current_url)
            if "unauthorized" in driver.find_element(
                    By.TAG_NAME, "body").text.lower():
                raise RuntimeError("Chromium reached /events without a session")
            cookies = "; ".join(
                f"{c['name']}={c['value']}" for c in driver.get_cookies())
            req = urllib.request.Request(base + "/auth/me")
            req.add_header("Cookie", cookies)
            with urllib.request.urlopen(req, timeout=10) as resp:
                me = json.loads(resp.read())
            browser_cookie_header = cookies
        else:
            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(jar))
            print("3. running authorization-code browser flow")
            with opener.open(base + "/auth/oidc/start?next=/events",
                             timeout=15) as resp:
                page_html = resp.read().decode("utf-8", "replace")
                if resp.geturl().startswith(base):
                    raise RuntimeError(
                        f"unexpected Oculi response: {resp.geturl()}")
            action, fields = parse_form(page_html)
            body = urllib.parse.urlencode(fields).encode()
            # Keycloak marks its auth-session cookies Secure even on the local
            # HTTP dev listener; urllib therefore refuses to send them.
            cookie_header = "; ".join(f"{c.name}={c.value}" for c in jar)
            try:
                with opener.open(urllib.request.Request(
                        action, data=body, method="POST",
                        headers={
                            "Content-Type":
                                "application/x-www-form-urlencoded",
                            "Cookie": cookie_header}),
                        timeout=30) as resp:
                    final_url = resp.geturl()
                    resp.read()
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:600]
                raise RuntimeError(
                    f"login POST {action} -> HTTP {exc.code} at "
                    f"{exc.geturl()}: {detail}") from exc
            if "/events" not in final_url:
                raise RuntimeError(f"login did not reach /events: {final_url}")
            with opener.open(base + "/auth/me", timeout=10) as resp:
                me = json.loads(resp.read())
        if me.get("username") != USER:
            raise RuntimeError(f"wrong /auth/me identity: {me}")
        subject = next(
            (s.get("subject") for s in auth._sessions.values()
             if s.get("username") == USER), None)
        if not subject:
            raise RuntimeError("session has no OIDC subject")
        print(f"   PASS: browser flow -> {me['username']} ({me['role']})")

        print("4. triggering Keycloak back-channel logout")
        with admin("POST", f"/realms/{REALM}/users/{user_id}/logout",
                   admin_token_value) as resp:
            _ = resp.read()
        revoked = False
        for _ in range(20):
            if driver is not None:
                req = urllib.request.Request(base + "/auth/me")
                req.add_header("Cookie", browser_cookie_header)
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        if resp.status == 401:
                            revoked = True
                            break
                except urllib.error.HTTPError as exc:
                    if exc.code == 401:
                        revoked = True
                        break
            else:
                try:
                    with opener.open(base + "/auth/me", timeout=5) as resp:
                        if resp.status == 401:
                            revoked = True
                            break
                except urllib.error.HTTPError as exc:
                    if exc.code == 401:
                        revoked = True
                        break
            time.sleep(1)
        if driver is not None:
            driver.quit()
        if not revoked:
            raise RuntimeError("back-channel logout did not revoke the session")
        print("   PASS: back-channel logout revoked the Oculi session")
        print("RESULT: PASS")
        return 0
    except Exception as exc:
        jar = locals().get("jar")
        auth_obj = locals().get("auth")
        if jar is not None:
            print("DEBUG cookies: " + repr(
                [(c.name, c.secure, c.domain) for c in jar]), file=sys.stderr)
        if auth_obj is not None:
            print("DEBUG sessions: " + repr(
                [(s.get("username"), s.get("role"))
                 for s in auth_obj._sessions.values()]), file=sys.stderr)
        base = locals().get("base")
        if jar is not None and base:
            value = next((c.value for c in jar if c.name == "oculi_session"), None)
            if value:
                req = urllib.request.Request(base + "/events")
                req.add_header("Cookie", f"oculi_session={value}")
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        print(f"DEBUG explicit cookie /events -> {resp.status}",
                              file=sys.stderr)
                except urllib.error.HTTPError as exc:
                    print(f"DEBUG explicit cookie /events -> {exc.code}",
                          file=sys.stderr)
            try:
                with opener.open(base + "/events", timeout=5) as resp:
                    print(f"DEBUG jar /events -> {resp.status}", file=sys.stderr)
            except urllib.error.HTTPError as exc:
                print(f"DEBUG jar /events -> {exc.code}", file=sys.stderr)
        print(f"RESULT: FAIL: {exc}", file=sys.stderr)
        return 1
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if storage is not None:
            storage.close()
        if not args.keep:
            subprocess.run(["docker", "rm", "-f", KC_NAME],
                           capture_output=True)


if __name__ == "__main__":
    raise SystemExit(main())
