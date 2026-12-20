"""Tests for the Wyrmwood local profile control client and its Oculi proxy."""
from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from oculi.auth import Auth
from oculi.correlate import Correlator
from oculi.server import (
    _build_handler,
    _clone_handler,
    profile_artifact_filename,
)
from oculi.storage import Storage
from oculi.wyrm_control import WyrmControl, WyrmControlError

TOKEN = "test-control-token"


class _Upstream(BaseHTTPRequestHandler):
    profiles: dict[str, dict] = {}
    artifacts: dict[str, tuple[bytes, str]] = {}
    served: set[str] = set()

    def log_message(self, *args):  # keep test output quiet
        return

    def _auth(self) -> bool:
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self._reply(401, {"error": "bad token"})
            return False
        return True

    def _reply(self, status: int, payload: dict, ctype: str = "application/json"):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}

    def do_GET(self):  # noqa: N802
        path = self.path
        if not self._auth():
            return
        if path == "/api/v1/vpn/profiles":
            self._reply(200, {"profiles": list(self.profiles.values())})
            return
        if path == "/api/v1/actions/capabilities":
            self._reply(200, {"capabilities": ["block", "deauth", "bogus"]})
            return
        if path.startswith("/api/v1/actions/"):
            self._reply(200, {"action_id": path.rsplit("/", 1)[-1],
                              "target": "REDACTED", "state": "applied",
                              "steps": [{"step": "nft", "ok": True}],
                              "undo": True})
            return
        if path == "/api/v1/health":
            self._reply(200, {"status": "ok"})
            return
        if path == "/api/v1/version":
            self._reply(200, {"version": "0.3.0", "schema_version": 1})
            return
        if path.endswith("/artifact"):
            pid = path.split("/")[-2]
            profile = self.profiles.get(pid)
            if not profile or profile.get("revoked"):
                self._reply(404, {"error": "profile not found"})
                return
            if pid in self.served:
                self._reply(410, {"error": "artifact already consumed"})
                return
            body, ctype = self.artifacts[pid]
            self.served.add(pid)
            profile["consumed_at"] = "2026-12-07T15:00:00Z"
            extension = (".txt" if ctype.startswith("text/plain")
                         else ".mobileconfig")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="tablet{extension}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._reply(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path.startswith("/api/v1/actions/"):
            if not self._auth():
                return
            body = self._body()
            self._reply(200, {
                "action_id": "act-1", "target": body.get("target"),
                "state": "applied", "undo": True,
                "steps": [{"step": "nft", "ok": True},
                          {"step": "deauth", "ok": False,
                           "detail": "hostapd unavailable"}]})
            return
        if not self._auth():
            return
        body = self._body()
        if self.path == "/api/v1/vpn/profiles":
            kind = body.get("kind")
            if body.get("name") != "tablet" or kind not in {
                    "ikev2-psk", "ikev2-psk-android"}:
                self._reply(400, {"error": "invalid profile"})
                return
            pid = "b" * 32 if kind == "ikev2-psk-android" else "a" * 32
            ctype = ("text/plain; charset=utf-8" if kind == "ikev2-psk-android"
                     else "application/x-apple-aspen-config")
            profile = {
                "id": pid,
                "name": body["name"],
                "kind": body["kind"],
                "endpoint": "sensor.lan",
                "revision": "b" * 64,
                "created_at": "2026-12-07T14:00:00Z",
                "expires_at": "2026-12-08T14:00:00Z",
                "consumed_at": None,
                "revoked": False,
                "rotated_to": None,
                # Simulate an upstream regression. The proxy must strip it.
                "psk": "must-not-leak",
            }
            self.profiles[pid] = profile
            self.artifacts[pid] = (b"profile-artifact-bytes", ctype)
            self._reply(201, {"profile": profile})
            return
        if self.path == "/api/v1/vpn/verify":
            self._reply(200, {
                "state": "up", "live_state": "up", "provider": "strongswan",
                "peer_count": 2, "connected_peer_count": 1, "sa_count": 1,
                "checked_at": "2026-12-07T18:00:00Z",
                "connected_peers": ["tablet", "tablet", "  " + "x" * 80, 5],
            })
            return
        if self.path.endswith("/rotate"):
            pid = self.path.split("/")[-2]
            current = self.profiles.get(pid)
            if not current:
                self._reply(404, {"error": "profile not found"})
                return
            current["revoked"] = True
            new_id = "c" * 32
            replacement = dict(current, id=new_id, revoked=False,
                               consumed_at=None, rotated_to=None)
            self.profiles[new_id] = replacement
            self.artifacts[new_id] = (b"rotated-artifact-bytes", "text/plain")
            current["rotated_to"] = new_id
            self.served.discard(new_id)
            self._reply(201, {"profile": replacement, "rotated_from": pid})
            return
        self._reply(404, {"error": "not found"})

    def do_DELETE(self):  # noqa: N802
        if not self._auth():
            return
        if self.path.startswith("/api/v1/vpn/profiles/"):
            pid = self.path.rsplit("/", 1)[-1]
            profile = self.profiles.get(pid)
            if not profile:
                self._reply(404, {"error": "profile not found"})
                return
            profile["revoked"] = True
            self.artifacts.pop(pid, None)
            self._reply(200, {"id": pid, "revoked": True})
            return
        self._reply(404, {"error": "not found"})


@pytest.fixture()
def upstream():
    _Upstream.profiles = {}
    _Upstream.artifacts = {}
    _Upstream.served = set()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/api/v1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.fixture()
def proxy(tmp_path: Path, upstream):
    token_file = tmp_path / "wyrm.token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    token_file.chmod(0o600)
    auth = Auth(tmp_path / "users.json", require_auth=True)
    auth.add_user("admin", "admin-password-123", role="admin")
    auth.add_user("viewer", "viewer-password-123", role="viewer")
    auth.save_users()
    storage = Storage(tmp_path / "events.db")
    client = WyrmControl({"base_url": upstream, "token_file": str(token_file),
                          "timeout": 5})
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, wyrm_control=client)
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, login = _request(base, "POST", "/auth/login",
                                 {"username": "admin",
                                  "password": "admin-password-123"})
        assert status == 200, login
        status, viewer_login = _request(base, "POST", "/auth/login",
                                        {"username": "viewer",
                                         "password": "viewer-password-123"})
        assert status == 200, viewer_login
        yield base, login["token"], viewer_login["token"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def _request(base: str, method: str, path: str, body=None, token=None,
             raw: bool = False):
    data = json.dumps(body).encode() if body is not None else None
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = resp.read()
            if raw:
                return resp.status, payload, dict(resp.headers)
            return resp.status, json.loads(payload or b"{}")
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        if raw:
            return exc.code, payload, dict(exc.headers)
        try:
            parsed = json.loads(payload or b"{}")
        except json.JSONDecodeError:
            parsed = {"raw": payload.decode(errors="replace")}
        return exc.code, parsed


def test_client_rejects_public_base_url(tmp_path: Path):
    with pytest.raises(ValueError, match="loopback or a private LAN address"):
        WyrmControl({"base_url": "http://8.8.8.8:6666/api/v1",
                     "token_file": str(tmp_path / "missing")})


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")
def test_client_rejects_group_or_world_readable_token(tmp_path: Path):
    token_file = tmp_path / "wyrm.token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    token_file.chmod(0o644)
    with pytest.raises(ValueError, match="must not be readable or writable"):
        WyrmControl({"base_url": "http://127.0.0.1:6666/api/v1",
                     "token_file": str(token_file)})


def test_client_requires_token(tmp_path: Path):
    client = WyrmControl({"base_url": "http://127.0.0.1:1/api/v1",
                          "token_file": str(tmp_path / "missing")})
    assert client.configured is False
    with pytest.raises(WyrmControlError, match="not configured"):
        client.list_profiles()


def test_upstream_token_failure_is_not_an_oculi_401(tmp_path: Path, upstream):
    token_file = tmp_path / "wrong.token"
    token_file.write_text("wrong-token\n", encoding="utf-8")
    token_file.chmod(0o600)
    client = WyrmControl({"base_url": upstream,
                          "token_file": str(token_file)})
    with pytest.raises(WyrmControlError) as excinfo:
        client.list_profiles()
    assert excinfo.value.status == 502


def test_profile_artifact_filename_prefers_upstream_suffix():
    pid = "a" * 32
    assert profile_artifact_filename(
        pid, "application/x-apple-aspen-config", "") == "wyrm-aaaaaaaa.mobileconfig"
    assert profile_artifact_filename(
        pid, "text/plain; charset=utf-8",
        'attachment; filename="tablet.txt"') == "wyrm-aaaaaaaa.txt"
    assert profile_artifact_filename(
        pid, "text/plain; charset=utf-8",
        'attachment; filename="tablet.conf"') == "wyrm-aaaaaaaa.conf"
    assert profile_artifact_filename(
        pid, "application/vnd.strongswan.profile",
        "") == "wyrm-aaaaaaaa.sswan"
    # Path traversal and header injection cannot escape the suffix whitelist.
    assert profile_artifact_filename(
        pid, "text/plain",
        'attachment; filename="../../etc/passwd"') == "wyrm-aaaaaaaa.conf"
    assert profile_artifact_filename(
        pid, "text/plain",
        'attachment; filename="x.txt"; X-Evil: 1') == "wyrm-aaaaaaaa.txt"


def test_tls_handler_clone_preserves_wyrm_control(tmp_path: Path):
    auth = Auth(tmp_path / "users.json", require_auth=False)
    storage = Storage(tmp_path / "events.db")
    client = object()
    try:
        source = _build_handler(
            storage, auth, Correlator(), None, [], {}, tmp_path,
            wyrm_control=client)
        tls_handler = _clone_handler(source, tls_enabled=True)
        assert tls_handler.wyrm_control is client
    finally:
        storage.close()


def test_proxy_issues_lists_downloads_rotates_and_revokes(proxy):
    base, admin, viewer = proxy
    status, body = _request(base, "GET", "/api/wyrm/profiles", token=admin)
    assert status == 200 and body["profiles"] == []

    status, body = _request(base, "POST", "/api/wyrm/profiles",
                            {"name": "tablet", "kind": "ikev2-psk",
                             "ttl_seconds": 3600}, admin)
    assert status == 201, body
    profile = body["profile"]
    assert profile["endpoint"] == "sensor.lan"
    assert not (set(profile) & {"psk", "psk_secret", "private_key", "password",
                                "secret", "artifact", "artifact_bytes"})
    pid = profile["id"]

    status, body = _request(base, "GET", "/api/wyrm/profiles", token=admin)
    assert status == 200 and body["profiles"][0]["id"] == pid
    assert "must-not-leak" not in json.dumps(body)
    assert "must-not-leak" not in json.dumps(profile)

    status, payload, headers = _request(
        base, "GET", f"/api/wyrm/profiles/{pid}/artifact", token=admin,
        raw=True)
    assert status == 200
    assert payload == b"profile-artifact-bytes"
    assert headers.get("Content-Type") == "application/x-apple-aspen-config"
    assert headers.get("Cache-Control") == "no-store"
    assert "wyrm-aaaaaaaa.mobileconfig" in headers.get(
        "Content-Disposition", "")

    status, body = _request(base, "GET", f"/api/wyrm/profiles/{pid}/artifact",
                            token=admin)
    assert status == 410

    status, body = _request(base, "POST", f"/api/wyrm/profiles/{pid}/rotate",
                            {}, admin)
    assert status == 201, body
    replacement = body["profile"]
    assert replacement["id"] != pid
    assert replacement["rotated_to"] is None

    status, body = _request(base, "DELETE", f"/api/wyrm/profiles/{pid}",
                            token=admin)
    assert status == 200 and body["revoked"] is True

    status, body = _request(base, "POST", "/api/v1/wyrm/vpn/verify",
                            {}, admin)
    assert status == 200, body
    assert body["supported"] is True
    assert body["verified"] is True
    assert body["live_state"] == "up"
    assert body["sa_count"] == 1
    # Bounded, deduped, stripped, capped; non-strings are ignored.
    assert body["connected_peers"] == ["tablet", "x" * 64]

    status, body = _request(base, "GET", "/api/wyrm/profiles", token=viewer)
    assert status == 200
    status, body = _request(base, "POST", "/api/wyrm/profiles",
                            {"name": "tablet", "kind": "ikev2-psk"}, viewer)
    assert status == 403
    status, body = _request(
        base, "GET", f"/api/wyrm/profiles/{replacement['id']}/artifact",
        token=viewer)
    assert status == 403

    status, body = _request(base, "GET", "/api/wyrm/profiles")
    assert status == 401


def test_proxy_issues_android_text_sheet(proxy):
    base, admin, _viewer = proxy
    status, body = _request(base, "POST", "/api/wyrm/profiles",
                            {"name": "tablet", "kind": "ikev2-psk-android",
                             "ttl_seconds": 3600}, admin)
    assert status == 201, body
    profile = body["profile"]
    assert profile["kind"] == "ikev2-psk-android"
    pid = profile["id"]

    status, payload, headers = _request(
        base, "GET", f"/api/wyrm/profiles/{pid}/artifact", token=admin,
        raw=True)
    assert status == 200
    assert payload == b"profile-artifact-bytes"
    assert headers.get("Content-Type") == "text/plain; charset=utf-8"
    assert "wyrm-bbbbbbbb.txt" in headers.get("Content-Disposition", "")


def test_proxy_reports_unconfigured_api(tmp_path: Path):
    auth = Auth(tmp_path / "users.json", require_auth=True)
    auth.add_user("admin", "admin-password-123", role="admin")
    auth.save_users()
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, wyrm_control=None)
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, login = _request(base, "POST", "/auth/login",
                                 {"username": "admin",
                                  "password": "admin-password-123"})
        assert status == 200 and login.get("token")
        status, body = _request(base, "GET", "/api/wyrm/profiles",
                                token=login["token"])
        assert status == 200
        assert body["configured"] is False
        assert body["profiles"] == []
        status, body = _request(base, "POST", "/api/v1/wyrm/vpn/verify",
                                {}, login["token"])
        assert status == 501
        assert body["supported"] is False
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_enrollment_is_admin_only_and_one_time(proxy):
    base, admin, viewer = proxy
    status, body = _request(base, "POST", "/api/wyrm/profiles",
                            {"name": "tablet", "kind": "ikev2-psk",
                             "ttl_seconds": 3600}, admin)
    assert status == 201, body
    pid = body["profile"]["id"]

    status, _ = _request(base, "POST", f"/api/wyrm/profiles/{pid}/enroll",
                         {"name": "tablet"}, viewer)
    assert status == 403

    status, body = _request(base, "POST", f"/api/wyrm/profiles/{pid}/enroll",
                            {"name": "tablet", "ip": "127.0.0.1"}, admin)
    assert status == 201, body
    code = body["code"]
    assert "/enroll#c=" in body["url"]
    assert "<svg" in body["svg"]

    # The page is public but carries no credentials.
    status, page, headers = _request(base, "GET", "/enroll", raw=True)
    assert status == 200
    assert b"Enrollment code" in page
    assert b"profile-artifact-bytes" not in page
    assert headers.get("Cache-Control") == "no-store"

    # A code bound to another address is refused before consumption.
    status, bound = _request(base, "POST", f"/api/wyrm/profiles/{pid}/enroll",
                             {"name": "tablet", "ip": "10.9.8.7"}, admin)
    assert status == 201, bound
    status, _ = _request(base, "POST", "/enroll/claim",
                         {"code": bound["code"]})
    assert status == 403

    status, claimed = _request(base, "POST", "/enroll/claim", {"code": code})
    assert status == 200, claimed
    assert claimed["content"] == "profile-artifact-bytes"
    status, _ = _request(base, "POST", "/enroll/claim", {"code": code})
    assert status == 410
    status, _ = _request(base, "POST", "/enroll/claim", {"code": "ZZZZZZZZ"})
    assert status == 404


def test_action_proxy_negotiates_capabilities_and_keeps_step_truth(proxy):
    base, admin, viewer = proxy
    status, _ = _request(base, "GET", "/api/wyrm/actions/capabilities",
                         token=viewer)
    assert status == 403

    status, body = _request(base, "GET", "/api/wyrm/actions/capabilities",
                            token=admin)
    assert status == 200
    assert body["capabilities"] == ["block", "deauth"]  # unknown verb dropped

    status, body = _request(base, "POST", "/api/wyrm/actions/block",
                            {"target": "REDACTED", "ttl_s": 900}, admin)
    assert status == 200
    assert body["action_id"] == "act-1"
    assert body["target"] == "REDACTED"
    # A partial failure is reported per step, never collapsed to success.
    assert body["steps"][1] == {"step": "deauth", "ok": False,
                               "detail": "hostapd unavailable"}

    status, _ = _request(base, "POST", "/api/wyrm/actions/rm-rf", {}, admin)
    assert status == 400

    status, body = _request(base, "GET", "/api/wyrm/actions/act-1",
                            token=admin)
    assert status == 200 and body["action_id"] == "act-1"


def test_cafile_must_exist(tmp_path):
    token = tmp_path / "t"
    token.write_text("x")
    token.chmod(0o600)
    with pytest.raises(ValueError, match="cafile"):
        WyrmControl({"base_url": "https://192.168.1.1/cgi-bin/x",
                     "token_file": str(token),
                     "cafile": str(tmp_path / "missing.pem")})


def test_actions_token_file_must_be_private(tmp_path):
    token = tmp_path / "t"
    token.write_text("x")
    token.chmod(0o600)
    loose = tmp_path / "a"
    loose.write_text("y")
    loose.chmod(0o644)
    with pytest.raises(ValueError, match="actions_token_file"):
        WyrmControl({"base_url": "http://127.0.0.1:6666/api/v1",
                     "token_file": str(token),
                     "actions_token_file": str(loose)})
