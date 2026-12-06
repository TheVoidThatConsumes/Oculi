"""HTTP integration for the newly wired control-plane endpoints."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from ocelli import control, maintenance, protectionsecrets, setupdraft, sigma, suppressions
from ocelli.auth import Auth
from ocelli.correlate import Correlator
from ocelli.server import _build_handler
from ocelli.storage import Storage


def _request(base: str, method: str, path: str, body=None, token=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, headers=headers,
                                method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        try:
            parsed = json.loads(payload or b"{}")
        except json.JSONDecodeError:
            parsed = {"raw": payload.decode(errors="replace")}
        return exc.code, parsed


@pytest.fixture()
def api(tmp_path: Path, monkeypatch):
    users = tmp_path / "users.json"
    auth = Auth(users)
    auth.add_user("admin", "correct-horse-battery", role="admin")
    auth.add_user("victim", "victim-password-123", role="viewer")
    auth.save_users()
    storage = Storage(tmp_path / "events.db")
    sigma_rules = sigma.load_rules(
        Path(__file__).resolve().parents[1] / "ocelli" / "rules" / "sigma")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, sigma_rules=sigma_rules)
    handler.tls = True
    from http.server import ThreadingHTTPServer

    monkeypatch.setattr(control, "CONFIG", tmp_path / "control" / "protection.json")
    monkeypatch.setattr(control, "REPO", tmp_path / "repo")
    monkeypatch.setattr(control, "JOBS", control.Jobs(tmp_path / "control" / "jobs.json"))
    monkeypatch.setattr(protectionsecrets, "SECRETS_FILE",
                        tmp_path / "control" / "protection-credentials.json")
    monkeypatch.setattr(setupdraft, "DRAFT_FILE",
                        tmp_path / "control" / "setup-draft.json")
    monkeypatch.setattr(control, "LIVE_RESTORE_RESULT",
                        tmp_path / "live-restore-result.json")
    monkeypatch.setattr(control, "LIVE_RESTORE_HELPER", tmp_path / "missing-helper")
    monkeypatch.setattr(maintenance, "FILE", tmp_path / "maintenance.json")
    monkeypatch.setattr(suppressions, "FILE", tmp_path / "suppressions.json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    status, login = _request(base, "POST", "/auth/login",
                             {"username": "admin",
                              "password": "correct-horse-battery"})
    assert status == 200, login
    token = login["token"]
    try:
        yield base, token, auth, tmp_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_setup_draft_nested_round_trip(api):
    base, token, _, tmp_path = api
    payload = {
        "tls": {"enabled": True, "mode": "self-signed",
                "hostname": "ocelli.example.invalid", "port": 443},
        "data": {"retention_days": 45, "storage_backend": "postgres"},
        "protection": {"enabled": False, "offsite_kind": "none"},
    }
    status, body = _request(base, "PUT", "/api/v1/system/setup/draft",
                            payload, token)
    assert status == 200, body
    assert body["draft"]["tls"]["hostname"] == "ocelli.example.invalid"
    assert body["draft"]["retention_days"] == 45
    status, body = _request(base, "GET", "/api/v1/system/setup/draft",
                            token=token)
    assert status == 200
    assert body["draft"]["data"]["storage_backend"] == "postgres"
    assert (tmp_path / "control" / "setup-draft.json").exists()
    status, body = _request(base, "DELETE", "/api/v1/system/setup/draft",
                            {}, token)
    assert status == 200 and body["removed"] is True


def test_identity_mfa_and_delete(api):
    base, token, auth, _ = api
    status, body = _request(
        base, "POST", "/api/v1/admin/identity/users/victim/mfa/enable",
        {}, token)
    assert status == 200, body
    mfa = body["mfa"]
    assert mfa["secret"] and mfa["provisioning_uri"] and mfa["recovery_codes"]
    assert auth.list_users()[1]["mfa"] is True

    status, body = _request(
        base, "POST", "/api/v1/admin/identity/users/victim/mfa/disable",
        {}, token)
    assert status == 200, body
    assert auth.list_users()[1]["mfa"] is False

    status, body = _request(
        base, "DELETE", "/api/v1/admin/identity/users/victim",
        {"reauth": {"password": "correct-horse-battery"}}, token)
    assert status == 200, body
    assert body["deleted"] is True
    assert [u["username"] for u in auth.list_users()] == ["admin"]


def test_identity_delete_self_is_rejected(api):
    base, token, auth, _ = api
    status, body = _request(
        base, "DELETE", "/api/v1/admin/identity/users/admin",
        {"reauth": {"password": "correct-horse-battery"}}, token)
    assert status == 400
    assert "own account" in body["error"]
    assert auth.list_users()[0]["username"] == "admin"


def test_protection_credentials_are_write_only(api):
    base, token, _, tmp_path = api
    status, body = _request(
        base, "POST", "/api/v1/admin/protection/credentials",
        {"kind": "s3", "credentials": {"secret_key": "s3-write-only"}}, token)
    assert status == 200, body
    assert body["status"] == {"secret_key": True}
    assert "s3-write-only" not in json.dumps(body)
    raw = (tmp_path / "control" / "protection-credentials.json").read_text()
    assert "s3-write-only" in raw

    # The protection GET exposes only presence flags.
    status, body = _request(base, "GET", "/api/v1/admin/protection",
                            token=token)
    assert status == 200
    assert "s3-write-only" not in json.dumps(body)


def test_protection_test_explicitly_degrades(api):
    base, token, _, _ = api
    status, body = _request(base, "POST", "/api/v1/admin/protection/test",
                            {"target": {"kind": "smb", "host": "nas",
                                        "share": "backups"}}, token)
    assert status == 501
    assert "mounted" in body["error"]

    status, body = _request(base, "POST", "/api/v1/admin/protection/test",
                            {"target": {"kind": "s3",
                                        "endpoint": "s3.example.invalid",
                                        "bucket": "backups"}}, token)
    assert status == 400
    assert "required" in body["error"]


def test_live_restore_status_and_strong_step_up(api):
    base, token, _, _ = api
    status, body = _request(base, "GET",
                            "/api/v1/admin/protection/live-restore",
                            token=token)
    assert status == 200
    assert body["state"] == "none"
    assert body["available"] is False

    # Force the session outside the five-minute live-cutover window.
    api[2]._sessions[token]["created"] -= 1000
    status, body = _request(
        base, "POST", "/api/v1/admin/protection/live-restore",
        {"snapshot": "abc123", "confirm": "LIVE-RESTORE"}, token)
    assert status == 403 and body.get("step_up") is True

    status, body = _request(
        base, "POST", "/api/v1/admin/protection/live-restore",
        {"snapshot": "abc123", "confirm": "LIVE-RESTORE",
         "reauth": {"password": "correct-horse-battery"}}, token)
    assert status == 400
    assert "helper" in body["error"]


def test_detection_coverage_and_risk_api(api):
    base, token, _, _ = api
    status, body = _request(base, "GET", "/api/detections", token=token)
    assert status == 200
    coverage = body.get("coverage") or {}
    assert coverage["tagged_rules"] >= 45
    assert coverage["techniques"]

    alert = {
        "event_type": "alert",
        "timestamp": "2026-12-04T00:00:00Z",
        "source": "test",
        "host": "host-1",
        "data": {
            "src_ip": "203.0.113.5",
            "alert": {
                "signature": "test alert", "category": "credential-access",
                "severity": 1,
                "metadata": {"confidence": [90],
                             "mitre_technique_id": ["T1110"]},
            },
        },
    }
    status, body = _request(base, "POST", "/ingest", alert, token)
    assert status == 200, body
    status, body = _request(base, "GET", "/api/risk", token=token)
    assert status == 200
    assert any(row["entity"] == "203.0.113.5" and row["kind"] == "ip"
               for row in body["entities"])


def test_ingest_sanitizes_control_bytes(api):
    base, token, _, _ = api
    event = {
        "id": "control-bytes-1", "event_type": "http",
        "timestamp": "2026-12-06T00:00:00Z", "source": "test",
        "host": "host-1",
        "data": {"http": {"method": "\x05\x04\x00", "url": "/"}},
    }
    status, body = _request(base, "POST", "/ingest", event, token)
    assert status == 200, body
    assert body["accepted"] == 1


def test_suppression_api_and_ingest_suppression(api):
    base, token, _, _ = api
    status, body = _request(
        base, "POST", "/api/v1/admin/detections/suppressions",
        {"rule_id": "SIGMA-HTTP-PATH-TRAVERSAL", "field": "data.src_ip",
         "op": "cidr", "value": "203.0.113.0/24", "reason": "scanner"},
        token)
    assert status == 200, body
    entry = body["suppression"]
    status, body = _request(base, "GET",
                            "/api/v1/admin/detections/suppressions",
                            token=token)
    assert status == 200 and len(body["suppressions"]) == 1

    event = {
        "id": "suppressed-http-1", "event_type": "http",
        "timestamp": "2026-12-06T00:00:00Z", "source": "test",
        "host": "host-1",
        "data": {"src_ip": "203.0.113.5", "http": {"url": "/../../etc/passwd"}},
    }
    status, body = _request(base, "POST", "/ingest", event, token)
    assert status == 200, body
    assert body["suppressed"] == 1
    assert body["alerts_generated"] == 0

    status, body = _request(
        base, "DELETE",
        f"/api/v1/admin/detections/suppressions/{entry['id']}",
        {"reauth": {"password": "correct-horse-battery"}}, token)
    assert status == 200 and body["removed"] is True
