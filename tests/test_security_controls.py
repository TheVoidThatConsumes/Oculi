"""Cross-origin/CSRF, secret-redaction, and untrusted-name regression tests.

These exercise the server and storage layers only; Web view files are owned by
another workstream and are covered by tests/test_web_security.py.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from ocelli import sbom
from ocelli.auth import Auth, RateLimiter
from ocelli.correlate import Correlator
from ocelli.server import _build_handler, _query_timed_out
from ocelli.storage import Storage


def request(base: str, path: str, method: str = "GET", body=None, token=None,
            origin=None, extra=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if origin:
        headers["Origin"] = origin
    headers.update(extra or {})
    req = urllib.request.Request(base + path, data=data, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), dict(exc.headers)


@pytest.fixture()
def api(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    auth.add_user("admin", "pw", role="admin")
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(
        storage, auth, Correlator(), None, ["http://allowed.example"], {},
        tmp_path, [],
    )
    handler.tls = True
    handler.login_limiter = RateLimiter()
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base, storage
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def login(base: str) -> str:
    status, body, _ = request(
        base, "/auth/login", "POST", {"username": "admin", "password": "pw"})
    assert status == 200
    return json.loads(body)["token"]


def test_cross_origin_post_rejected_and_same_origin_allowed(api):
    base, _ = api
    token = login(base)
    report = {
        "report": {
            "tool": "test", "repo": "r", "timestamp": "2026-12-01T00:00:00Z",
            "findings": [], "summary": {"total": 0},
        },
    }
    assert request(base, "/api/reports", "POST", report, token,
                   origin="http://evil.example")[0] == 403
    assert request(base, "/api/reports", "POST", report, token,
                   extra={"Sec-Fetch-Site": "cross-site"})[0] == 403
    # Same-origin browser request (handler is on the TLS/API listener).
    same_origin = "https://127.0.0.1:" + base.rsplit(":", 1)[1]
    assert request(base, "/api/reports", "POST", report, token,
                   origin=same_origin)[0] == 200
    # Explicitly allowlisted cross-origin deployment.
    assert request(base, "/api/reports", "POST", report, token,
                   origin="http://allowed.example")[0] == 200
    # CLI/agent requests without an Origin remain accepted.
    assert request(base, "/api/reports", "POST", report, token)[0] == 200


def test_preflight_only_allows_explicit_origins(api):
    base, _ = api
    assert request(base, "/api/reports", "OPTIONS",
                   origin="http://evil.example")[0] == 403
    status, _, headers = request(base, "/api/reports", "OPTIONS",
                                 origin="http://allowed.example")
    assert status == 204
    assert headers.get("Access-Control-Allow-Origin") == "http://allowed.example"
    assert headers.get("Access-Control-Allow-Methods") == "GET, POST, OPTIONS"


def test_login_audit_and_response_never_store_secrets(api):
    base, storage = api
    password = "SuperSecret-Not-In-Audit"
    otp = "654321"
    status, body, _ = request(
        base, "/auth/login", "POST",
        {"username": "admin", "password": password, "otp": otp},
    )
    assert status == 401
    assert password not in body and otp not in body
    audit = storage.list_audit()
    failed = [row for row in audit if row["action"] == "login_failed"]
    assert failed
    serialized = json.dumps(failed)
    assert password not in serialized
    assert otp not in serialized
    assert "mfa" in serialized  # only a boolean flag is recorded


def test_bearer_token_is_not_reflected(api):
    base, storage = api
    token = "SHOULD-NOT-APPEAR-IN-LOGS-OR-BODY"
    status, body, headers = request(
        base, "/events", extra={"Authorization": f"Bearer {token}"})
    assert status == 401
    assert token not in body
    assert token not in json.dumps(storage.list_audit())
    assert headers.get("WWW-Authenticate", "").find(token) == -1


def test_report_storage_treats_proto_names_as_data(tmp_path: Path):
    s = Storage(tmp_path / "reports.db")
    base = {
        "tool": "vsac", "repo": "demo", "timestamp": "2026-12-01T00:00:00Z",
        "findings": [], "summary": {"total": 0},
    }
    first = {
        **base,
        "dependencies": [{
            "name": "__proto__", "version": "1.0.0",
            "purl": "pkg:npm/__proto__@1.0.0", "severity": "HIGH",
        }],
    }
    second = {
        **base,
        "dependencies": [{
            "name": "constructor", "version": "2.0.0",
            "purl": "pkg:npm/constructor@2.0.0", "severity": "LOW",
        }],
    }
    a = s.save_report(first, name="__proto__")
    b = s.save_report(second, name="constructor")
    stored = s.get_report(a)
    assert stored["report"]["dependencies"][0]["name"] == "__proto__"
    assert s.get_report(b)["report"]["dependencies"][0]["name"] == "constructor"

    diff = s.report_diff(a, b)
    assert [d["name"] for d in diff["added"]] == ["constructor"]
    assert [d["name"] for d in diff["removed"]] == ["__proto__"]
    # No Python mapping magic: the literal key is preserved as data.
    assert "__proto__" in json.dumps(stored["report"])


def test_sbom_normalization_preserves_untrusted_package_names():
    normalized = sbom.normalize({
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": "__proto__"}},
        "components": [
            {"name": "__proto__", "version": "1.0.0",
             "purl": "pkg:npm/__proto__@1.0.0"},
            {"name": "constructor", "version": "2.0.0",
             "purl": "pkg:npm/constructor@2.0.0"},
        ],
    })
    assert [d["name"] for d in normalized["dependencies"]] == [
        "__proto__", "constructor"]
    assert normalized["repo"] == "__proto__"


def test_sqlite_backup_excludes_config_and_key_material(tmp_path: Path):
    config = tmp_path / "cfg"
    config.mkdir()
    (config / "ca.key").write_text("-----BEGIN PRIVATE KEY-----\nCA-SECRET\n")
    (config / "users.json").write_text(
        json.dumps([{"username": "admin", "hash": "PASSWORD-HASH-SECRET"}]))
    (config / "server.json").write_text('{"token": "CONFIG-TOKEN-SECRET"}')

    storage = Storage(tmp_path / "events.db")
    storage.insert({
        "event_type": "flow", "timestamp": "2026-12-01T00:00:00Z",
        "source": "test", "host": "h", "data": {"src_ip": "1.2.3.4"},
    })
    out = storage.backup(tmp_path / "backup.db")
    payload = out.read_bytes()
    assert payload.startswith(b"SQLite format 3")
    for secret in (b"CA-SECRET", b"PASSWORD-HASH-SECRET", b"CONFIG-TOKEN-SECRET"):
        assert secret not in payload
    storage.close()


def test_cross_origin_put_and_delete_are_rejected(api):
    base, _ = api
    token = login(base)
    for method, path, body in (
        ("DELETE", "/api/searches/999999", None),
        ("DELETE", "/api/reports/999999", None),
        ("DELETE", "/api/objects/999999", None),
        ("PUT", "/api/objects/999999", {"payload": {}, "name": "x"}),
    ):
        status, _, _ = request(base, path, method, body, token,
                               origin="http://evil.example")
        assert status == 403
        # CLI/non-browser callers without an Origin still reach the handler.
        status, _, _ = request(base, path, method, body, token)
        assert status in (200, 400, 404)


def test_query_timeout_detection_is_narrow():
    class QueryCanceled(Exception):
        pass

    assert _query_timed_out(QueryCanceled("canceling statement due to statement timeout"))
    assert not _query_timed_out(ValueError("bad query"))
