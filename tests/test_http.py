"""Small HTTP integration tests for the security-sensitive routes."""
from __future__ import annotations

import base64
import json
import sqlite3
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from oculi import mfa
from oculi import sigma as sigma_engine
from oculi.auth import Auth, RateLimiter
from oculi.correlate import Correlator
from oculi.server import _build_handler
from oculi.storage import Storage

TEST_MFA_SECRET = base64.b32encode(b"12345678901234567890").decode()
TEST_RECOVERY = "AAAAA-BBBBB"


@pytest.fixture()
def tenant_server(tmp_path: Path):
    from oculi.server import _build_handler
    users = tmp_path / "users.json"
    auth = Auth(users, require_auth=True)
    auth.add_user("admin", "pw", role="admin")
    auth.add_user("alice", "pw", role="analyst", tenant="tenant-a")
    auth.add_user("bob", "pw", role="analyst", tenant="tenant-b")
    auth.add_user("agent-a", "pw", role="agent", tenant="tenant-a")
    auth.add_user("agent-b", "pw", role="agent", tenant="tenant-b")
    auth.save_users()
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [], tenancy_enabled=True)
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


@pytest.fixture()
def quota_server(tmp_path: Path):
    users = tmp_path / "users.json"
    auth = Auth(users, require_auth=True)
    auth.add_user("alice", "pw", role="analyst", tenant="tenant-a")
    auth.add_user("agent-a", "pw", role="agent", tenant="tenant-a")
    auth.save_users()
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [], tenancy_enabled=True)
    handler.tls = True
    handler.tenant_max_events = 1
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


@pytest.fixture()
def http_server(tmp_path: Path):
    users = tmp_path / "users.json"
    auth = Auth(users)
    auth.add_user("admin", "pw", role="admin")
    auth.add_user("viewer", "pw", role="viewer")
    auth.add_user("mfa", "pw", role="viewer")
    auth._users["mfa"]["mfa"] = {
        "enabled": True,
        "secret": TEST_MFA_SECRET,
        "last_step": -1,
        "recovery": [mfa.hash_recovery(TEST_RECOVERY)],
    }
    auth.save_users()

    storage = Storage(tmp_path / "events.db")
    bundled = sigma_engine.load_rules(
        Path(__file__).parent.parent / "oculi" / "rules" / "sigma")
    handler = _build_handler(storage, auth, Correlator(), None,
                             ["http://allowed.example"], {}, tmp_path, bundled)
    handler.login_limiter = RateLimiter()
    # Treat the test transport as the TLS/API listener so ingest is allowed;
    # the loopback HTTP listener deliberately rejects /ingest.
    handler.tls = True
    handler.health_stale_after = 900
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def request(base: str, path: str, method: str = "GET", body=None, token=None,
            origin=None, extra=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if origin:
        headers["Origin"] = origin
    headers.update(extra or {})
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), dict(exc.headers)


def login(base: str, username: str) -> str:
    status, body, headers = request(base, "/auth/login", "POST",
                                    {"username": username, "password": "pw"})
    assert status == 200
    cookie = headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "Secure" in cookie
    assert "Domain=" not in cookie
    return json.loads(body)["token"]


def test_suricata_dns_query_is_normalized_for_aggregations(http_server: str):
    base = http_server
    token = login(base, "admin")
    event = {
        "event_type": "dns", "timestamp": "2026-12-03T00:00:00Z",
        "source": "suricata", "host": "sensor", "id": "dns-1",
        "data": {"dns": {"queries": [{"rrname": "example.com",
                                      "rrtype": "A"}]}},
    }
    assert request(base, "/ingest", "POST", event, token)[0] == 200
    status, body, _ = request(base, "/api/search", "POST", {
        "q": "", "size": 1,
        "aggs": [{"name": "dns", "type": "terms",
                  "field": "data.dns.query", "size": 10}],
    }, token)
    assert status == 200
    buckets = json.loads(body)["aggregations"]["dns"]["buckets"]
    assert any(b["key"] == "example.com" for b in buckets)


def test_tenant_event_quota(quota_server: str):
    base = quota_server
    token = login(base, "agent-a")
    event = {"event_type": "flow", "timestamp": "2026-12-03T00:00:00Z",
             "source": "test", "host": "h", "data": {}}
    assert request(base, "/ingest", "POST", event, token)[0] == 200
    status, body, headers = request(base, "/ingest", "POST", event, token)
    assert status == 429 and "quota" in body
    assert headers.get("Retry-After") == "60"


def test_tenant_isolation_ingest_query_and_cases(tenant_server: str):
    base = tenant_server
    alice = login(base, "alice")
    bob = login(base, "bob")
    admin = login(base, "admin")
    agent_a = login(base, "agent-a")
    agent_b = login(base, "agent-b")

    def event(host, etype="flow", **data):
        return {"event_type": etype, "timestamp": "2026-12-03T00:00:00Z",
                "source": "test", "host": host, "data": data}

    assert request(base, "/ingest", "POST", event("host-a"), agent_a)[0] == 200
    assert request(base, "/ingest", "POST", event("host-b"), agent_b)[0] == 200
    assert request(base, "/events", token=alice)[0] == 200
    a_events = json.loads(request(base, "/events", token=alice)[1])["events"]
    b_events = json.loads(request(base, "/events", token=bob)[1])["events"]
    all_events = json.loads(request(base, "/events", token=admin)[1])["events"]
    assert [e["host"] for e in a_events] == ["host-a"]
    assert [e["host"] for e in b_events] == ["host-b"]
    assert {e["host"] for e in all_events} == {"host-a", "host-b"}

    mismatch = request(base, "/ingest", "POST",
                       {**event("host-a"), "tenant": "tenant-b"}, agent_a)
    assert mismatch[0] == 200
    assert json.loads(mismatch[1])["accepted"] == 0

    for token, host in ((agent_a, "host-a"), (agent_b, "host-b")):
        alert = event(host, etype="alert",
                      alert={"signature": "Tenant alert", "severity": 2})
        assert request(base, "/ingest", "POST", alert, token)[0] == 200

    def alert_eid(token):
        status, body, _ = request(base, "/api/search", "POST",
                                  {"event_types": ["alert"], "size": 10}, token)
        assert status == 200
        return json.loads(body)["hits"][0]["_eid"]

    alice_eid = alert_eid(alice)
    bob_eid = alert_eid(bob)
    # Single and bulk acknowledgement must not cross tenant boundaries.
    assert request(base, f"/api/alerts/{bob_eid}", "POST",
                   {"status": "ack"}, alice)[0] == 400
    assert request(base, f"/api/alerts/{alice_eid}", "POST",
                   {"status": "ack"}, alice)[0] == 200
    status, body, _ = request(base, "/api/v1/alerts/ack", "POST",
                              {"ids": [bob_eid], "status": "ack"}, alice)
    assert status == 200
    assert json.loads(body)["updated"] == 0
    # Closing carries a reason, and search returns it with the alert.
    status, body, _ = request(base, "/api/v1/alerts/ack", "POST",
                              {"ids": [alice_eid], "status": "closed",
                               "reason": "false_positive"}, alice)
    assert status == 200
    assert json.loads(body)["updated"] == 1
    status, body, _ = request(base, "/api/search", "POST",
                              {"event_types": ["alert"], "size": 10}, alice)
    hit = next(h for h in json.loads(body)["hits"] if h["_eid"] == alice_eid)
    assert hit["ack_reason"] == "false_positive"
    assert hit["ack_assignee"] == "alice", "acknowledging did not claim the alert"

    a_cases = [c for c in json.loads(request(
        base, "/api/cases?window_seconds=0", token=alice)[1])["cases"]
        if c["title"] == "Tenant alert"]
    b_cases = [c for c in json.loads(request(
        base, "/api/cases?window_seconds=0", token=bob)[1])["cases"]
        if c["title"] == "Tenant alert"]
    assert len(a_cases) == 1 and a_cases[0]["host"] == "host-a"
    assert len(b_cases) == 1 and b_cases[0]["host"] == "host-b"
    case_id = a_cases[0]["id"]
    assert request(base, f"/api/cases/{case_id}", token=alice)[0] == 200
    assert request(base, f"/api/cases/{case_id}", token=bob)[0] == 404
    admin_a = json.loads(request(
        base, "/api/cases?window_seconds=0&tenant=tenant-a", token=admin)[1])
    assert {c["host"] for c in admin_a["cases"]} == {"host-a"}

    assert request(base, "/api/searches", "POST",
                   {"name": "alice hunt", "query": "host:host-a"},
                   alice)[0] == 200
    assert json.loads(request(base, "/api/searches", token=alice)[1])["searches"]
    assert json.loads(request(base, "/api/searches", token=bob)[1])["searches"] == []

    status, body, _ = request(base, "/api/objects", "POST",
                              {"type": "dashboard", "name": "a",
                               "payload": {"q": "x"}}, alice)
    assert status == 200
    oid = json.loads(body)["id"]
    assert request(base, f"/api/objects/{oid}", token=alice)[0] == 200
    assert request(base, f"/api/objects/{oid}", token=bob)[0] == 404


def test_bulk_alert_ack_and_case_link_join(http_server: str):
    base = http_server
    admin = login(base, "admin")
    viewer = login(base, "viewer")
    event = {
        "event_type": "alert", "timestamp": "2026-12-03T12:00:00Z",
        "source": "wyrm-ids", "host": "sensor-a", "id": "edge-alert-1",
        "data": {"alert": {"signature": "Edge signature", "severity": 2,
                           "metadata": {"signature_severity": ["High"]}},
                 "src_ip": "192.0.2.10"},
    }
    assert request(base, "/ingest", "POST", event, admin)[0] == 200
    status, body, _ = request(base, "/api/search", "POST",
                              {"event_types": ["alert"], "size": 10}, admin)
    assert status == 200
    hit = json.loads(body)["hits"][0]
    assert hit["case_links"] == []
    assert hit["ack_status"] == "open"

    # A viewer cannot batch-ack; an admin can, and invalid ids are ignored.
    assert request(base, "/api/v1/alerts/ack", "POST",
                   {"ids": [hit["_eid"]]}, viewer)[0] == 403
    status, body, _ = request(base, "/api/v1/alerts/ack", "POST",
                              {"ids": [hit["_eid"], 999999],
                               "status": "ack", "assignee": "ana"}, admin)
    assert status == 200
    ack = json.loads(body)
    assert ack["updated"] == 1 and ack["requested"] == 2

    # Case creation links the alert, and search exposes the link.
    status, body, _ = request(base, "/api/v1/cases", "POST", {
        "title": "Edge group case", "severity": "HIGH",
        "alert_ids": [str(hit["_eid"])],
    }, admin)
    assert status == 201
    case_id = json.loads(body)["id"]
    status, body, _ = request(base, "/api/search", "POST",
                              {"event_types": ["alert"], "size": 10}, admin)
    linked = json.loads(body)["hits"][0]
    assert linked["case_links"][0]["id"] == case_id
    assert linked["case_links"][0]["title"] == "Edge group case"
    assert linked["ack_status"] == "ack"
    assert linked["ack_assignee"] == "ana"


def test_http_mfa_challenge_replay_and_recovery(http_server: str):
    base = http_server
    status, body, _ = request(base, "/auth/login", "POST",
                              {"username": "mfa", "password": "pw"})
    assert status == 401 and json.loads(body)["error"] == "mfa_required"
    status, _, _ = request(base, "/auth/login", "POST",
                           {"username": "mfa", "password": "pw",
                            "otp": "000000"})
    assert status == 401

    code = mfa.code_at(TEST_MFA_SECRET)
    status, body, headers = request(base, "/auth/login", "POST",
                                    {"username": "mfa", "password": "pw",
                                     "otp": code})
    assert status == 200 and json.loads(body)["token"]
    assert "HttpOnly" in headers.get("Set-Cookie", "")
    token = json.loads(body)["token"]
    # The MFA login rewrote users.json to persist the TOTP step; that must not
    # invalidate the session on the next request.
    assert request(base, "/events", token=token)[0] == 200
    # Replaying the same TOTP step is rejected.
    assert request(base, "/auth/login", "POST",
                   {"username": "mfa", "password": "pw",
                    "otp": code})[0] == 401

    status, body, _ = request(base, "/auth/login", "POST",
                              {"username": "mfa", "password": "pw",
                               "otp": TEST_RECOVERY})
    assert status == 200 and json.loads(body)["token"]
    assert request(base, "/auth/login", "POST",
                   {"username": "mfa", "password": "pw",
                    "otp": TEST_RECOVERY})[0] == 401


def test_http_auth_sqli_dedupe_and_headers(http_server: str):
    base = http_server

    status, body, headers = request(base, "/health")
    assert status == 200
    assert "counts" not in json.loads(body)
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("Cache-Control") == "no-store"
    # HSTS is off by default because it would poison the loopback HTTP port.
    assert headers.get("Strict-Transport-Security") is None

    # CORS is an exact allowlist, not a wildcard.
    status, _, headers = request(base, "/health", origin="http://allowed.example")
    assert status == 200
    assert headers.get("Access-Control-Allow-Origin") == "http://allowed.example"
    assert headers.get("Vary") == "Origin"
    status, _, headers = request(base, "/health", origin="http://evil.example")
    assert headers.get("Access-Control-Allow-Origin") is None
    status, _, headers = request(base, "/health", method="OPTIONS",
                                 origin="http://allowed.example")
    assert status == 204
    assert headers.get("Access-Control-Allow-Methods") == "GET, POST, OPTIONS"
    assert request(base, "/health", method="OPTIONS",
                   origin="http://evil.example")[0] == 403

    assert request(base, "/events")[0] == 401
    viewer = login(base, "viewer")
    assert request(base, "/events", token=viewer)[0] == 200
    status, body, _ = request(base, "/api/detections", token=viewer)
    assert status == 200
    det = json.loads(body)
    assert det["sigma"] >= 10 and det["detections"]
    # A viewer cannot mutate alert state.
    assert request(base, "/api/alerts/1", "POST", {"status": "ack"}, viewer)[0] == 403
    admin = login(base, "admin")
    assert request(base, "/api/cases/case-1/comments", "POST",
                   {"body": "viewer cannot"}, viewer)[0] == 403
    status, body, _ = request(base, "/api/cases/case-1/comments", "POST",
                              {"body": "investigating"}, admin)
    assert status == 200 and json.loads(body)["body"] == "investigating"
    assert request(base, "/api/cases/case-1/evidence", "POST",
                   {"kind": "link", "value": "https://example.test/log"},
                   viewer)[0] == 403
    status, body, _ = request(base, "/api/cases/case-1/evidence", "POST",
                              {"kind": "link", "value": "https://example.test/log",
                               "note": "captured"}, admin)
    assert status == 200 and json.loads(body)["kind"] == "link"
    status, body, _ = request(base, "/api/cases/case-1", "POST",
                              {"due": "2026-12-31", "title": "Case one",
                               "host": "h"}, admin)
    assert status == 200 and json.loads(body)["due"] == "2026-12-31"
    assert request(base, "/api/cases/case-1", "POST",
                   {"due": "not-a-date"}, admin)[0] == 400
    status, body, _ = request(base, "/api/cases/case-1", token=viewer)
    assert status == 200
    assert json.loads(body)["case"]["due"] == "2026-12-31"
    assert json.loads(body)["comments"][0]["body"] == "investigating"
    assert json.loads(body)["evidence"][0]["value"] == "https://example.test/log"
    status, body, _ = request(base, "/api/cases/case-1/export", token=viewer)
    assert status == 200
    exported = json.loads(body)
    assert exported["case"]["due"] == "2026-12-31"
    assert exported["evidence"][0]["kind"] == "link"
    # State-changing browser requests must be same-origin or explicitly
    # allowlisted; a hostile page cannot submit a POST with the session cookie.
    assert request(base, "/api/search", "POST", {"size": 1}, admin,
                   origin="http://evil.example")[0] == 403
    assert request(base, "/api/search", "POST", {"size": 1}, admin,
                   origin="http://allowed.example")[0] == 200
    assert request(base, "/api/search", "POST", {"size": 1}, admin,
                   extra={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert request(base, "/api/search", "POST", {"size": 1}, admin,
                   extra={"Sec-Fetch-Site": "same-origin"})[0] == 200

    injection = {
        "size": 1,
        "aggs": [{
            "name": "leak",
            "type": "date_histogram",
            "interval": 60,
            "split": "x') AS k, (SELECT 1) AS n FROM events --",
        }],
    }
    status, body, _ = request(base, "/api/search", "POST", injection, admin)
    assert status == 400
    assert "invalid aggregation split" in body

    event = {
        "event_type": "flow",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "test",
        "host": "h",
        "id": "same-id",
        "data": {"src_ip": "1.2.3.4"},
    }
    assert request(base, "/ingest", "POST", event, admin,
                   extra={"Content-Type": "text/plain"})[0] == 415
    status, body, _ = request(base, "/ingest", "POST", event, admin)
    assert status == 200 and json.loads(body)["accepted"] == 1
    status, body, _ = request(base, "/ingest", "POST", event, admin)
    assert status == 200 and json.loads(body)["duplicates"] == 1

    batch = [
        {**event, "id": "batch-1"},
        {**event, "id": "batch-2"},
        {**event, "id": "batch-1"},
        {**event, "id": "bad-1"},
    ]
    # A missing host is rejected; the response identifies the failed event id
    # so a producer can dead-letter exactly that row.
    del batch[3]["host"]
    status, body, _ = request(base, "/ingest", "POST", batch, admin)
    result = json.loads(body)
    assert status == 200
    assert result["accepted"] == 2
    assert result["duplicates"] == 1
    assert result["rejected"][0]["id"] == "bad-1"

    # Duplicate cases can be merged without losing investigation history.
    assert request(base, "/api/cases/case-2/merge", "POST",
                   {"source": "case-1"}, viewer)[0] == 403
    status, body, _ = request(base, "/api/cases/case-2/merge", "POST",
                              {"source": "case-1"}, admin)
    merged = json.loads(body)
    assert status == 200 and merged["comments"] == 1 and merged["evidence"] == 1
    status, body, _ = request(base, "/api/cases/case-1", token=viewer)
    assert json.loads(body)["case"]["status"] == "closed"
    assert json.loads(body)["comments"] == []
    status, body, _ = request(base, "/api/cases/case-2", token=viewer)
    assert json.loads(body)["comments"][0]["body"] == "investigating"
    assert json.loads(body)["evidence"][0]["value"] == "https://example.test/log"
    assert request(base, "/api/cases/case-2/merge", "POST",
                   {"source": "case-2"}, admin)[0] == 400
    assert request(base, "/api/cases/case-2/timeline")[0] == 401
    status, body, _ = request(base, "/api/cases/case-2/timeline?limit=10",
                              token=viewer)
    timeline = json.loads(body)
    assert status == 200 and timeline["host"] == "h"
    assert timeline["events"] and timeline["events"][0]["host"] == "h"

    payload = {"filename": "../evidence.txt",
               "content_b64": base64.b64encode(b"hello evidence").decode()}
    assert request(base, "/api/cases/case-2/attachments", "POST",
                   payload, viewer)[0] == 403
    status, body, _ = request(base, "/api/cases/case-2/attachments", "POST",
                              payload, admin)
    attachment = json.loads(body)
    assert status == 200 and attachment["filename"] == "evidence.txt"
    assert attachment["size"] == 14
    status, body, _ = request(base, "/api/cases/case-2", token=viewer)
    assert status == 200
    assert json.loads(body)["attachments"][0]["id"] == attachment["id"]
    status, body, headers = request(
        base, f"/api/cases/case-2/attachments/{attachment['id']}", token=viewer)
    assert status == 200 and body == "hello evidence"
    assert headers.get("Content-Disposition", "").startswith("attachment;")
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert request(base, "/api/cases/case-2/attachments/1")[0] == 401
    assert request(base, "/api/cases/case-2/attachments", "POST",
                   {"filename": "x", "content_b64": "!!!"}, admin)[0] == 400

    for sig, host in (("Related A", "case-a"), ("Related B", "case-b")):
        alert = {
            "event_type": "alert",
            "timestamp": "2026-12-03T00:00:00Z",
            "source": "test", "host": host,
            "data": {"alert": {"signature": sig, "severity": 2},
                     "src_ip": "10.1.2.3"},
        }
        assert request(base, "/ingest", "POST", alert, admin)[0] == 200
    status, body, _ = request(base, "/api/cases", token=viewer)
    cases = {c["title"]: c for c in json.loads(body)["cases"]}
    assert "Related A" in cases and "Related B" in cases
    status, body, _ = request(
        base, f"/api/cases/{cases['Related A']['id']}/related", token=viewer)
    related = json.loads(body)
    assert status == 200
    assert any(r["title"] == "Related B" for r in related["related"])
    assert any(e["value"] == "10.1.2.3" for e in related["entities"])


def test_ingest_returns_507_when_storage_is_full(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    storage = Storage(tmp_path / "events.db")

    def _full(_events):
        raise sqlite3.OperationalError("database or disk is full")

    storage.insert_many = _full
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, body, _ = request(base, "/ingest", "POST", {
            "event_type": "syslog", "timestamp": "2026-11-30T12:00:00Z",
            "source": "test", "host": "h", "data": {"message": "x"},
        })
        assert status == 507, body
        payload = json.loads(body)
        assert "storage is full" in payload["error"]
        assert "disk is full" in payload["detail"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_mitre_route_works_on_sqlite(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    storage = Storage(tmp_path / "events.db")
    storage.insert({
        "event_type": "alert", "timestamp": "2026-11-30T12:00:00Z",
        "source": "suricata", "host": "h",
        "data": {"alert": {"signature": "ET SCAN Potential SSH Scan"}},
    })
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, body, _ = request(base, "/api/mitre")
        assert status == 200, body
        payload = json.loads(body)
        assert payload["total_alerts"] == 1
        assert any(t["id"] == "T1046" for t in payload["techniques"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_static_assets_support_gzip_and_etag(http_server: str):
    import gzip
    base = http_server
    req = urllib.request.Request(
        base + "/static/main.js", headers={"Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.headers.get("Content-Encoding") == "gzip"
        assert "Accept-Encoding" in resp.headers.get("Vary", "")
        etag = resp.headers.get("ETag")
        assert etag
        assert gzip.decompress(resp.read()).startswith(b"//")
    req = urllib.request.Request(
        base + "/static/main.js", headers={"If-None-Match": etag})
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code == 304


def test_privacy_mode_is_tenant_scoped():
    from oculi.server import privacy_mode_for
    cfg = {"metadata_masking": "standard", "tenants": {"default": "off"}}
    assert privacy_mode_for(cfg, None) == "off"
    assert privacy_mode_for(cfg, "other") == "standard"
    assert privacy_mode_for({"metadata_masking": "off",
                             "tenants": {"default": "standard"}}, "default") == "standard"
    assert privacy_mode_for({"metadata_masking": "nonsense"}, "default") == "standard"


def test_strict_applies_can_be_scoped_to_sources():
    from oculi.server import strict_applies
    sources = frozenset({"wyrm-ids", "wyrm-health"})
    assert strict_applies(False, sources, "wyrm-ids") is True
    assert strict_applies(False, sources, "rsyslog") is False
    assert strict_applies(True, frozenset(), "rsyslog") is True
    assert strict_applies(False, frozenset(), "wyrm-ids") is False


def test_node_inventory_counts_the_server_and_live_agents():
    from oculi.server import _node_inventory

    sources = [
        {"source": "oculi-agent", "host": "edge-1", "last": "t1", "stale": False},
        {"source": "oculi-agent", "host": "edge-2", "last": "t2", "stale": True},
        {"source": "suricata", "host": "edge-1", "last": "t3", "stale": False},
    ]
    nodes = _node_inventory(sources, "srv", "0.3.0", now="now")
    assert [n["id"] for n in nodes] == ["srv:server", "edge-1:agent"]
    assert all(n["active"] for n in nodes)


@pytest.fixture()
def enroll_server(tmp_path: Path):
    from oculi.server import _build_handler
    users = tmp_path / "users.json"
    auth = Auth(users)
    auth.add_user("admin", "pw", role="admin")
    auth.save_users()
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    handler.tls = True
    handler.enroll_only = True
    handler.allowed_hosts = None  # the test client is not the LAN host
    handler.canonical_host = ""
    handler.enroll_base_url = "https://REDACTED:8443"
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_enroll_listener_only_serves_the_enrollment_paths(enroll_server: str):
    import json
    import urllib.request

    with urllib.request.urlopen(enroll_server + "/enroll", timeout=5) as resp:
        assert resp.status == 200
        assert b"Enrollment code" in resp.read()
    with pytest.raises(urllib.error.HTTPError) as denied:
        urllib.request.urlopen(enroll_server + "/api/status", timeout=5)
    assert denied.value.code == 404


def test_enroll_claim_accepts_only_the_configured_origin(enroll_server: str):
    import json
    import urllib.error
    import urllib.request

    def claim(origin: str) -> int:
        req = urllib.request.Request(
            enroll_server + "/enroll/claim",
            data=json.dumps({"code": "ABCDEFGH"}).encode(),
            headers={"Content-Type": "application/json", "Origin": origin},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    # The browser origin is the LAN proxy address, not the loopback upstream.
    assert claim("https://REDACTED:8443") == 404  # unknown code, not CSRF
    assert claim("https://evil.example") == 403


def test_ca_download_serves_the_configured_ca(tmp_path: Path):
    from oculi.server import _build_handler

    auth = Auth(tmp_path / "users.json")
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    ca = tmp_path / "ca.crt"
    ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    handler.ca_file = str(ca)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        status, body, headers = request(base, "/ca.crt")
        assert status == 200
        assert "BEGIN CERTIFICATE" in body
        assert headers.get("Content-Type") == "application/x-x509-ca-cert"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()
