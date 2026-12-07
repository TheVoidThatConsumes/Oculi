"""Tests for the first-class case object."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from ocelli.auth import Auth
from ocelli.correlate import Correlator
from ocelli.server import _build_handler
from ocelli.storage import Storage


def test_create_case_links_alerts_and_observables(tmp_path: Path):
    s = Storage(tmp_path / "events.db")
    try:
        case = s.create_case(
            "Credential theft",
            tenant="tenant-a",
            summary="Suspicious login",
            severity="high",
            category="credential-access",
            assignee="alice",
            alert_ids=["alert-1", {"id": "alert-2", "role": "related"}],
            observables=[
                {"type": "ip", "value": "192.0.2.10", "source": "dns"},
                {"type": "user", "value": "alice", "source": "auth"},
            ],
            sla_due_at="2026-12-08T00:00:00Z",
            actor="alice",
            idempotency_key="case-request-1",
        )
        assert case["status"] == "open"
        assert case["severity"] == "HIGH"
        assert case["alert_count"] == 2
        assert case["observable_count"] == 2
        assert {item["role"] for item in case["alerts"]} == {
            "primary", "related"}
        assert any(item["action"] == "case.create" for item in case["activity"])

        again = s.create_case(
            "Different title", tenant="tenant-a", actor="bob",
            idempotency_key="case-request-1")
        assert again["id"] == case["id"]
        assert again["title"] == "Credential theft"
    finally:
        s.close()


def test_update_case_sla_and_reopen(tmp_path: Path):
    s = Storage(tmp_path / "events.db")
    try:
        case = s.create_case("TLS expiry", tenant="tenant-a", actor="alice")
        ack = s.update_case(
            case["id"], tenant="tenant-a", status="acknowledged", actor="bob")
        assert ack["acknowledged_at"]
        resolved = s.update_case(
            case["id"], tenant="tenant-a", status="resolved", actor="bob")
        assert resolved["resolved_at"]
        closed = s.update_case(
            case["id"], tenant="tenant-a", status="closed", actor="bob")
        assert closed["closed_at"]
        reopened = s.update_case(
            case["id"], tenant="tenant-a", status="open", actor="bob")
        assert reopened["resolved_at"] is None
        assert reopened["closed_at"] is None
        assert reopened["acknowledged_at"]
    finally:
        s.close()


def test_case_tenant_isolation_and_observable_add(tmp_path: Path):
    s = Storage(tmp_path / "events.db")
    try:
        case = s.create_case("Tenant case", tenant="tenant-a")
        assert s.get_case(case["id"], tenant="tenant-b") is None
        updated = s.add_case_observable(
            case["id"], tenant="tenant-a", kind="domain",
            value="example.test", actor="alice")
        assert updated["observable_count"] == 1
        assert s.list_cases(tenant="tenant-a")[0]["id"] == case["id"]
        assert s.list_cases(tenant="tenant-b") == []
        try:
            s.list_cases(tenant="tenant-a", status="bogus")
        except ValueError:
            pass
        else:
            raise AssertionError("invalid status was accepted")
    finally:
        s.close()


def test_case_api_create_and_get(tmp_path: Path):
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(
        storage, Auth(tmp_path / "users.json"), Correlator(), None, [], {},
        tmp_path)
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        body = json.dumps({
            "title": "API case",
            "severity": "medium",
            "alert_ids": ["api-alert-1"],
            "observables": [{"type": "host", "value": "sensor-a"}],
            "idempotency_key": "api-request-1",
        }).encode()
        request = urllib.request.Request(
            base + "/api/v1/cases", data=body, method="POST",
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=10) as response:
            created = json.loads(response.read())
        assert response.status == 201
        case_id = created["id"]
        with urllib.request.urlopen(
                base + f"/api/v1/cases/{case_id}", timeout=10) as response:
            fetched = json.loads(response.read())
        assert fetched["id"] == case_id
        assert fetched["alert_count"] == 1
        # Idempotent replay returns the same case.
        with urllib.request.urlopen(request, timeout=10) as response:
            replay = json.loads(response.read())
        assert replay["id"] == case_id
        with urllib.request.urlopen(
                base + "/api/v1/cases?status=open", timeout=10) as response:
            listing = json.loads(response.read())
        assert any(item["id"] == case_id for item in listing["cases"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_backfill_groups_legacy_case_state_without_time_bucket(tmp_path: Path):
    s = Storage(tmp_path / "events.db")
    try:
        with s._lock:
            s._conn.execute(
                "INSERT INTO case_state (id,status,title,host,tenant,severity) "
                "VALUES ('bucket-1','ack','Legacy alert','sensor-a','tenant-a','HIGH')")
            s._conn.execute(
                "INSERT INTO case_state (id,status,title,host,tenant,severity) "
                "VALUES ('bucket-2','closed','Legacy alert','sensor-a','tenant-a','HIGH')")
            s._conn.commit()
        assert s.backfill_legacy_cases(actor="migration") == 1
        cases = s.list_cases(tenant="tenant-a")
        assert len(cases) == 1
        assert cases[0]["title"] == "Legacy alert"
        assert cases[0]["status"] == "closed"
        assert s.backfill_legacy_cases(actor="migration") == 0
    finally:
        s.close()
