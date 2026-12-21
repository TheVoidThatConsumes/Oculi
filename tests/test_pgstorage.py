"""PostgreSQL runtime storage integration tests (Docker required)."""
from __future__ import annotations

import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from oculi.envelope import EnvelopeCipher, FileKeyStore, LocalKeyProvider
from oculi.pgstorage import PostgresStorage, PostgresKeyStore

ROOT = Path(__file__).resolve().parents[1]


def _cipher(tmp_path: Path) -> EnvelopeCipher:
    return EnvelopeCipher(
        LocalKeyProvider(tmp_path / "kek.bin"),
        FileKeyStore(tmp_path / "keys.json"))


def test_postgres_event_search_cases_and_metadata(pg, tmp_path: Path):
    admin_dsn, app_dsn = pg
    cipher = _cipher(tmp_path)
    s = PostgresStorage(app_dsn, envelope=cipher, tenant="tenant-a")
    event = {
        "id": "evt-1", "event_type": "dns", "source": "suricata",
        "host": "sensor", "timestamp": "2026-12-03T12:00:00Z",
        "tenant": "tenant-a",
        "data": {"src_ip": "192.0.2.10", "dns": {"query": "example.com"},
                 "secret": "not-searchable"},
    }
    assert s.insert(event) > 0
    assert s.insert(event) == 0
    assert s.count_tenant_events("tenant-a") == 1
    assert s.counts()["dns"] == 1
    assert s.query(event_type="dns")[0]["data"]["dns"]["query"] == "example.com"
    assert s.query(q="example.com")
    result = s.search(q="example.com", aggs=[
        {"name": "types", "type": "terms", "field": "event_type"},
        {"name": "dns", "type": "terms", "field": "data.dns.query"},
        {"name": "ips", "type": "cardinality", "field": "data.src_ip"},
    ])
    assert result["total"] == 1
    assert result["aggregations"]["types"]["buckets"][0]["key"] == "dns"
    assert result["aggregations"]["dns"]["buckets"][0]["key"] == "example.com"
    assert result["aggregations"]["ips"]["value"] == 1
    assert result["hits"][0]["_eid"] > 0
    assert s.search(filters=[{"field": "source", "op": "in",
                              "value": ["suricata", "zeek"]}])["total"] == 1

    assert s.set_case_state("case-1", status="open", title="DNS case",
                            host="sensor")["id"] == "case-1"
    assert s.get_case_state("case-1")["title"] == "DNS case"
    comment = s.add_case_comment("case-1", "alice", "note")
    assert s.case_comments("case-1")[0]["body"] == "note"
    assert s.add_case_evidence("case-1", "alice", "hash", "abc")
    att = s.add_case_attachment("case-1", "alice", "x.txt", b"secret")
    assert s.get_case_attachment("case-1", att["id"])["data"] == b"secret"
    assert s.add_case_comment("case-1", "alice", "second")["id"] > comment["id"]
    s.set_case_state("case-2", status="open", title="Other", host="sensor")
    s.add_case_comment("case-2", "alice", "moved")
    merged = s.merge_cases("case-1", "case-2")
    assert merged["comments"] == 1
    assert s.get_case_state("case-2")["status"] == "closed"

    rid = s.save_report({"repo": "demo", "timestamp": "2026-12-03T00:00:00Z",
                         "dependencies": [{"name": "pkg", "version": "1.0"}],
                         "findings": []})
    assert s.list_reports()[0]["repo"] == "demo"
    assert s.get_report(rid)["report"]["repo"] == "demo"
    oid = s.save_object("dashboard", "dash", {"panels": []})
    assert s.get_object(oid)["payload"]["panels"] == []
    assert s.list_objects()[0]["name"] == "dash"
    sid = s.save_search("dns", "q=example.com")
    assert s.list_saved_searches()[0]["name"] == "dns"
    assert s.delete_saved_search(sid["id"])
    assert s.delete_object(oid)

    s.audit("alice", "case_view", "case-1")
    assert s.list_audit()[0]["action"] == "case_view"
    s.record_reject({"time": "2026-12-03T12:00:00Z", "error": "bad",
                     "tenant": "tenant-a"})
    assert s.recent_rejects()[0]["error"] == "bad"
    alert_eid = s.insert({
        "id": "alert-1", "event_type": "alert", "source": "suricata",
        "host": "sensor", "timestamp": "2026-12-03T12:01:00Z",
        "tenant": "tenant-a",
        "data": {"alert": {"signature": "test", "severity": 2}},
    })
    assert alert_eid > 0
    assert s.set_alert_state(alert_eid, status="ack",
                             assignee="alice")["status"] == "ack"
    # The summary counts state on alert events only; the dns hit above is not
    # an alert, so only this one is acknowledged.
    assert s.alert_summary()["ack"]["ack"] == 1
    from oculi.pgstorage import ensure_partitions
    names = ensure_partitions(admin_dsn, 2)
    assert any(n.startswith("events_") for n in names)


def test_postgres_content_registry_install_and_idempotency(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                        tenant="tenant-a")
    try:
        pack = {
            "pack_id": str(uuid.uuid4()),
            "name": "test-pack",
            "version": "1.0.0",
            "pack_sha256": "a" * 64,
            "rules": [{
                "id": str(uuid.uuid4()),
                "name": "test_rule",
                "title": "Test rule",
                "source": "wyrm-ids",
                "owner": "wyrmwood",
                "status": "test",
                "sha256": "b" * 64,
                "file": "rules/test.yml",
                "fixture": "fixtures/events.json",
            }],
            "correlations": [{
                "id": str(uuid.uuid4()),
                "name": "test_corr",
                "title": "Test correlation",
                "type": "event_count",
                "owner": "oculi",
                "sha256": "c" * 64,
                "file": "correlations/test.yml",
                "fixture": "fixtures/events.json",
            }],
            "deprecated": [],
        }
        first = s.install_content_pack(pack, actor="tester", source="test")
        assert first["active"] is True
        assert len(first["rules"]) == 1
        again = s.install_content_pack(pack, actor="tester", source="test")
        assert again["pack_sha256"] == first["pack_sha256"]
        registry = s.content_registry()
        assert registry["active"]["name"] == "test-pack"
        assert registry["active"]["version"] == "1.0.0"
        assert len([item for item in registry["packs"]
                    if item["name"] == "test-pack"]) == 1
        assert len([item for item in registry["installs"]
                    if item["pack_id"] == first["pack_id"]]) == 1
    finally:
        s.close()


def test_postgres_content_upgrade_rollback_and_deprecation(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                        tenant="tenant-a")
    name = "upgrade-pack-" + uuid.uuid4().hex[:8]
    rule_one = str(uuid.uuid4())
    rule_two = str(uuid.uuid4())
    base = {
        "pack_id": str(uuid.uuid4()), "name": name, "version": "1.0.0",
        "pack_sha256": "a" * 64,
        "rules": [{"id": rule_one, "name": "one", "title": "One",
                   "source": "wyrm-ids", "owner": "wyrmwood",
                   "status": "test", "sha256": "b" * 64,
                   "file": "rules/one.yml", "fixture": "fixtures/events.json"}],
        "correlations": [], "deprecated": [],
    }
    try:
        s.install_content_pack(base, actor="tester", source="test")
        target = json.loads(json.dumps(base))
        target["version"] = "1.1.0"
        target["pack_sha256"] = "c" * 64
        target["rules"][0]["id"] = rule_two
        target["deprecated"] = [{
            "id": rule_one, "date": "2026-12-08", "reason": "replaced",
            "replaced_by": rule_two,
        }]
        installed = s.install_content_pack(
            target, actor="tester", source="test")
        assert installed["upgrade"]["rules"]["added"] == [rule_two]
        assert installed["upgrade"]["rules"]["removed"] == [rule_one]

        with pytest.raises(ValueError, match="downgrade"):
            s.install_content_pack(base, actor="tester", source="test")
        rolled = s.activate_content_pack(name, "1.0.0", actor="tester")
        assert rolled["version"] == "1.0.0"
        assert rolled["upgrade"]["rules"]["added"] == [rule_one]
        assert rolled["upgrade"]["rules"]["removed"] == [rule_two]

        removal = json.loads(json.dumps(base))
        removal["version"] = "2.0.0"
        removal["pack_sha256"] = "d" * 64
        removal["rules"] = []
        with pytest.raises(ValueError, match="deprecated"):
            s.install_content_pack(removal, actor="tester", source="test")
    finally:
        s.close()


def test_postgres_first_class_case_object(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                        tenant="tenant-a")
    try:
        case = s.create_case(
            "Credential theft", tenant="tenant-a", severity="high",
            alert_ids=["alert-1"],
            observables=[{"type": "ip", "value": "192.0.2.10"}],
            idempotency_key="pg-case-1", actor="alice")
        assert case["tenant"] == "tenant-a"
        assert case["alert_count"] == 1
        assert case["observable_count"] == 1
        again = s.create_case(
            "Ignored", tenant="tenant-a", idempotency_key="pg-case-1")
        assert again["id"] == case["id"]
        updated = s.update_case(
            case["id"], tenant="tenant-a", status="acknowledged",
            actor="bob")
        assert updated["acknowledged_at"]
        assert s.get_case(case["id"], tenant="tenant-b") is None
        observed = s.add_case_observable(
            case["id"], tenant="tenant-a", kind="domain",
            value="example.test", actor="alice")
        assert observed["observable_count"] == 2
    finally:
        s.close()


def test_postgres_search_joins_case_links_and_bulk_ack(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                        tenant="tenant-a")
    try:
        s.insert({
            "event_type": "alert", "timestamp": "2026-12-03T12:00:00Z",
            "source": "wyrm-ids", "host": "sensor-a",
            "data": {"alert": {"signature": "Edge signature",
                               "severity": 2,
                               "metadata": {}},
                     "src_ip": "192.0.2.10"},
        })
        hit = s.search(event_type="alert", tenant="tenant-a")["hits"][0]
        assert hit["case_links"] == []
        case = s.create_case(
            "Edge group case", tenant="tenant-a", severity="HIGH",
            alert_ids=[str(hit["_eid"])], actor="alice")
        linked = s.search(event_type="alert", tenant="tenant-a")["hits"][0]
        assert linked["case_links"][0]["id"] == case["id"]

        result = s.set_alert_states(
            [hit["_eid"], 999999], status="ack", assignee="ana",
            tenant="tenant-a")
        assert result["updated"] == 1 and result["requested"] == 2
        acked = s.search(event_type="alert", tenant="tenant-a")["hits"][0]
        assert (acked["ack_status"], acked["ack_assignee"]) == ("ack", "ana")
    finally:
        s.close()


def test_postgres_backfill_groups_legacy_case_state(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                        tenant="tenant-backfill")
    try:
        s.set_case_state("bucket-1", status="ack", title="Legacy alert",
                         host="sensor-a", tenant="tenant-backfill",
                         severity="HIGH")
        s.set_case_state("bucket-2", status="closed", title="Legacy alert",
                         host="sensor-a", tenant="tenant-backfill",
                         severity="HIGH")
        assert s.backfill_legacy_cases(actor="migration") == 1
        cases = s.list_cases(tenant="tenant-backfill")
        assert len(cases) == 1
        assert cases[0]["status"] == "closed"
        assert s.backfill_legacy_cases(actor="migration") == 0
    finally:
        s.close()


def test_postgres_geoip_backfill_updates_clear_metadata(pg, tmp_path: Path):
    assert PostgresStorage._field_sql(
        "data.geoip.src_ip.iso") == "payload_meta->>'geoip_src_iso'"
    assert PostgresStorage._field_sql(
        "data.geoip.dest_ip.iso") == "payload_meta->>'geoip_dst_iso'"
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")
    event = {
        "id": "geo-backfill-1", "event_type": "flow", "source": "geo-test",
        "host": "sensor", "timestamp": "2026-12-03T13:00:00Z",
        "tenant": "tenant-a",
        "data": {"src_ip": "8.8.8.8", "dest_ip": "10.0.0.5"},
    }
    assert s.insert(event) > 0
    result = s.backfill_geoip(
        lambda ip: {"iso": "US", "country": "United States"})
    assert result["updated"] >= 1
    found = s.search(filters=[
        {"field": "source", "op": "eq", "value": "geo-test"},
        {"field": "data.geoip.src_ip.iso", "op": "eq", "value": "US"},
    ], size=10)
    assert found["total"] == 1
    assert found["hits"][0]["data"]["src_ip"] == "8.8.8.8"


def test_postgres_accepts_control_bytes_replaced_before_jsonb(pg, tmp_path: Path):
    _, app_dsn = pg
    cipher = _cipher(tmp_path)
    s = PostgresStorage(app_dsn, envelope=cipher, tenant="tenant-a")
    event = {
        "id": "binary-http-1", "event_type": "http", "source": "test",
        "host": "sensor", "timestamp": "2026-12-06T00:00:00Z",
        "tenant": "tenant-a",
        "data": {"http": {"method": "\x05\x04\x00", "url": "/"}},
    }
    assert s.insert(event) > 0
    rows = s.query(event_type="http")
    assert rows[0]["data"]["http"]["method"] == "\uFFFD\uFFFD\uFFFD"
    assert "\x00" not in str(rows[0])


def test_postgres_concurrent_queries_use_bounded_pool(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")
    s.insert({
        "id": "concurrent-1", "event_type": "dns", "source": "test",
        "host": "sensor", "timestamp": "2026-12-06T00:00:00Z",
        "tenant": "tenant-a", "data": {"dns": {"query": "example.com"}},
    })
    with ThreadPoolExecutor(max_workers=12) as pool:
        rows = list(pool.map(lambda _: s.query(event_type="dns"), range(36)))
    assert all(len(row) == 1 for row in rows)
    assert len(s._connections) <= s._pool_size


def test_postgres_streams_backtest_batches(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")
    for i in range(3):
        s.insert({
            "id": f"batch-{i}", "event_type": "flow", "source": "test",
            "host": "sensor", "timestamp": f"2026-12-06T00:00:0{i}Z",
            "tenant": "tenant-a", "data": {"src_ip": "192.0.2.1"},
        })
    rows = list(s.iter_event_batches(batch_size=1))
    assert [r["id"] for r in rows] == ["batch-0", "batch-1", "batch-2"]


def test_postgres_dashboard_entity_rollup(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")
    s.insert({
        "id": "rollup-1", "event_type": "flow", "source": "test",
        "host": "rollup-host", "timestamp": "2026-12-06T00:00:00Z",
        "tenant": "tenant-a",
        "data": {"src_ip": "198.51.100.8", "dest_ip": "192.0.2.9",
                 "geoip": {"src_ip": {"iso": "US", "country": "United States"}}},
    })
    result = s.rollup_entities()
    assert result["watermark"] >= 1
    out = s.search(size=1, aggs=[
        {"name": "src", "type": "terms", "field": "data.src_ip"},
        {"name": "src_card", "type": "cardinality", "field": "data.src_ip"},
        {"name": "country", "type": "terms", "field": "data.geoip.src_ip.iso"},
        {"name": "host", "type": "terms", "field": "host"},
    ])
    assert "198.51.100.8" in {
        b["key"] for b in out["aggregations"]["src"]["buckets"]}
    assert out["aggregations"]["src_card"]["value"] >= 1
    assert "US" in {
        b["key"] for b in out["aggregations"]["country"]["buckets"]}
    assert "rollup-host" in {
        b["key"] for b in out["aggregations"]["host"]["buckets"]}
    assert out["aggregations"]["src"].get("rollup") is True
    assert out["total"] >= 1
    # The daily count rollup should serve the wide overview total.
    assert out["aggregations"]["src_card"]["value"] >= 1


def test_postgres_alert_projection_feeds_cases(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")
    event = {
        "id": "alert-projection-1", "event_type": "alert",
        "source": "test", "host": "sensor",
        "timestamp": "2026-12-03T14:00:00Z", "tenant": "tenant-a",
        "data": {
            "src_ip": "203.0.113.9", "dest_ip": "192.0.2.5",
            "src_port": 4444, "dest_port": 443, "proto": "TCP",
            "alert": {"signature": "Projection test", "signature_id": 42,
                      "category": "test", "severity": 2},
        },
    }
    assert s.insert(event) > 0
    alerts = s.alert_meta_events(tenant="tenant-a")
    hit = next(a for a in alerts if a["data"]["alert"]["signature"] == "Projection test")
    assert hit["data"]["src_ip"] == "203.0.113.9"
    assert hit["data"]["alert"]["severity"] == 2
    summary = s.alert_summary(tenant="tenant-a")
    assert summary["total"] >= 1
    assert any(row["signature"] == "Projection test"
               for row in summary["signatures"])
    grouped = s.cases(window_seconds=86400, tenant="tenant-a")
    assert any(case["title"] == "Projection test" for case in grouped)


def test_postgres_case_severity_category_and_activity(pg, tmp_path: Path):
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")
    state = s.set_case_state(
        "case-activity-1", status="open", title="Suspicious login",
        host="sensor", tenant="tenant-a", severity="high",
        category="credential-access", actor="alice")
    assert state["severity"] == "HIGH"
    assert state["category"] == "credential-access"
    stored = s.get_case_state("case-activity-1", tenant="tenant-a")
    assert stored["severity"] == "HIGH"
    assert stored["category"] == "credential-access"

    s.set_case_state("case-activity-1", status="ack", assignee="bob",
                     tenant="tenant-a", actor="bob")
    s.add_case_comment("case-activity-1", "bob", "Investigated", tenant="tenant-a")
    acts = s.case_activity("case-activity-1", tenant="tenant-a")
    assert acts[0]["action"] == "case.create"
    assert any(a["action"] == "case.update" for a in acts)
    assert any(a["action"] == "comment" for a in acts)
    update = next(a for a in acts if a["action"] == "case.update")
    assert update["actor"] == "bob"
    assert update["detail"]["changes"]["status"]["to"] == "ack"


def test_postgres_key_store(pg, tmp_path: Path):
    admin_dsn, app_dsn = pg
    store = PostgresKeyStore(app_dsn)
    provider = LocalKeyProvider(tmp_path / "kek.bin")
    cipher = EnvelopeCipher(provider, store)
    blob, _ = cipher.encrypt_event({"event_type": "flow", "host": "h"},
                                   "tenant-b")
    assert cipher.decrypt_event(blob, "tenant-b")["host"] == "h"
    assert store.active_key_id("tenant-b")
    cipher.rotate("tenant-b")
    assert len(store.key_ids("tenant-b")) >= 2


def test_postgres_server_api(pg, tmp_path: Path):
    import json
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from oculi.auth import Auth
    from oculi.correlate import Correlator
    from oculi.server import _build_handler

    _, app_dsn = pg
    storage = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                              tenant="default")
    auth = Auth(tmp_path / "users.json", require_auth=True)
    auth.add_user("admin", "pw", role="admin")
    auth.save_users()
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def req(path, method="GET", body=None, token=None):
        raw = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(base + path, data=raw, method=method)
        if raw is not None:
            r.add_header("Content-Type", "application/json")
        if token:
            r.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    try:
        status, login = req("/auth/login", "POST",
                            {"username": "admin", "password": "pw"})
        assert status == 200
        token = login["token"]
        event = {"id": "api-1", "event_type": "flow", "source": "test",
                 "host": "h", "timestamp": "2026-12-03T12:00:00Z",
                 "data": {"src_ip": "198.51.100.8"}}
        assert req("/ingest", "POST", event, token)[0] == 200
        status, rows = req("/events?event_type=flow", token=token)
        assert status == 200 and rows["events"][0]["id"] == "api-1"
        status, result = req("/api/search", "POST", {
            "q": "", "size": 5,
            "aggs": [{"name": "src", "type": "terms",
                      "field": "data.src_ip"}]}, token)
        assert status == 200 and result["total"] == 1
        assert result["aggregations"]["src"]["buckets"][0]["key"] == (
            "198.51.100.8")
        assert req("/api/cases/case-1", "POST",
                   {"status": "ack", "title": "API case", "host": "h"},
                   token)[0] == 200
        assert req("/api/cases/case-1/comments", "POST",
                   {"body": "looked"}, token)[0] == 200
        status, detail = req("/api/cases/case-1", token=token)
        assert status == 200 and detail["comments"][0]["body"] == "looked"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_open_storage_uses_postgres_key_store(pg, tmp_path: Path):
    from oculi.pgstorage import open_storage

    _, app_dsn = pg
    cfg = {"storage": {
        "backend": "postgres", "dsn": app_dsn,
        "encryption": {"enabled": True, "provider": "local",
                       "key_file": str(tmp_path / "kek.bin"),
                       "key_store": "unused-with-postgres-key-store"},
    }}
    s = open_storage(cfg)
    try:
        assert s.insert({"id": "factory-1", "event_type": "flow",
                         "source": "test", "host": "h",
                         "timestamp": "2026-12-03T12:00:00Z",
                         "tenant": "default",
                         "data": {"src_ip": "203.0.113.9"}}) > 0
        assert s.query(tenant="default")[0]["id"] == "factory-1"
    finally:
        s.close()


def test_postgres_audit_chain_detects_tampering(pg, tmp_path: Path):
    admin_dsn, app_dsn = pg
    cipher = _cipher(tmp_path)
    s = PostgresStorage(app_dsn, envelope=cipher, tenant="tenant-a")
    admin = PostgresStorage(admin_dsn, envelope=cipher)
    try:
        s.audit("tester", "chain-a", "tgt", {"i": 1})
        s.audit("tester", "chain-b", "tgt", {"i": 2})
        clean = admin.verify_audit_chain()
        assert clean["ok"] is True, clean
        assert clean["checked"] >= 2
        with s._cur("tenant-a") as cur:
            cur.execute(
                "UPDATE audit_log SET detail=%s::jsonb WHERE action='chain-b'",
                ('{"i": 9}',))
        bad = admin.verify_audit_chain()
        assert bad["ok"] is False
        assert bad["reason"] == "entry_hash mismatch"
    finally:
        s.close()
        admin.close()


def test_postgres_metadata_redaction_is_tenant_scoped(pg, tmp_path: Path):
    admin_dsn, app_dsn = pg
    cipher = _cipher(tmp_path)
    s = PostgresStorage(app_dsn, envelope=cipher, tenant="tenant-redact")
    try:
        event = {
            "id": "evt-redact", "event_type": "dns", "source": "suricata",
            "host": "sensor", "timestamp": "2026-12-01T00:00:00Z",
            "tenant": "tenant-redact",
            "data": {"src_ip": "203.0.113.9", "user": "alice",
                     "dns": {"query": "a.b.example.com"}},
        }
        assert s.insert(event) > 0
        dry = s.redact_metadata(1, dry_run=True, tenant="tenant-redact")
        assert dry["changed_events"] == 1
        with s._cur("tenant-redact") as cur:
            cur.execute("SELECT payload_meta FROM events LIMIT 1")
            assert dict(cur.fetchone())["payload_meta"]["src_ip"] == "203.0.113.9"

        result = s.redact_metadata(1, dry_run=False, tenant="tenant-redact")
        assert result["changed_events"] == 1
        with s._cur("tenant-redact") as cur:
            cur.execute("SELECT payload_meta FROM events LIMIT 1")
            meta = dict(cur.fetchone())["payload_meta"]
        assert meta["src_ip"] == "203.0.113.x"
        assert meta["dns_query"] == "example.com"
        assert meta["user"] == "a…"
        assert meta["event_type"] == "dns"
        assert meta["source"] == "suricata"

        # The clear projection is redacted; the sealed payload is unchanged.
        assert s.query(event_type="dns")[0]["data"]["src_ip"] == "203.0.113.9"
    finally:
        s.close()


def test_postgres_search_filters_by_alert_ack_status(pg, tmp_path: Path):
    _admin_dsn, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path),
                        tenant="tenant-ack")
    try:
        ids = [
            s.insert({
                "id": f"ack-{i}", "event_type": "alert", "source": "suricata",
                "host": "h", "timestamp": f"2026-12-03T12:00:0{i}Z",
                "tenant": "tenant-ack",
                "data": {"alert": {"signature": f"a{i}"}},
            }) for i in range(3)
        ]
        s.set_alert_states([ids[1]], status="ack", tenant="tenant-ack")
        s.set_alert_states([ids[2]], status="closed", tenant="tenant-ack")
        assert s.search(event_type="alert", ack_status="open")["total"] == 1
        assert s.search(event_type="alert", ack_status="ack")["total"] == 1
        assert s.search(event_type="alert", ack_status="closed")["total"] == 1
        assert s.search(event_type="alert")["total"] == 3
        assert len(s.query(event_type="alert", ack_status="ack")) == 1
        assert len(s.query(event_type="alert", ack_status="open")) == 1
        summary = s.alert_summary(since="2026-12-03T00:00:00Z")
        assert summary["total"] == 3
        assert summary["ack"] == {"open": 1, "ack": 1, "closed": 1}
        with pytest.raises(ValueError):
            s.search(ack_status="bogus")
        with pytest.raises(ValueError):
            s.query(ack_status="bogus")
    finally:
        s.close()


def test_postgres_rollup_watermark_is_idempotent(pg, tmp_path: Path):
    """A second run never re-counts or skips what arrived in between."""
    _, app_dsn = pg
    s = PostgresStorage(app_dsn, envelope=_cipher(tmp_path), tenant="tenant-a")

    def event(eid):
        return {"id": eid, "event_type": "flow", "source": "test", "host": "h",
                "timestamp": "2026-12-06T00:00:00Z", "tenant": "tenant-a",
                "data": {"src_ip": "203.0.113.77"}}

    s.insert(event("wm-1"))
    first = s.rollup_entities()
    again = s.rollup_entities()
    assert again["rows"] == 0 and again["watermark"] == first["watermark"]
    s.insert(event("wm-2"))
    second = s.rollup_entities()
    assert second["watermark"] > first["watermark"]
    with s._cur("tenant-a") as cur:
        cur.execute("SELECT hits FROM dashboard_entities "
                    "WHERE kind='src_ip' AND value='203.0.113.77'")
        assert cur.fetchone()["hits"] == 2



def test_postgres_dump_is_valid(pg, tmp_path: Path):
    """The real pg_dump path produces an archive that verify accepts."""
    import shutil

    if not (shutil.which("pg_dump") or os.environ.get("OCULI_PG_DUMP")):
        pytest.skip("pg_dump is not available")
    admin_dsn, _ = pg
    # backup() only needs the DSN: no pool, so no locks are held while
    # pg_dump runs.
    s = PostgresStorage.__new__(PostgresStorage)
    s.backup_dsn = admin_dsn
    out = tmp_path / "oculi.dump"
    s.backup(out)
    assert out.stat().st_size > 0
    PostgresStorage.verify_backup(out)


def test_backup_failure_keeps_the_previous_dump(tmp_path, monkeypatch):
    """A failed pg_dump must not destroy the last good backup."""
    from oculi.pgstorage import PostgresStorage

    out = tmp_path / "oculi.dump"
    out.write_bytes(b"previous good backup")
    fake = tmp_path / "pg_dump"
    fake.write_text(
        "#!/bin/sh\n"
        "prev=''\n"
        "for a in \"$@\"; do\n"
        "  [ \"$prev\" = '--file' ] && target=\"$a\"\n"
        "  prev=\"$a\"\n"
        "done\n"
        "printf partial > \"$target\"\n"
        "exit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("OCULI_PG_DUMP", str(fake))
    s = PostgresStorage.__new__(PostgresStorage)  # no database needed
    s.backup_dsn = "postgresql://user:pw@db.example/oculi"
    with pytest.raises(RuntimeError, match="pg_dump failed"):
        s.backup(out)
    assert out.read_bytes() == b"previous good backup"


def test_postgres_cli_restore_round_trips(pg, tmp_path: Path):
    """`oculi restore` replaces a live database, partitions included."""
    import argparse
    import json

    from oculi import cli
    from oculi.pgstorage import (PostgresStorage, find_pg_restore,
                                 postgres_server_major)

    admin_dsn, _ = pg
    try:
        find_pg_restore(postgres_server_major(admin_dsn))
    except RuntimeError:
        pytest.skip("no pg_restore client matching the server major")

    db = "oculi_restore_" + uuid.uuid4().hex[:8]
    with psycopg.connect(admin_dsn, autocommit=True) as con:
        con.execute(f'CREATE DATABASE "{db}"')
    target = admin_dsn.rsplit("/", 1)[0] + "/" + db
    try:
        schema = (ROOT / "enterprise/postgres/schema.sql").read_text()
        with psycopg.connect(target, autocommit=True,
                            cursor_factory=psycopg.ClientCursor) as con:
            con.execute(schema)

        def event(i):
            return {"id": f"restore-{i}", "event_type": "dns",
                    "source": "drill", "host": "h",
                    "timestamp": "2026-12-21T12:00:00Z", "tenant": "t-r",
                    "data": {"n": i}}

        s = PostgresStorage(target, envelope=_cipher(tmp_path))
        try:
            for i in range(7):
                assert s.insert(event(i)) > 0
            dump = s.backup(tmp_path / "oculi.dump")
            for i in range(7, 10):
                assert s.insert(event(i)) > 0
            assert s.count_tenant_events("t-r") == 10
        finally:
            s.close()

        cfg = tmp_path / "server.json"
        cfg.write_text(json.dumps({"storage": {"backend": "postgres",
                                               "dsn": target}}))
        # Restore the 7-event dump over the 10-event database.
        assert cli._cmd_restore(argparse.Namespace(
            config=str(cfg), from_path=str(dump), yes=True)) == 0
        assert list(tmp_path.glob("pre-restore-*.dump")), \
            "restore left no safety copy"

        s = PostgresStorage(target, envelope=_cipher(tmp_path))
        try:
            assert s.count_tenant_events("t-r") == 7
            assert sorted(e["data"]["n"] for e in s.query(event_type="dns")) \
                == list(range(7))
        finally:
            s.close()
    finally:
        with psycopg.connect(admin_dsn, autocommit=True) as con:
            con.execute(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)')
