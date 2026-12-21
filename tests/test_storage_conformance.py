"""The same storage contract, exercised against SQLite and PostgreSQL.

Both backends implement one product, so every behavior asserted here must
hold in both. The PostgreSQL half reuses the module-scoped ``pg`` fixture from
conftest and is skipped automatically when Docker is unavailable.
"""
from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from oculi.storage import Storage


@pytest.fixture(params=["sqlite", "postgres"])
def storage(request, tmp_path: Path):
    tenant = "conf-" + uuid.uuid4().hex[:10]
    if request.param == "sqlite":
        s = Storage(tmp_path / "events.db")
        try:
            yield s, tenant
        finally:
            s.close()
        return
    pytest.importorskip("psycopg")
    admin_dsn, app_dsn = request.getfixturevalue("pg")
    from oculi.envelope import EnvelopeCipher, FileKeyStore, LocalKeyProvider
    from oculi.pgstorage import PostgresStorage
    cipher = EnvelopeCipher(
        LocalKeyProvider(tmp_path / "kek.bin"),
        FileKeyStore(tmp_path / "keys.json"))
    s = PostgresStorage(app_dsn, envelope=cipher, tenant=tenant)
    try:
        yield s, tenant
    finally:
        s.close()


def _event(kind: str, ts: str, tenant: str, host: str = "sensor-1",
           source: str = "test", **data) -> dict:
    return {
        "id": str(uuid.uuid4()), "event_type": kind, "source": source,
        "host": host, "timestamp": ts, "tenant": tenant, "data": data,
    }


def test_insert_is_idempotent_for_stable_ids(storage):
    s, tenant = storage
    ev = _event("dns", "2026-12-15T10:00:00Z", tenant,
                dns={"query": "a.example.com"})
    assert s.insert(ev) > 0
    assert s.insert(ev) == 0
    assert s.search(event_type="dns", tenant=tenant)["total"] == 1


def test_search_filters_match_both_backends(storage):
    s, tenant = storage
    s.insert(_event("dns", "2026-12-15T10:00:00Z", tenant,
                    dns={"query": "one.example.com"}))
    s.insert(_event("dns", "2026-12-15T10:01:00Z", tenant, host="sensor-2",
                    source="zeek", dns={"query": "two.example.com"}))
    s.insert(_event("flow", "2026-12-15T10:02:00Z", tenant,
                    src_ip="192.0.2.10", dest_port=443))
    s.insert(_event("flow", "2026-12-15T11:00:00Z", tenant,
                    src_ip="192.0.2.11", dest_port=22))

    def total(**kw):
        return s.search(tenant=tenant, **kw)["total"]

    assert total() == 4
    assert total(event_type="dns") == 2
    assert total(event_type="flow") == 2
    assert total(source="zeek") == 1
    assert total(host="sensor-2") == 1
    assert total(since="2026-12-15T10:30:00Z") == 1
    assert total(until="2026-12-15T10:00:30Z") == 1
    assert total(q="two.example.com") == 1
    assert total(event_types=["dns", "flow"]) == 4


def test_pagination_and_sort_order(storage):
    s, tenant = storage
    for minute in range(3):
        s.insert(_event("dns", f"2026-12-15T10:0{minute}:00Z", tenant))
    page = s.search(event_type="dns", tenant=tenant, size=1, offset=1,
                    sort="ts", order="desc")
    assert page["total"] == 3
    assert len(page["hits"]) == 1
    assert page["hits"][0]["timestamp"] == "2026-12-15T10:01:00Z"


def test_aggregations_have_the_same_shape(storage):
    s, tenant = storage
    s.insert(_event("dns", "2026-12-15T10:00:00Z", tenant, src_ip="192.0.2.1"))
    s.insert(_event("dns", "2026-12-15T10:01:00Z", tenant, src_ip="192.0.2.1"))
    s.insert(_event("flow", "2026-12-15T10:02:00Z", tenant, src_ip="192.0.2.2"))
    res = s.search(tenant=tenant, aggs=[
        {"name": "types", "type": "terms", "field": "event_type"},
        {"name": "srcs", "type": "cardinality", "field": "data.src_ip"},
    ])
    buckets = {b["key"]: b["count"] for b in res["aggregations"]["types"]["buckets"]}
    assert buckets.get("dns") == 2
    assert buckets.get("flow") == 1
    assert res["aggregations"]["srcs"]["value"] == 2
    # sample_terms backs the overview world map; both backends must answer it
    # instead of returning an error that renders as an empty panel.
    sampled = s.search(aggs=[{"name": "sampled", "type": "sample_terms",
                              "field": "event_type", "size": 5}])
    assert sampled["aggregations"]["sampled"]["buckets"], \
        "sample_terms returned no buckets"


def test_alert_state_and_summary(storage):
    s, tenant = storage
    a = s.insert(_event("alert", "2026-12-15T10:00:00Z", tenant,
                        alert={"signature": "a"}))
    b = s.insert(_event("alert", "2026-12-15T10:01:00Z", tenant,
                        alert={"signature": "b"}))
    c = s.insert(_event("alert", "2026-12-15T10:02:00Z", tenant,
                        alert={"signature": "c"}))
    s.set_alert_states([b], status="ack", tenant=tenant)
    s.set_alert_states([c], status="closed", tenant=tenant)

    summary = s.alert_summary(tenant=tenant)
    assert summary["total"] == 3
    # Untracked alerts count as open.
    assert summary["ack"] == {"open": 1, "ack": 1, "closed": 1}
    windowed = s.alert_summary(tenant=tenant, since="2026-12-15T10:01:00Z")
    assert windowed["total"] == 2
    assert windowed["ack"] == {"open": 0, "ack": 1, "closed": 1}

    assert s.search(event_type="alert", ack_status="ack",
                    tenant=tenant)["total"] == 1
    assert s.search(event_type="alert", ack_status="open",
                    tenant=tenant)["total"] == 1
    with pytest.raises(ValueError):
        s.search(ack_status="bogus")

    # Assignment is filterable: the queue's Mine / Unassigned views.
    s.set_alert_states([b], status="ack", assignee="ana", tenant=tenant)
    assert s.search(event_type="alert", assignee="ana", tenant=tenant)["total"] == 1
    assert s.search(event_type="alert", unassigned=True, tenant=tenant)["total"] == 2

    # A close reason travels with the state and back out through search.
    closed = s.set_alert_state(c, status="closed", reason="duplicate",
                               tenant=tenant)
    assert closed["reason"] == "duplicate"
    hit = next(h for h in s.search(event_type="alert", tenant=tenant)["hits"]
               if h["_eid"] == c)
    assert hit["ack_reason"] == "duplicate"
    # Reopening must not keep a reason that no longer describes the state.
    assert s.set_alert_state(c, status="ack", tenant=tenant)["reason"] is None


def test_audit_chain_verifies(storage):
    s, tenant = storage
    s.audit("tester", "first", "target-1", tenant=tenant)
    s.audit("tester", "second", "target-2", tenant=tenant)
    result = s.verify_audit_chain()
    assert result["ok"] is True
    assert result["checked"] >= 2
    assert any(row["action"] == "first"
               for row in s.list_audit(tenant=tenant))


def test_alert_review_candidates(storage):
    s, tenant = storage
    for i in range(3):
        eid = s.insert(_event("alert", f"2026-12-15T10:0{i}:00Z", tenant,
                              alert={"signature": "ET SCAN"}))
        s.set_alert_state(eid, status="closed", reason="false_positive",
                          tenant=tenant)
    items = s.alert_review_candidates(tenant=tenant)
    assert items and items[0]["signature"] == "ET SCAN"
    assert items[0]["count"] == 3
    # Other tenants never see it.
    assert s.alert_review_candidates(tenant="someone-else") == []


def test_alert_severity_sort(storage):
    s, tenant = storage
    for sev, sig in ((4, "low"), (1, "critical"), (3, "medium")):
        s.insert(_event("alert", f"2026-12-15T10:0{sev}:00Z", tenant,
                        alert={"signature": sig, "severity": sev}))
    hits = s.search(event_type="alert", sort="severity", tenant=tenant)["hits"]
    assert [h["data"]["alert"]["signature"] for h in hits][:3] == [
        "critical", "medium", "low"]


def test_failed_batch_rolls_back(storage, monkeypatch):
    from oculi.storage import Storage

    s, tenant = storage
    if type(s) is not Storage:
        pytest.skip("SQLite owns the explicit rollback; Postgres uses a "
                    "transaction context around each tenant group")
    original = s._insert_one
    calls = {"n": 0}

    def flaky(event):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("disk full")
        return original(event)

    monkeypatch.setattr(s, "_insert_one", flaky)
    with pytest.raises(RuntimeError):
        s.insert_many([_event("flow", "2026-12-15T10:00:00Z", tenant),
                       _event("flow", "2026-12-15T10:01:00Z", tenant)])
    monkeypatch.setattr(s, "_insert_one", original)
    # The first row of the failed batch was not left pending or committed.
    assert s.search(event_type="flow", tenant=tenant)["total"] == 0
    assert s.insert(_event("flow", "2026-12-15T10:02:00Z", tenant)) > 0


def test_prune_reaches_every_tenant(storage):
    """Retention must not stop at the default tenant under RLS."""
    s, tenant = storage
    other = tenant + "-b"
    s.insert(_event("flow", "2026-12-15T10:00:00Z", tenant))
    s.insert(_event("flow", "2026-12-15T10:00:00Z", other))
    original = getattr(s, "retention_days", 90)
    s.retention_days = 0
    try:
        assert s.prune() >= 2
    finally:
        s.retention_days = original
    assert s.search(event_type="flow", tenant=tenant)["total"] == 0
    assert s.search(event_type="flow", tenant=other)["total"] == 0
