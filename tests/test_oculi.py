"""Smoke tests for Oculi schema, storage, and normalization."""
from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

from oculi.schema import validate_event, ValidationError
from oculi.storage import Storage
from oculi.collectors import suricata, syslog, fim, sca, inventory, malware
from oculi.schema import validate_event


def test_validate_good_event():
    validate_event(
        {
            "event_type": "alert",
            "timestamp": "2026-11-30T12:00:00Z",
            "source": "suricata",
            "host": "test",
            "data": {"signature": "ET SCAN"},
        }
    )


def test_validate_bad_timestamp():
    with pytest.raises(ValidationError):
        validate_event(
            {
                "event_type": "alert",
                "timestamp": "not-a-date",
                "source": "suricata",
                "host": "test",
            }
        )


def test_validate_bad_type():
    with pytest.raises(ValidationError):
        validate_event(
            {
                "event_type": "nonsense",
                "timestamp": "2026-11-30T12:00:00Z",
                "source": "suricata",
                "host": "test",
            }
        )


def test_storage_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            s.insert(
                {
                    "event_type": "alert",
                    "timestamp": "2026-11-30T12:00:00Z",
                    "source": "suricata",
                    "host": "h",
                    "data": {},
                }
            )
            assert s.counts() == {"alert": 1}
            assert len(s.query(event_type="alert")) == 1


def test_normalize_suricata_keeps_alert_skips_stats():
    alert = json.dumps(
        {
            "event_type": "alert",
            "timestamp": "2026-11-30T12:00:00Z",
            "flow_id": 1,
            "alert": {"signature_id": 2020},
        }
    )
    stats = json.dumps({"event_type": "stats"})
    ev = suricata(alert, "h")
    assert ev is not None
    assert ev["id"] == "1"  # envelope id is a string, not Suricata's int
    validate_event(ev)
    assert suricata(stats, "h") is None


def test_suricata_timestamp_is_rfc3339():
    raw = json.dumps({"event_type": "alert", "timestamp": "2026-12-01T14:15:54.731772+0100",
                      "flow_id": 1, "alert": {"signature_id": 2}})
    ev = suricata(raw, "h")
    assert ev["timestamp"] == "2026-12-01T14:15:54.731772+01:00"
    validate_event(ev)


def test_normalize_syslog():
    ev = syslog("Nov 30 12:00:00 host sshd: login", "h")
    assert ev["event_type"] == "syslog"
    assert ev["source"] == "rsyslog"


def test_every_kept_suricata_type_is_a_valid_envelope():
    from oculi.collectors import KEEP_EVENT_TYPES
    for et in KEEP_EVENT_TYPES:
        validate_event({
            "event_type": et,
            "timestamp": "2026-12-01T12:00:00Z",
            "source": "suricata",
            "host": "sensor",
            "data": {"flow_id": 1},
        })


def _ev(event_type, ts, data, host="h", source="test"):
    return {"event_type": event_type, "timestamp": ts, "source": source, "host": host, "data": data}


def test_search_structured_filters():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            s.insert(_ev("flow", "2026-11-30T12:00:00Z", {"src_ip": "1.2.3.4", "dest_port": 443}))
            s.insert(_ev("flow", "2026-11-30T12:01:00Z", {"src_ip": "5.6.7.8", "dest_port": 22}))
            assert s.search(filters=[{"field": "data.src_ip", "op": "eq", "value": "1.2.3.4"}])["total"] == 1
            assert s.search(filters=[{"field": "data.dest_port", "op": "gte", "value": "100"}])["total"] == 1
            assert s.search(filters=[{"field": "data.dest_port", "op": "exists", "value": True}])["total"] == 2
            # SQL-injection shaped field names are ignored, not executed
            assert s.search(filters=[{"field": "data.x'; DROP TABLE events;--", "op": "eq", "value": 1}])["total"] == 2


def test_search_keyset_pagination_and_skip_count():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            for i in range(25):
                s.insert(_ev("flow", f"2026-11-30T12:{i:02d}:00Z", {"i": i}))
            # Page through with search_after: no duplicates, no misses.
            seen, cursor = [], None
            while True:
                res = s.search(size=7, sort="ts", search_after=cursor)
                seen.extend(h["_eid"] for h in res["hits"])
                cursor = res.get("next_cursor")
                if not cursor:
                    break
            assert sorted(seen) == list(range(1, 26))
            # count=False skips the full-table COUNT.
            assert s.search(size=5, count=False)["total"] is None
            assert s.search(size=5)["total"] == 25


def test_alert_meta_events_returns_alert_payloads_on_sqlite():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            s.insert(_ev("alert", "2026-11-30T12:00:00Z",
                         {"alert": {"signature": "custom"}}))
            s.insert(_ev("flow", "2026-11-30T12:01:00Z", {"src_ip": "1.2.3.4"}))
            alerts = s.alert_meta_events()
            assert [a["data"]["alert"]["signature"] for a in alerts] == ["custom"]


def test_mitre_aggregate_metadata_and_heuristics():
    from oculi import mitre

    alerts = [
        _ev("alert", "2026-11-30T12:00:00Z", {
            "alert": {"signature": "custom", "metadata": {"mitre_technique_id": ["T1110"]}}
        }),
        _ev("alert", "2026-11-30T12:01:00Z", {"alert": {"signature": "ET SCAN Potential SSH Scan"}}),
        _ev("alert", "2026-11-30T12:02:00Z", {"alert": {"signature": "totally unmatched"}}),
    ]
    out = mitre.aggregate(alerts)
    assert out["total_alerts"] == 3
    assert out["unmapped_alerts"] == 1
    assert out["mapped_alerts"] == 2
    ids = {t["id"]: t["count"] for t in out["techniques"]}
    assert ids["T1110"] == 1
    assert ids["T1046"] == 1


def test_sigma_alert_carries_mitre_tags():
    from oculi import sigma

    rule = {
        "id": "SIGMA-X", "title": "x", "level": "high",
        "tags": ["attack.credential_access", "attack.t1110"],
        "detection": {"selection": {"event_type": "syslog"}, "condition": "selection"},
    }
    ev = _ev("syslog", "2026-11-30T12:00:00Z", {"message": "x"})
    alert = sigma.to_alert(rule, ev)
    assert alert["data"]["alert"]["metadata"]["mitre_technique_id"] == ["T1110"]
    assert alert["data"]["alert"]["category"] == "credential-access"
    assert "attack.t1110" in alert["data"]["sigma"]["tags"]


def test_auth_persistent_tokens_survive_reload(tmp_path):
    from oculi.auth import Auth

    users = tmp_path / "users.json"
    a = Auth(users)
    a.add_user("agent", "pw", "agent")
    token = a.issue_token("agent")
    a.save_users()

    b = Auth(users)
    sess = b.session(token)
    assert sess and sess["username"] == "agent" and sess["role"] == "agent"
    assert b.authorized(token, "ingest")
    assert not b.authorized(token, "read")


def test_case_state_and_source_health():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            for i in range(2):
                s.insert(_ev("alert", f"2026-11-30T12:0{i}:00Z", {
                    "alert": {"signature": "test sig", "severity": 2, "metadata": {}}
                }, source="suricata"))
            cases = s.cases()
            assert len(cases) == 1
            cid = cases[0]["id"]
            assert cases[0]["status"] == "open"

            s.set_case_state(cid, status="ack", assignee="ana", note="looking")
            c2 = s.cases()[0]
            assert (c2["status"], c2["assignee"], c2["note"]) == ("ack", "ana", "looking")

            health = s.source_health()
            assert health[0]["source"] == "suricata"
            assert health[0]["count"] == 2


def test_report_store_and_alert_summary():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            rid = s.save_report({"repo": "demo", "timestamp": "2026-12-01T00:00:00Z", "findings": [
                {"id": "TW-1", "severity": "CRITICAL", "title": "key"},
                {"id": "VS-2", "severity": "HIGH", "title": "dep"},
            ]})
            lst = s.list_reports()
            assert lst[0]["id"] == rid and lst[0]["findings"] == 2 and lst[0]["critical"] == 1
            got = s.get_report(rid)
            assert got["report"]["repo"] == "demo"
            assert s.delete_report(rid) is True
            assert s.list_reports() == []

            s.insert(_ev("alert", "2026-12-01T01:00:00Z", {
                "alert": {"signature": "sig", "severity": 2, "metadata": {"signature_severity": ["High"]}}
            }))
            summ = s.alert_summary()
            assert summ["total"] == 1
            assert summ["severity"]["HIGH"] == 1
            assert summ["signatures"][0]["signature"] == "sig"


def test_search_joins_case_links_and_bulk_alert_ack():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            s.insert(_ev("alert", "2026-12-01T01:00:00Z", {
                "alert": {"signature": "edge sig", "severity": 2,
                          "metadata": {"signature_severity": ["High"]}},
                "src_ip": "192.0.2.10",
            }, source="wyrm-ids"))
            hit = s.search(event_type="alert")["hits"][0]
            assert hit["case_links"] == []

            case = s.create_case(
                "Edge alert group", tenant="default", severity="HIGH",
                alert_ids=[hit["_eid"]])
            linked = s.search(event_type="alert")["hits"][0]
            assert linked["case_links"][0]["id"] == case["id"]
            assert linked["case_links"][0]["title"] == "Edge alert group"

            result = s.set_alert_states(
                [hit["_eid"], 999999], status="ack", assignee="ana")
            assert result["updated"] == 1
            assert result["requested"] == 2
            acked = s.search(event_type="alert")["hits"][0]
            assert (acked["ack_status"], acked["ack_assignee"]) == ("ack", "ana")


def test_search_degrades_when_case_tables_are_missing():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            s.insert(_ev("alert", "2026-12-01T01:00:00Z", {
                "alert": {"signature": "legacy alert", "severity": 2},
            }, source="wyrm-ids"))
            with s._lock:
                s._conn.execute("DROP TABLE case_alerts")
                s._conn.commit()
            # Alert search is core; a missing case projection must yield no
            # links rather than take the whole search offline.
            hit = s.search(event_type="alert")["hits"][0]
            assert hit["case_links"] == []


def test_per_alert_ack_and_sbom_normalization():
    from oculi import sbom

    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            s.insert(_ev("alert", "2026-12-01T01:00:00Z", {
                "alert": {"signature": "sig", "severity": 2, "metadata": {"signature_severity": ["High"]}}
            }))
            hit = s.search(event_type="alert")["hits"][0]
            assert isinstance(hit["_eid"], int)
            assert hit["ack_status"] == "open"
            s.set_alert_state(hit["_eid"], status="ack", assignee="ana", note="seen")
            hit2 = s.search(event_type="alert")["hits"][0]
            assert (hit2["ack_status"], hit2["ack_assignee"]) == ("ack", "ana")
            assert s.alert_summary()["ack"]["ack"] == 1

            cdx = {
                "bomFormat": "CycloneDX", "specVersion": "1.7",
                "metadata": {"component": {"name": "demo"}, "timestamp": "2026-12-01T00:00:00Z"},
                "components": [
                    {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0",
                     "licenses": [{"license": {"id": "Apache-2.0"}}], "bom-ref": "pkg:pypi/requests@2.31.0"},
                ],
                "vulnerabilities": [{"id": "CVE-1", "ratings": [{"severity": "high"}],
                                     "affects": [{"ref": "pkg:pypi/requests@2.31.0"}]}],
            }
            rep = sbom.normalize(cdx)
            assert rep["repo"] == "demo" and len(rep["dependencies"]) == 1
            assert rep["dependencies"][0]["severity"] == "HIGH"
            assert rep["dependencies"][0]["license"] == "Apache-2.0"

            rid = s.save_report(rep)
            row = s.list_reports()[0]
            assert row["id"] == rid and row["dependencies"] == 1


def test_timestamp_normalization_to_utc_z():
    from oculi.server import _normalize_ts
    assert _normalize_ts("2026-12-01T14:16:39.527958+01:00") == "2026-12-01T13:16:39.527958Z"
    assert _normalize_ts("2026-12-01T13:16:39Z") == "2026-12-01T13:16:39Z"
    assert _normalize_ts("bad") == "bad"


def test_login_rate_limiter():
    from oculi.auth import RateLimiter
    rl = RateLimiter(max_failures=3, window=10, block=30)
    assert rl.allow("k", now=0)[0] is True
    for i in range(3):
        rl.fail("k", now=i)
    ok, retry = rl.allow("k", now=4)
    assert ok is False and retry > 0
    assert rl.allow("k", now=100)[0] is True
    rl.fail("k", now=101)
    rl.reset("k")
    assert rl.allow("k", now=102)[0] is True


def test_ingest_stats_and_rejects_persist(tmp_path):
    db = tmp_path / "e.db"
    with Storage(db) as s:
        s.bump_ingest(10, 2, 1, "bad timestamp", "2026-12-01T00:00:00Z")
        s.record_reject({"time": "2026-12-01T00:00:00Z", "event_type": "x",
                         "source": "s", "host": "h", "error": "bad timestamp"})
    with Storage(db) as s:
        st = s.ingest_stats()
        assert st["accepted"] == 10 and st["rejected"] == 2
        assert st["last_reject"] == "bad timestamp"
        r = s.recent_rejects()
        assert len(r) == 1 and r[0]["event_type"] == "x"


def test_report_sbom_diff(tmp_path):
    with Storage(tmp_path / "e.db") as s:
        a = s.save_report({"repo": "r", "dependencies": [
            {"name": "a", "version": "1.0.0", "severity": "LOW"},
            {"name": "b", "version": "2.0.0", "severity": "HIGH"},
        ]})
        b = s.save_report({"repo": "r", "dependencies": [
            {"name": "b", "version": "2.1.0", "severity": "MEDIUM"},
            {"name": "c", "version": "3.0.0", "severity": "CRITICAL"},
        ]})
        d = s.report_diff(a, b)
        assert d["counts"] == {"added": 1, "removed": 1, "changed": 1, "base": 2, "target": 2}
        assert d["added"][0]["name"] == "c"
        assert d["removed"][0]["name"] == "a"
        assert d["changed"][0]["direction"] == "upgrade"


def test_schema_version_is_validated():
    base = {
        "event_type": "syslog", "timestamp": "2026-12-03T12:00:00Z",
        "source": "rsyslog", "host": "h", "data": {"message": "x"},
    }
    validate_event({**base, "schema_version": 1})
    with pytest.raises(ValidationError):
        validate_event({**base, "schema_version": 0})
    with pytest.raises(ValidationError):
        validate_event({**base, "schema_version": 2})


def test_audit_chain_detects_tampering():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            for i in range(3):
                s.audit("tester", f"act{i}", "target", {"i": i})
            clean = s.verify_audit_chain()
            assert clean["ok"] is True
            assert clean["checked"] == 3
            s._conn.execute(
                "UPDATE audit_log SET detail=? WHERE id=2", ('{"i": 99}',))
            s._conn.commit()
            bad = s.verify_audit_chain()
            assert bad["ok"] is False
            assert bad["bad_id"] == 2
            assert bad["reason"] == "entry_hash mismatch"


def test_audit_chain_fails_closed_on_unhashed_gap():
    with tempfile.TemporaryDirectory() as d:
        with Storage(Path(d) / "e.db") as s:
            # A legacy un-hashed row (pre-chain), then a hashed row.
            s._conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, detail, "
                "tenant) VALUES ('2026-01-01 00:00:00','legacy','act',NULL,"
                "NULL,'default')")
            s._conn.commit()
            s.audit("tester", "act1", "t", {"i": 0})
            # A second un-hashed row AFTER the chain started is a gap: verify
            # must fail closed, not silently skip it.
            s._conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, detail, "
                "tenant) VALUES ('2026-01-02 00:00:00','gap','act',NULL,"
                "NULL,'default')")
            s._conn.commit()
            result = s.verify_audit_chain()
            assert result["ok"] is False
            assert result["reason"] == "unhashed row breaks the chain"


def test_search_filters_by_alert_ack_status(tmp_path: Path):
    with Storage(tmp_path / "e.db") as s:
        ids = [
            s.insert(_ev("alert", f"2026-11-30T12:0{i}:00Z",
                         {"alert": {"signature": f"a{i}"}}))
            for i in range(3)
        ]
        s.set_alert_states([ids[1]], status="ack")
        s.set_alert_states([ids[2]], status="closed")
        assert s.search(event_type="alert", ack_status="open")["total"] == 1
        assert s.search(event_type="alert", ack_status="ack")["total"] == 1
        assert s.search(event_type="alert", ack_status="closed")["total"] == 1
        assert s.search(event_type="alert")["total"] == 3
        assert len(s.query(event_type="alert", ack_status="ack")) == 1
        assert len(s.query(event_type="alert", ack_status="open")) == 1
        with pytest.raises(ValueError):
            s.search(ack_status="bogus")
        with pytest.raises(ValueError):
            s.query(ack_status="bogus")


def test_alert_summary_counts_open_and_respects_window(tmp_path: Path):
    with Storage(tmp_path / "a.db") as s:
        s.insert(_ev("alert", "2026-11-01T10:00:00Z",
                     {"alert": {"signature": "old"}}))
        a = s.insert(_ev("alert", "2026-12-15T10:00:00Z",
                         {"alert": {"signature": "a"}}))
        b = s.insert(_ev("alert", "2026-12-15T11:00:00Z",
                         {"alert": {"signature": "b"}}))
        c = s.insert(_ev("alert", "2026-12-15T12:00:00Z",
                         {"alert": {"signature": "c"}}))
        s.set_alert_states([b], status="ack")
        s.set_alert_states([c], status="closed")
        everything = s.alert_summary()
        assert everything["total"] == 4
        # Untracked alerts count as open, not as zero.
        assert everything["ack"] == {"open": 2, "ack": 1, "closed": 1}
        windowed = s.alert_summary(since="2026-12-15T00:00:00Z")
        assert windowed["total"] == 3
        assert windowed["ack"] == {"open": 1, "ack": 1, "closed": 1}


def test_source_health_lookback_is_anchored_to_newest_event(tmp_path: Path):
    with Storage(tmp_path / "health.db") as s:
        s.insert(_ev("suricata", "2026-12-01T10:00:00Z", {}, host="old"))
        s.insert(_ev("suricata", "2026-12-15T10:00:00Z", {}, host="new"))
        assert len(s.source_health()) == 2
        rows = s.source_health(lookback_seconds=3600)
        assert [r["host"] for r in rows] == ["new"]


def test_large_aggregations_are_bounded_and_flagged(tmp_path: Path):
    with Storage(tmp_path / "sampled.db") as s:
        s._agg_scan_cap = 3
        for i in range(5):
            s.insert(_ev("dns", f"2026-12-15T10:0{i}:00Z",
                         {"src_ip": f"10.0.0.{i}"}))
        res = s.search(size=0, aggs=[
            {"name": "srcs", "type": "terms", "field": "data.src_ip"},
            {"name": "dsts", "type": "terms", "field": "data.dest_ip"},
        ])
        agg = res["aggregations"]["srcs"]
        assert agg["sampled"] is True
        assert agg["sample_size"] == 3
        assert sum(b["count"] for b in agg["buckets"]) == 3
        assert res["total"] == 5           # the total stays exact
        # Rollup-backed fields stay exact and unsampled under the same cap.
        rolled = s.search(size=0, aggs=[
            {"name": "types", "type": "terms", "field": "event_type"}])
        assert "sampled" not in rolled["aggregations"]["types"]
        assert {b["key"]: b["count"]
                for b in rolled["aggregations"]["types"]["buckets"]} == {"dns": 5}
        s.insert(_ev("flow", "2026-12-15T11:00:00Z", {"src_ip": "10.1.0.1"}))
        small = s.search(event_type="flow", size=0, aggs=[
            {"name": "srcs", "type": "terms", "field": "data.src_ip"}])
        assert "sampled" not in small["aggregations"]["srcs"]


def test_day_aligned_terms_use_the_exact_rollup(tmp_path: Path):
    with Storage(tmp_path / "rollup.db") as s:
        for i in range(6):
            s.insert(_ev("dns" if i % 2 else "flow",
                         f"2026-12-15T10:0{i}:00Z", {}, host=f"h{i % 2}"))
        s.insert(_ev("dns", "2026-12-14T10:00:00Z", {}, host="old"))
        # A duplicate id must not inflate the rollup.
        dup = _ev("dns", "2026-12-15T11:00:00Z", {})
        dup["id"] = "fixed-id"
        assert s.insert(dup)
        assert s.insert(dup) == 0

        res = s.search(since="2026-12-15T00:00:00Z", size=0, aggs=[
            {"name": "types", "type": "terms", "field": "event_type"}])
        buckets = {b["key"]: b["count"] for b in res["aggregations"]["types"]["buckets"]}
        assert buckets == {"dns": 4, "flow": 3}

        # A mid-day window is not day aligned: it falls back to the raw scan.
        res2 = s.search(since="2026-12-15T10:03:00Z", size=0, aggs=[
            {"name": "types", "type": "terms", "field": "event_type"}])
        buckets2 = {b["key"]: b["count"] for b in res2["aggregations"]["types"]["buckets"]}
        # Includes the dns event at 11:00, which is outside the window.
        assert buckets2 == {"dns": 3, "flow": 1}
