"""Metadata retention redaction."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ocelli.privacy import redact_event_payload
from ocelli.storage import Storage


def test_redaction_rules_preserve_identity_fields():
    event = {
        "id": "evt-1", "tenant": "tenant-a",
        "timestamp": "2026-01-01T00:00:00Z", "event_type": "dns",
        "source": "suricata", "host": "sensor",
        "data": {
            "src_ip": "203.0.113.9",
            "dns": {"query": "a.b.example.com"},
            "user": "alice",
            "message": "password=hunter2",
            "device": {"mac": "aa:bb:cc:dd:ee:ff"},
            "file": {"path": "/var/log/auth.log"},
        },
    }
    clean, fields = redact_event_payload(event)
    assert clean["id"] == "evt-1"
    assert clean["tenant"] == "tenant-a"
    assert clean["timestamp"] == "2026-01-01T00:00:00Z"
    assert clean["data"]["src_ip"] == "203.0.113.x"
    assert clean["data"]["dns"]["query"] == "example.com"
    assert clean["data"]["user"] == "a…"
    assert clean["data"]["message"] == "[REDACTED]"
    assert clean["data"]["device"]["mac"] == "aa:bb:cc:xx:xx:xx"
    assert clean["data"]["file"]["path"] == "…/auth.log"
    assert fields["src_ip"] == 1


def _event(eid: str, ts: str) -> dict:
    return {
        "id": eid, "event_type": "dns", "timestamp": ts,
        "source": "suricata", "host": "sensor", "tenant": "tenant-a",
        "data": {"src_ip": "203.0.113.9", "dns": {"query": "a.b.example.com"},
                 "user": "alice"},
    }


def _payload(storage: Storage, eid: str) -> dict:
    row = storage._conn.execute(
        "SELECT payload FROM events WHERE event_id IN (?,?)",
        (eid, f"tenant-a:{eid}")).fetchone()
    return json.loads(row["payload"])


def test_storage_redacts_only_events_older_than_cutoff(tmp_path):
    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_ts = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with Storage(tmp_path / "e.db") as storage:
        storage.insert(_event("evt-old", old_ts))
        storage.insert(_event("evt-new", new_ts))
        before = _payload(storage, "evt-old")

        dry = storage.redact_metadata(14, dry_run=True)
        assert dry["changed_events"] == 1
        assert _payload(storage, "evt-old") == before

        result = storage.redact_metadata(14, dry_run=False)
        assert result["changed_events"] == 1
        old = _payload(storage, "evt-old")
        assert old["id"] == "evt-old"
        assert old["data"]["src_ip"] == "203.0.113.x"
        assert old["data"]["dns"]["query"] == "example.com"
        assert old["data"]["user"] == "a…"
        assert _payload(storage, "evt-new")["data"]["src_ip"] == "203.0.113.9"
        audit = storage.list_audit(limit=10)
        assert any(a["action"] == "privacy_redact" for a in audit)
