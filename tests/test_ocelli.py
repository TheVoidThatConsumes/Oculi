"""Smoke tests for Ocelli schema, storage, and normalization."""
from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

from ocelli.schema import validate_event, ValidationError
from ocelli.storage import Storage
from ocelli.agent import normalize_suricata, normalize_syslog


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
    assert normalize_suricata(alert, "h") is not None
    assert normalize_suricata(stats, "h") is None


def test_normalize_syslog():
    ev = normalize_syslog("Nov 30 12:00:00 host sshd: login", "h")
    assert ev["event_type"] == "syslog"
    assert ev["source"] == "rsyslog"
