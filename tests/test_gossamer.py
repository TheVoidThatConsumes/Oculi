"""Tests for Ocelli <-> gossamer-suite integration."""
from __future__ import annotations

from ocelli.gossamer import (
    suricata_alert_to_finding,
    audit_report_to_events,
    events_to_aggregate_report,
)


def test_suricata_alert_to_finding_shape():
    alert = {
        "event_type": "alert",
        "src_ip": "10.0.0.1",
        "src_port": 50000,
        "dest_ip": "10.0.0.2",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {
            "signature_id": 2020,
            "signature": "ET SCAN example",
            "category": "Detection of a Network Scan",
            "severity": 2,
            "metadata": {"signature_severity": ["Major"]},
        },
    }
    f = suricata_alert_to_finding(alert)
    assert f["id"] == "OC-NET-2020"
    assert f["severity"] == "HIGH"
    assert f["category"] == "network-scan"
    assert f["title"] == "ET SCAN example"
    assert "10.0.0.1:50000" in f["location"]


def test_audit_report_to_events():
    report = {
        "timestamp": "2026-11-30T12:00:00Z",
        "findings": [
            {"id": "TW-SEC-001", "severity": "HIGH", "category": "secret-exposure",
             "title": "leak", "location": "x"},
        ],
    }
    events = audit_report_to_events(report, "h")
    assert len(events) == 1
    assert events[0]["event_type"] == "finding"
    assert events[0]["source"] == "gossamer"
    assert events[0]["data"]["id"] == "TW-SEC-001"


def test_events_to_aggregate_report_shape():
    findings = [
        {"id": "OC-NET-001", "severity": "CRITICAL", "category": "network-threat",
         "title": "t", "location": "l"},
        {"id": "TW-SEC-001", "severity": "HIGH", "category": "secret-exposure",
         "title": "leak", "location": "x"},
    ]
    report = events_to_aggregate_report(findings, host="h")
    assert report["suite"] == "gossamer"
    assert report["schema_version"] == "1.0"
    assert report["tools_run"] == ["ocelli"]
    assert report["summary"]["total"] == 2
    assert report["summary"]["CRITICAL"] == 1
    assert report["summary"]["HIGH"] == 1
    assert len(report["findings"]) == 2
