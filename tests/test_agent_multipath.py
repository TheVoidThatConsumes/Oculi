"""Agent multi-path Suricata collector configuration."""
from __future__ import annotations

from oculi.agent import _suricata_sources


def test_suricata_sources_accepts_single_list_and_tagged_paths():
    assert _suricata_sources("/var/log/suricata/eve.json") == [
        ("/var/log/suricata/eve.json", None)]
    assert _suricata_sources([
        "/var/log/suricata/eve.json",
        {"path": "/var/log/suricata-mirror/eve.json",
         "sensor_id": "sensor-core-span"},
    ]) == [
        ("/var/log/suricata/eve.json", None),
        ("/var/log/suricata-mirror/eve.json", "sensor-core-span"),
    ]
    assert _suricata_sources({"path": "x", "sensor_id": "s"}) == [("x", "s")]
    assert _suricata_sources(None) == []


def test_stamped_events_satisfy_the_strict_contract():
    from oculi.agent import stamp_event
    from oculi.contracts import KNOWN_SOURCES, validate_producer_identity

    for source in sorted(KNOWN_SOURCES):
        ev = stamp_event({
            "event_type": "alert", "timestamp": "2026-12-16T10:00:00Z",
            "source": source, "host": "h", "data": {},
        }, "h")
        assert ev["schema_version"] == 1
        assert ev["id"].startswith("agent:h:")
        validate_producer_identity(ev)
    # A collector-provided id is never replaced.
    ev = stamp_event({"source": "journald", "id": "keep-me"}, "h")
    assert ev["id"] == "keep-me"
