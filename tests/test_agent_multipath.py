"""Agent multi-path Suricata collector configuration."""
from __future__ import annotations

from ocelli.agent import _suricata_sources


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
