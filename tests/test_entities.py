"""Entity extraction and wireless correlation used by the SIEM."""
from __future__ import annotations

import datetime
import json
from pathlib import Path

from ocelli.correlate import Correlator
from ocelli.storage import Storage


def test_top_level_entities_are_correlated():
    ev = {
        "host": "sensor",
        "entities": {"bssid": "aa:bb:cc:dd:ee:ff", "mac": "11:22:33:44:55:66",
                     "src_ip": "203.0.113.5", "user": "alice",
                     "session_id": "sess-1"},
        "data": {"alert": {"signature": "WYRM DEAUTH_FLOOD"}},
    }
    entities = Storage._event_entities(ev)
    assert ("mac", "aa:bb:cc:dd:ee:ff") in entities
    assert ("mac", "11:22:33:44:55:66") in entities
    assert ("ip", "203.0.113.5") in entities
    assert ("user", "alice") in entities
    assert ("session", "sess-1") in entities


def test_wyrm_nested_entities_are_correlated():
    ev = {
        "host": "sensor",
        "source": "wyrm-vpn",
        "entities": {"peer": "pubkey-fingerprint"},
        "data": {
            "vpn": {"remote_gateway": "198.51.100.7", "peer": "pubkey-fingerprint",
                    "connection": "peer-1", "session_id": "ike-1"},
            "honeypot": {"peer_ip": "192.0.2.9"},
            "wifi": {"src_mac": "02:00:00:00:00:01",
                     "dest_mac": "02:00:00:00:00:02",
                     "bssid": "02:00:00:00:00:03"},
        },
    }
    entities = Storage._event_entities(ev)
    assert ("ip", "198.51.100.7") in entities
    assert ("vpn_peer", "pubkey-fingerprint") in entities
    assert ("vpn", "peer-1") in entities
    assert ("session", "ike-1") in entities
    assert ("ip", "192.0.2.9") in entities
    assert ("mac", "02:00:00:00:00:01") in entities
    assert ("mac", "02:00:00:00:00:03") in entities


def test_deauth_threshold_groups_by_bssid_not_source_mac():
    rule_path = (Path(__file__).resolve().parents[1]
                 / "ocelli/rules/correlate/wifi_deauth_bssid.json")
    rule = json.loads(rule_path.read_text())
    c = Correlator([rule])

    def event(second: int, bssid: str = "02:00:00:00:00:aa") -> dict:
        return {
            "event_type": "alert",
            "timestamp": f"2026-12-03T00:00:{second:02d}Z",
            "source": "wyrm-ids", "host": "sensor",
            "data": {
                "alert": {"category": "wireless-ids",
                          "signature": "WYRM DEAUTH"},
                "wifi": {"bssid": bssid,
                         "src_mac": f"02:00:00:00:00:{second:02x}"},
            },
        }

    def ts(second: int) -> float:
        return datetime.datetime(
            2026, 12, 3, 0, 0, second,
            tzinfo=datetime.timezone.utc).timestamp()

    for second in range(19):
        assert c.evaluate(event(second), now=ts(second)) == []
    alerts = c.evaluate(event(19), now=ts(19))
    assert len(alerts) == 1
    assert alerts[0]["data"]["ocelli"]["threshold"]["group"] == (
        "02:00:00:00:00:aa")
    # A different BSSID has an independent bucket.
    for second in range(5):
        assert c.evaluate(event(second, "02:00:00:00:00:bb"),
                          now=ts(second)) == []


def test_source_health_is_per_sensor_id(tmp_path):
    s = Storage(tmp_path / "e.db")
    now = "2026-12-03T12:00:00Z"
    s.insert({"event_type": "health", "source": "wyrm-health",
              "host": "sensor-1", "sensor_id": "sensor-wifi",
              "timestamp": now, "data": {"status": "ok"}})
    s.insert({"event_type": "health", "source": "wyrm-health",
              "host": "sensor-1", "sensor_id": "sensor-span",
              "timestamp": now, "data": {"status": "ok"}})
    rows = s.source_health(tenant=None)
    assert {r["sensor_id"] for r in rows} == {"sensor-wifi", "sensor-span"}
    s.close()
