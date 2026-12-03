"""Wireless/VPN Sigma pack tests."""
from __future__ import annotations

import datetime
from pathlib import Path

from ocelli import sigma


def _rules() -> dict[str, dict]:
    rules = sigma.load_rules(Path(__file__).resolve().parents[1]
                             / "ocelli/rules/sigma")
    return {r["id"]: r for r in rules}


def _event(second: int = 0, source: str = "wyrm-ids", **data) -> dict:
    return {
        "event_type": "alert",
        "timestamp": f"2026-12-03T00:00:{second:02d}Z",
        "source": source,
        "host": "sensor",
        "data": data,
    }


def test_wireless_rogue_ap_and_unprotected_deauth():
    rules = _rules()
    rogue = rules["SIGMA-WIFI-ROGUE-AP"]
    assert sigma.evaluate(rogue, _event(alert={
        "category": "wireless-ids", "signature": "WYRM ROGUE_AP"}))
    assert not sigma.evaluate(rogue, _event(alert={
        "category": "wireless-ids", "signature": "WYRM DEAUTH"}))

    deauth = rules["SIGMA-WIFI-DEAUTH-UNPROTECTED"]
    assert sigma.evaluate(deauth, _event(alert={
        "category": "wireless-ids",
        "signature": "WYRM DEAUTH_UNPROTECTED"}))


def test_rf_jamming_requires_wyrm_rf_source():
    rule = _rules()["SIGMA-WYRM-RF-JAMMING"]
    assert sigma.evaluate(rule, _event(source="wyrm-rf", rf={
        "event": "jamming_suspected"}))
    assert not sigma.evaluate(rule, _event(source="wyrm-ids", rf={
        "event": "jamming_suspected"}))


def test_honeypot_auth_window_groups_by_peer():
    rule = _rules()["SIGMA-HONEYPOT-AUTH-WINDOW"]
    engine = sigma.AggregationEngine()

    def event(peer: str, second: int) -> dict:
        return _event(second, source="wyrm-honeypot", alert={
            "category": "honeypot", "signature": "WYRM HONEYPOT AUTH_ATTEMPT",
            "severity": 4}, honeypot={
            "outcome": "auth_attempt", "peer_ip": peer})

    now = datetime.datetime(2026, 12, 3, 0, 0, 0,
                            tzinfo=datetime.timezone.utc).timestamp()
    assert not engine.matches(rule, event("192.0.2.1", 0), now=now)
    assert not engine.matches(rule, event("192.0.2.1", 1), now=now + 1)
    assert not engine.matches(rule, event("192.0.2.1", 2), now=now + 2)
    assert engine.matches(rule, event("192.0.2.1", 3), now=now + 3)
    alert = sigma.to_alert(rule, event("192.0.2.1", 3))
    assert alert["data"]["alert"]["category"] == "credential-access"
    assert alert["data"]["alert"]["severity"] == 3
