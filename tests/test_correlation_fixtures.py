"""Correlation fixture evaluator tests."""
from __future__ import annotations

from ocelli.content import _correlation_fixture_satisfied


def _rule() -> dict:
    return {
        "name": "rule_a",
        "detection": {
            "selection": {"event_type": "alert"},
            "condition": "selection",
        },
    }


def _event(host: str) -> dict:
    return {
        "event_type": "alert",
        "timestamp": "2026-12-10T00:00:00Z",
        "source": "drill",
        "host": host,
        "entities": {"bssid": "aa:bb:cc:dd:ee:ff", "peer": "peer-1"},
        "data": {"alert": {"signature": "drill"}},
    }


def test_event_count_fixture_requires_threshold():
    corr = {
        "type": "event_count",
        "rules": ["rule_a"],
        "group-by": ["entities.bssid"],
        "timespan": "10m",
        "condition": {"gte": 2},
    }
    rules = {"rule_a": _rule()}
    assert _correlation_fixture_satisfied(
        [_event("host-a"), _event("host-a")], rules, corr) is True
    assert _correlation_fixture_satisfied(
        [_event("host-a")], rules, corr) is False


def test_value_count_fixture_counts_distinct_field_values():
    corr = {
        "type": "value_count",
        "rules": ["rule_a"],
        "group-by": ["entities.peer"],
        "timespan": "15m",
        "condition": {"field": "host", "gte": 2},
    }
    rules = {"rule_a": _rule()}
    assert _correlation_fixture_satisfied(
        [_event("host-a"), _event("host-b")], rules, corr) is True
    assert _correlation_fixture_satisfied(
        [_event("host-a"), _event("host-a")], rules, corr) is False
