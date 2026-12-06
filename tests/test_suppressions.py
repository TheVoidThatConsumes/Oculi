"""Scoped, durable detection suppressions."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from ocelli import suppressions


def _alert(rule="SIGMA-TEST", src="203.0.113.5", host="h") -> dict:
    return {
        "event_type": "alert", "host": host,
        "data": {"src_ip": src, "sigma": {"rule": rule},
                 "alert": {"signature": rule}},
    }


def test_suppression_round_trip_and_match(tmp_path: Path):
    path = tmp_path / "suppressions.json"
    entry = suppressions.add({
        "rule_id": "SIGMA-TEST", "field": "data.src_ip", "op": "cidr",
        "value": "203.0.113.0/24", "reason": "authorized scanner",
    }, actor="admin", path=path)
    assert suppressions.match(_alert(), path=path)["id"] == entry["id"]
    assert suppressions.match(_alert(rule="OTHER"), path=path) is None
    assert suppressions.match(_alert(src="198.51.100.4"), path=path) is None
    assert len(suppressions.list_all(path=path)) == 1
    assert suppressions.remove(entry["id"], path=path) is True
    assert suppressions.remove("missing", path=path) is False


def test_expired_suppression_is_ignored(tmp_path: Path):
    path = tmp_path / "suppressions.json"
    suppressions.add({
        "rule_id": "SIGMA-TEST", "field": "host", "op": "equals",
        "value": "h", "expires": time.time() - 1,
    }, path=path)
    assert suppressions.list_all(path=path) == []
    assert suppressions.match(_alert(), path=path) is None


@pytest.mark.parametrize("payload", [
    {"rule_id": "R", "field": "bad field", "op": "equals", "value": "x"},
    {"rule_id": "R", "field": "host", "op": "magic", "value": "x"},
    {"rule_id": "R", "field": "host", "op": "cidr", "value": "not-a-cidr"},
    {"rule_id": "R", "field": "host", "op": "regex", "value": "("},
    {"rule_id": "", "field": "host", "op": "equals", "value": "x"},
])
def test_invalid_suppression_rejected(tmp_path: Path, payload):
    with pytest.raises(ValueError):
        suppressions.add(payload, path=tmp_path / "s.json")
