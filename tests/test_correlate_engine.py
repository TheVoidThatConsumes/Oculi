"""Correlation engine: tenant isolation, timestamp trust, and state bounds."""
from __future__ import annotations

import pytest

from oculi.correlate import MAX_SKEW, Correlator, _event_time


def test_correlation_state_is_tenant_scoped():
    rule = {
        "id": "TH", "type": "threshold",
        "match": {"event_type": "flow"},
        "threshold": {"count": 2, "window_seconds": 300,
                      "group_by": "data.src_ip"},
    }
    c = Correlator([rule])
    now = 1_700_000_000.0

    def ev(tenant: str, ip: str) -> dict:
        return {"event_type": "flow", "tenant": tenant,
                "data": {"src_ip": ip}}

    # Tenant A sends one event with a shared src_ip.
    assert c.evaluate(ev("a", "10.0.0.1"), now=now) == []
    # Tenant B's FIRST event with the same src_ip must not fire: under an
    # un-scoped group key it would combine with A's event and fire prematurely.
    assert c.evaluate(ev("b", "10.0.0.1"), now=now + 1) == []
    # Tenant A reaches its own count threshold and fires.
    out = c.evaluate(ev("a", "10.0.0.1"), now=now + 2)
    assert len(out) == 1


def test_event_time_clamps_out_of_range_timestamps():
    now = 1_700_000_000.0
    # Far-future and far-past timestamps are replaced with arrival time.
    assert _event_time({"timestamp": "3000-01-01T00:00:00Z"}, now) == now
    assert _event_time({"timestamp": "1900-01-01T00:00:00Z"}, now) == now
    # A timestamp within the skew window is preserved.
    near = "2023-11-14T22:00:00+00:00"
    parsed = _event_time({"timestamp": near}, now)
    assert parsed != now
    assert abs(parsed - now) <= MAX_SKEW
    # Missing/malformed timestamps fall back to arrival time.
    assert _event_time({"timestamp": None}, now) == now
    assert _event_time({"timestamp": "not-a-date"}, now) == now


def test_throttle_state_stays_bounded():
    old = Correlator.MAX_STATE_GROUPS
    Correlator.MAX_STATE_GROUPS = 3
    try:
        c = Correlator([{
            "id": "M", "match": {"event_type": "x"}, "throttle_seconds": 60,
        }])
        now = 1_700_000_000.0
        for i in range(12):
            c.evaluate({"event_type": "x", "tenant": "t", "host": f"h{i}"},
                       now=now + i)
        # _last_fire is evicted once it hits the cap: it never exceeds the
        # bound, so high-cardinality groups cannot grow it without limit.
        assert len(c._last_fire) <= Correlator.MAX_STATE_GROUPS
    finally:
        Correlator.MAX_STATE_GROUPS = old
