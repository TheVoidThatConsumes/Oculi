"""Entity risk scoring and decay."""
from __future__ import annotations

from oculi.risk import RiskEngine


def _alert(severity: int = 1, confidence: int = 90,
           src: str = "203.0.113.5", user: str = "root") -> dict:
    return {
        "event_type": "alert",
        "timestamp": "2026-12-04T00:00:00Z",
        "host": "host-1",
        "data": {
            "src_ip": src,
            "user": user,
            "alert": {
                "signature": "test", "category": "credential-access",
                "severity": severity,
                "metadata": {"confidence": [confidence],
                             "mitre_technique_id": ["T1110"]},
            },
        },
    }


def test_risk_scores_entities_and_techniques():
    engine = RiskEngine()
    engine.observe(_alert(), now=1000.0)
    top = engine.top(10, now=1000.0)
    ip = next(r for r in top if r["kind"] == "ip")
    assert ip["entity"] == "203.0.113.5"
    assert ip["score"] == 90.0
    assert ip["alerts"] == 1
    assert ip["techniques"] == ["T1110"]
    assert {r["kind"] for r in top} == {"ip", "user", "host"}
    assert engine.snapshot()["scope"] == "process"


def test_critical_scores_higher_than_low_and_decays():
    engine = RiskEngine()
    engine.observe(_alert(severity=1, confidence=100), now=1000.0)
    high = engine.top(1, now=1000.0)[0]["score"]
    engine2 = RiskEngine()
    engine2.observe(_alert(severity=4, confidence=100), now=1000.0)
    low = engine2.top(1, now=1000.0)[0]["score"]
    assert high > low
    # One half-life later the score is approximately half.
    later = engine.top(1, now=1000.0 + RiskEngine.HALF_LIFE_SECONDS)[0]["score"]
    assert 40 <= later <= 50


def test_multiple_entities_are_scored_independently():
    engine = RiskEngine()
    engine.observe(_alert(src="203.0.113.5", user="alice"), now=1000.0)
    engine.observe(_alert(src="203.0.113.6", user="bob"), now=1001.0)
    rows = engine.top(10, now=1001.0)
    assert {(r["kind"], r["entity"]) for r in rows} == {
        ("ip", "203.0.113.5"), ("ip", "203.0.113.6"),
        ("user", "alice"), ("user", "bob"), ("host", "host-1"),
    }


def test_non_alert_events_are_ignored():
    engine = RiskEngine()
    engine.observe({"event_type": "dns", "data": {"src_ip": "203.0.113.5"}},
                   now=1000.0)
    assert engine.top(10, now=1000.0) == []
    assert engine.total_alerts == 0


def test_risk_state_is_durable(tmp_path):
    path = tmp_path / "risk.json"
    first = RiskEngine(path=path)
    first.observe(_alert(), now=1000.0)
    # Force the debounce flush immediately.
    first._save_locked()
    assert path.exists()
    reopened = RiskEngine(path=path)
    rows = reopened.top(10, now=1000.0)
    ip = next(r for r in rows if r["kind"] == "ip")
    assert ip["entity"] == "203.0.113.5"
    assert ip["alerts"] == 1
    assert ip["techniques"] == ["T1110"]


def test_score_for_finds_the_entity(tmp_path):
    from oculi.risk import RiskEngine

    engine = RiskEngine(tmp_path / "risk.json")
    engine.observe({"event_type": "alert", "timestamp": "2026-12-20T10:00:00Z",
                    "data": {"src_ip": "192.168.1.240",
                             "alert": {"severity_label": "HIGH"}}})
    entry = engine.score_for("192.168.1.240")
    assert entry and entry["entity"] == "192.168.1.240"
    assert entry["score"] > 0
    assert engine.score_for("10.0.0.1") is None
    assert engine.score_for() is None


def test_tenants_do_not_share_risk(tmp_path):
    from oculi.risk import RiskEngine

    path = tmp_path / "risk.json"
    e = RiskEngine(path)
    for tenant, entity in (("a", "10.0.0.1"), ("b", "10.0.0.2")):
        e.observe({"event_type": "alert", "tenant": tenant,
                   "data": {"src_ip": entity,
                            "alert": {"severity_label": "HIGH"}}})
    assert [x["entity"] for x in e.top(tenant="a")] == ["10.0.0.1"]
    assert [x["entity"] for x in e.top(tenant="b")] == ["10.0.0.2"]
    assert e.score_for("10.0.0.2", tenant="a") is None
    assert e.score_for("10.0.0.2", tenant="b") is not None
    e._save_locked()
    reloaded = RiskEngine(path)
    assert [x["entity"] for x in reloaded.top(tenant="a")] == ["10.0.0.1"]
