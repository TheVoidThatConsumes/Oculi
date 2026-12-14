"""Regression tests for the security/hardening pass.

These cover the concrete P0s from the audit: SQL injection via aggregation
fields, fail-open auth, secret file permissions, Zeek's collector crash,
dedupe of retried events, and permanent-vs-transient agent send failures.
"""
from __future__ import annotations

import base64
import json
import stat
import time
from pathlib import Path
from urllib.error import HTTPError

import pytest

from ocelli import agent, collectors, config, init
from ocelli.auth import Auth, TokenBucketLimiter
from ocelli.contracts import validate_event_contract, validate_producer_identity
from ocelli.schema import ValidationError
from ocelli.storage import MAX_ATTACHMENT_BYTES, Storage


def _event(**overrides):
    event = {
        "event_type": "flow",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "test",
        "host": "h",
        "data": {"src_ip": "1.2.3.4"},
    }
    event.update(overrides)
    return event


# ---- SQL injection in search aggregations ----

def test_search_rejects_injection_in_terms_field(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.insert(_event())
    with pytest.raises(ValueError):
        s.search(aggs=[{
            "name": "leak",
            "type": "terms",
            "field": "src_ip') AS k, (SELECT length(group_concat(name)) FROM saved_objects) AS n FROM events --",
        }])


def test_search_rejects_injection_in_histogram_split(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.insert(_event())
    with pytest.raises(ValueError):
        s.search(aggs=[{
            "name": "leak",
            "type": "date_histogram",
            "field": "ts",
            "split": "x') AS k, (SELECT 1) AS n FROM events --",
        }])


def test_search_accepts_valid_aggregation_and_caps(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.insert(_event())
    out = s.search(aggs=[{"name": "types", "type": "terms", "field": "event_type"}])
    assert out["aggregations"]["types"]["buckets"][0]["key"] == "flow"
    for kwargs in ({"size": -1}, {"offset": -1}, {"interval": 0},
                   {"aggs": {"not": "a list"}}):
        with pytest.raises(ValueError):
            s.search(**kwargs)


# ---- idempotency / retry dedupe ----

def test_storage_dedupes_stable_event_id(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    ev = _event(id="same-id")
    assert s.insert(ev) > 0
    assert s.insert(ev) == 0
    assert s.counts() == {"flow": 1}


def test_storage_insert_many_is_atomic_and_dedupes(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    events = [_event(id="a"), _event(id="b"), _event(id="a")]
    ids = s.insert_many(events)
    assert ids[0] > 0 and ids[1] > 0 and ids[2] == 0
    assert s.counts() == {"flow": 2}
    assert s.insert_many([]) == []


def test_audit_log_records_actor_and_detail(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.audit("analyst", "alert_state", target="42", detail={"status": "ack"})
    row = s.list_audit()[0]
    assert row["actor"] == "analyst"
    assert row["action"] == "alert_state"
    assert row["target"] == "42"
    assert '"status": "ack"' in row["detail"]


def test_wyrm_contract_accepts_legacy_and_new_ids_source():
    base = {
        "event_type": "alert",
        "timestamp": "2026-12-01T00:00:00Z",
        "host": "sensor",
        "id": "wyrm-1",
        "data": {
            "alert": {"signature": "WYRM DEAUTH_FLOOD", "category": "wireless-ids", "severity": 2},
            "wifi": {"src_mac": "aa:aa:aa:aa:aa:aa"},
        },
    }
    for source in ("wyrm", "wyrm-ids"):
        validate_event_contract({**base, "source": source})


def test_wyrm_nids_nsm_contract_accepts_all_event_types():
    for source in ("wyrm-nids", "wyrm-nsm"):
        for event_type in ("alert", "flow", "dns", "tls", "http"):
            data = {
                "nids": {
                    "engine": "suricata" if source == "wyrm-nids" else "zeek",
                    "eve_event_type": event_type,
                },
            }
            if event_type == "alert":
                data["alert"] = {
                    "signature": "NIDS TEST",
                    "category": "network-threat",
                    "severity": 2,
                }
            else:
                data["flow"] = {"src_ip": "192.0.2.1"}
            validate_event_contract({
                "event_type": event_type,
                "timestamp": "2026-12-01T00:00:00Z",
                "source": source,
                "host": "sensor",
                "id": f"{source}-{event_type}",
                "data": data,
            })


def test_wyrm_nids_contract_rejects_mismatched_or_missing_shape():
    base = {
        "event_type": "flow",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-nids",
        "host": "sensor",
        "id": "nids-1",
        "data": {
            "nids": {"engine": "suricata", "eve_event_type": "flow"},
            "flow": {"src_ip": "192.0.2.1"},
        },
    }
    validate_event_contract(base)
    bad = {**base, "event_type": "unknown"}
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(base))
    bad["data"]["nids"]["eve_event_type"] = "dns"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(base))
    bad["data"].pop("nids")
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(base))
    bad["data"].pop("flow")
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    alert = {
        **base,
        "event_type": "alert",
        "data": {
            "nids": {"engine": "suricata", "eve_event_type": "alert"},
            "alert": {"signature": "x", "category": "network-threat",
                      "severity": 2},
        },
    }
    validate_event_contract(alert)
    bad = json.loads(json.dumps(alert))
    bad["data"]["alert"]["severity"] = 9
    with pytest.raises(ValidationError):
        validate_event_contract(bad)


def test_wyrm_contract_requires_id_and_shape():
    base = {
        "event_type": "alert",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-ids",
        "host": "sensor",
        "id": "wyrm-1",
        "data": {"alert": {"signature": "x", "category": "wireless-ids", "severity": 2}},
    }
    bad = {**base, "id": ""}
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = {**base, "data": {"wifi": {}}}
    with pytest.raises(ValidationError):
        validate_event_contract(bad)


def test_totp_vectors_and_recovery_matching():
    from ocelli import mfa

    secret = base64.b32encode(b"12345678901234567890").decode()
    assert mfa.code_at(secret, 59) == "287082"
    assert mfa.verify(secret, "287082", at=59) == 1
    assert mfa.verify(secret, "287082", at=90) is None
    assert mfa.verify("", "287082", at=59) is None
    uri = mfa.provisioning_uri("alice", secret)
    assert uri.startswith("otpauth://totp/Ocelli%3Aalice?") and secret in uri
    codes = mfa.new_recovery_codes(3)
    hashes = [mfa.hash_recovery(c) for c in codes]
    assert mfa.match_recovery(hashes, codes[1]) == 1
    assert mfa.match_recovery(hashes, "AAAAA-AAAAA") is None


def test_mfa_login_requires_otp_and_blocks_replay(tmp_path: Path):
    from ocelli import mfa
    from ocelli.auth import Auth

    users = tmp_path / "users.json"
    a = Auth(users)
    a.add_user("alice", "pw", role="admin")
    secret, uri, codes = a.enable_mfa("alice")
    assert uri.startswith("otpauth://totp/")
    assert a.authenticate_ex("alice", "pw") == ("mfa_required", None)
    assert a.authenticate_ex("alice", "wrong")[0] == "invalid_credentials"
    assert a.authenticate_ex("alice", "pw", "000000")[0] == "invalid_otp"

    code = mfa.code_at(secret)
    status, token = a.authenticate_ex("alice", "pw", code)
    assert status == "ok" and token
    # A still-valid code cannot be replayed.
    assert a.authenticate_ex("alice", "pw", code)[0] == "invalid_otp"

    # Recovery codes are one-time and never stored in plaintext.
    assert a.authenticate_ex("alice", "pw", codes[0])[0] == "ok"
    assert a.authenticate_ex("alice", "pw", codes[0])[0] == "invalid_otp"
    # Updating the MFA step rewrites users.json but must not log out the
    # session created by that same successful login.
    assert a.session(token)["username"] == "alice"
    stored = users.read_text()
    assert codes[0] not in stored
    assert "sha256:" in stored
    assert a.mfa_status("alice")["enabled"] is True
    assert a.list_users()[0]["mfa"] is True

    a.disable_mfa("alice")
    assert a.authenticate_ex("alice", "pw")[0] == "ok"


def test_sigma_timeframe_sum_avg_min_max():
    from ocelli import sigma

    def rule(condition):
        return {
            "id": "SIGMA-AGG-" + condition,
            "detection": {
                "selection": {"event_type": "metric"},
                "timeframe": "60s",
                "condition": condition,
            },
        }

    def ev(second, **data):
        return {
            "event_type": "metric",
            "timestamp": f"2026-12-01T00:00:{second:02d}Z",
            "source": "test", "host": "h", "data": data,
        }

    total = sigma.AggregationEngine()
    r = rule("selection | sum(data.bytes) by data.src_ip > 100")
    assert total.matches(r, ev(0, bytes=40, src_ip="a")) is False
    assert total.matches(r, ev(1, bytes=40, src_ip="a")) is False
    assert total.matches(r, ev(2, bytes=40, src_ip="a")) is True
    assert total.matches(r, ev(3, bytes="bad", src_ip="b")) is False

    avg = sigma.AggregationEngine()
    r = rule("selection | avg(data.duration) > 12")
    assert avg.matches(r, ev(0, duration=10)) is False
    assert avg.matches(r, ev(1, duration=20)) is True

    maximum = sigma.AggregationEngine()
    r = rule("selection | max(data.score) >= 90")
    assert maximum.matches(r, ev(0, score=50)) is False
    assert maximum.matches(r, ev(1, score=95)) is True

    minimum = sigma.AggregationEngine()
    r = rule("selection | min(data.score) < 5")
    assert minimum.matches(r, ev(0, score=10)) is False
    assert minimum.matches(r, ev(1, score=3)) is True


def test_bundled_sigma_content_matches_common_events():
    from ocelli import sigma

    rules = sigma.load_rules(Path(sigma.__file__).parent / "rules" / "sigma")
    by_id = {r.get("id"): r for r in rules}
    for rule_id in ("SIGMA-SSH-BRUTE-WINDOW", "SIGMA-SSH-ROOT-LOGIN",
                    "SIGMA-AUDIT-USER-ADD", "SIGMA-HTTP-SENSITIVE-PROBE",
                    "SIGMA-YARA-MATCH", "SIGMA-TLS-NO-SNI",
                    "SIGMA-FIM-SENSITIVE-CHANGE", "SIGMA-HTTP-SQLI-PROBE",
                    "SIGMA-DNS-LONG-QUERY", "SIGMA-VPN-AUTH-FAILURE-WINDOW",
                    "SIGMA-HONEYPOT-CONTACT"):
        assert rule_id in by_id

    def ev(event_type, data, second=0):
        return {
            "event_type": event_type,
            "timestamp": f"2026-12-01T00:00:{second:02d}Z",
            "source": "test", "host": "h", "data": data,
        }

    assert sigma.evaluate(by_id["SIGMA-SSH-ROOT-LOGIN"],
                          ev("syslog", {"message": "Accepted publickey for root from 1.2.3.4"}))
    assert not sigma.evaluate(by_id["SIGMA-SSH-ROOT-LOGIN"],
                              ev("syslog", {"message": "Accepted publickey for alice"}))
    assert sigma.evaluate(by_id["SIGMA-AUDIT-USER-ADD"],
                          ev("auditd", {"type": "ADD_USER", "message": "..."}))
    assert sigma.evaluate(by_id["SIGMA-HTTP-SENSITIVE-PROBE"],
                          ev("http", {"http": {"url": "/.env"}}))
    assert not sigma.evaluate(by_id["SIGMA-HTTP-SENSITIVE-PROBE"],
                              ev("http", {"http": {"url": "/index.html"}}))
    assert sigma.evaluate(by_id["SIGMA-YARA-MATCH"],
                          ev("malware", {"path": "/tmp/x", "rules": ["test"]}))
    assert sigma.evaluate(by_id["SIGMA-TLS-NO-SNI"],
                          ev("tls", {"tls": {"ja4": "other"}}))
    assert not sigma.evaluate(by_id["SIGMA-TLS-NO-SNI"],
                              ev("tls", {"tls": {"sni": "example.com"}}))
    assert not sigma.evaluate(
        by_id["SIGMA-TLS-NO-SNI"],
        ev("tls", {"tls": {"ja4": "t13i090900_f91f431d341e_d4929ced8316"}}))

    assert sigma.evaluate(by_id["SIGMA-FIM-SENSITIVE-CHANGE"],
                          ev("fim", {"file": {"path": "/etc/passwd"},
                                     "change": "modified"}))
    assert not sigma.evaluate(by_id["SIGMA-FIM-SENSITIVE-CHANGE"],
                              ev("fim", {"file": {"path": "/var/log/app"},
                                         "change": "modified"}))
    assert sigma.evaluate(by_id["SIGMA-HTTP-SQLI-PROBE"],
                          ev("http", {"http": {"url": "/x?id=1%27%20or%201=1"}}))
    assert not sigma.evaluate(by_id["SIGMA-HTTP-SQLI-PROBE"],
                              ev("http", {"http": {"url": "/index.html"}}))
    assert sigma.evaluate(by_id["SIGMA-DNS-LONG-QUERY"],
                          ev("dns", {"dns": {"query": "a" * 81}}))
    assert not sigma.evaluate(by_id["SIGMA-DNS-LONG-QUERY"],
                              ev("dns", {"dns": {"query": "example.com"}}))
    assert sigma.evaluate(by_id["SIGMA-HONEYPOT-CONTACT"],
                          ev("alert", {"honeypot": {"port": 22}}))

    vpn = sigma.AggregationEngine()
    vpn_rule = by_id["SIGMA-VPN-AUTH-FAILURE-WINDOW"]
    for second in range(3):
        assert vpn.matches(vpn_rule, ev(
            "alert", {"vpn": {"event": "auth_failure",
                              "remote_gateway": "203.0.113.5"}}, second)) is False
    assert vpn.matches(vpn_rule, ev(
        "alert", {"vpn": {"event": "auth_failure",
                          "remote_gateway": "203.0.113.5"}}, 4)) is True

    engine = sigma.AggregationEngine()
    window = by_id["SIGMA-SSH-BRUTE-WINDOW"]
    for second in range(5):
        assert engine.matches(window, ev(
            "syslog", {"message": "Failed password", "src_ip": "1.2.3.4"},
            second)) is False
    assert engine.matches(window, ev(
        "syslog", {"message": "Failed password", "src_ip": "1.2.3.4"}, 5)) is True
    assert engine.matches(window, ev(
        "syslog", {"message": "Failed password", "src_ip": "5.6.7.8"}, 6)) is False


def test_disabled_user_loses_login_sessions_and_tokens(tmp_path: Path):
    from ocelli.auth import Auth

    a = Auth(tmp_path / "users.json")
    a.add_user("alice", "pw", role="analyst")
    token = a.issue_token("alice")
    session = a.authenticate("alice", "pw")
    assert session and a.session(token) and a.session(session)
    a.set_disabled("alice")
    assert a.authenticate("alice", "pw") is None
    assert a.session(token) is None and a.session(session) is None
    assert a.list_users()[0]["disabled"] is True
    a.set_disabled("alice", False)
    assert a.authenticate("alice", "pw")
    # Disabling revokes persistent tokens permanently; re-enabling does not
    # restore a credential that may have been stolen.
    assert a.session(token) is None


def test_sigma_timeframe_count_aggregation():
    from ocelli import sigma

    rule = {
        "id": "SIGMA-COUNT-TEST",
        "detection": {
            "selection": {
                "event_type": "syslog",
                "message|contains": "Failed password",
            },
            "timeframe": "60s",
            "condition": "selection | count() > 2",
        },
    }
    engine = sigma.AggregationEngine()
    from datetime import datetime, timedelta, timezone
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)

    def ev(second):
        ts = (base + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "event_type": "syslog",
            "timestamp": ts,
            "source": "rsyslog", "host": "h",
            "data": {"message": "Failed password for root"},
        }

    assert engine.matches(rule, ev(0)) is False
    assert engine.matches(rule, ev(10)) is False
    assert engine.matches(rule, ev(20)) is True
    # Already fired in this window.
    assert engine.matches(rule, ev(30)) is False
    assert engine.matches(rule, ev(120)) is False
    assert engine.matches(rule, ev(130)) is False
    assert engine.matches(rule, ev(140)) is True

    grouped = {
        **rule,
        "detection": {
            **rule["detection"],
            "condition": "selection | count() by data.src_ip > 1",
        },
    }
    engine2 = sigma.AggregationEngine()

    def ge(src, second):
        return {**ev(second), "data": {"message": "Failed password", "src_ip": src}}

    assert engine2.matches(grouped, ge("a", 0)) is False
    assert engine2.matches(grouped, ge("b", 1)) is False
    assert engine2.matches(grouped, ge("a", 2)) is True


def test_sigma_exists_and_numeric_modifiers():
    from ocelli import sigma

    without_sni = {
        "event_type": "tls", "timestamp": "2026-12-01T00:00:00Z",
        "source": "suricata", "host": "h", "data": {"tls": {"version": "TLS 1.3"}},
    }
    with_sni = {
        **without_sni,
        "data": {"tls": {"version": "TLS 1.3", "sni": "example.com"}},
    }
    rule = {
        "detection": {
            "selection": {"data.tls.sni|exists": False},
            "condition": "selection",
        }
    }
    assert sigma.evaluate(rule, without_sni) is True
    assert sigma.evaluate(rule, with_sni) is False

    large = {**without_sni, "data": {"bytes": 5000}}
    num = {"detection": {
        "selection": {"data.bytes|gte": 1024}, "condition": "selection"}}
    assert sigma.evaluate(num, large) is True
    assert sigma.evaluate(num, {**large, "data": {"bytes": 10}}) is False


def test_sigma_loads_nested_rule_directories(tmp_path: Path):
    from ocelli import sigma

    nested = tmp_path / "windows" / "process"
    nested.mkdir(parents=True)
    (nested / "rule.yml").write_text(
        "title: nested\n"
        "id: NESTED-1\n"
        "detection:\n"
        "  selection:\n"
        "    event_type: syslog\n"
        "  condition: selection\n"
    )
    rules = sigma.load_rules(tmp_path)
    assert [r["id"] for r in rules] == ["NESTED-1"]


def test_sigma_loads_multi_document_yaml(tmp_path: Path):
    from ocelli import sigma

    (tmp_path / "multi.yml").write_text(
        "title: first\n"
        "id: MULTI-1\n"
        "detection:\n"
        "  selection:\n"
        "    event_type: alert\n"
        "  condition: selection\n"
        "---\n"
        "title: second\n"
        "id: MULTI-2\n"
        "detection:\n"
        "  selection:\n"
        "    event_type: flow\n"
        "  condition: selection\n"
    )
    # A pack file is a stream, not a single YAML document. Loading only the
    # first document would silently drop every later rule in the pack.
    assert [rule["id"] for rule in sigma.load_rules(tmp_path / "multi.yml")] == [
        "MULTI-1", "MULTI-2"]


def test_bundled_sigma_pack_loads_and_matches():
    from pathlib import Path
    from ocelli import sigma

    rules = sigma.load_rules(
        Path(__file__).resolve().parents[1] / "ocelli" / "rules" / "sigma"
    )
    by_id = {r.get("id"): r for r in rules}
    assert "SIGMA-SUDO-FAIL" in by_id
    assert "SIGMA-SSH-INVALID-USER" in by_id
    ev = {
        "event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z",
        "source": "rsyslog", "host": "h",
        "data": {"program": "sudo", "message": "authentication failure"},
    }
    assert sigma.evaluate(by_id["SIGMA-SUDO-FAIL"], ev) is True
    ev["data"] = {"message": "Invalid user admin"}
    assert sigma.evaluate(by_id["SIGMA-SSH-INVALID-USER"], ev) is True


def test_bundled_correlation_pack_loads():
    from pathlib import Path
    from ocelli.correlate import Correlator

    rules = Correlator._load_rules_dir(
        Path(__file__).resolve().parents[1] / "ocelli" / "rules" / "correlate"
    )
    assert any(r.get("id") == "OCELLI-SSH-BRUTE-001" for r in rules)
    assert any(r.get("id") == "OCELLI-HONEYPOT-AUTH-001" for r in rules)
    assert all(r.get("type") in ("match", "threshold", "sequence") for r in rules)


def test_bundled_honeypot_rule_fires_on_repeated_attempts():
    from pathlib import Path
    from ocelli.correlate import Correlator

    rules = Correlator._load_rules_dir(
        Path(__file__).resolve().parents[1] / "ocelli" / "rules" / "correlate"
    )
    rule = next(r for r in rules if r["id"] == "OCELLI-HONEYPOT-AUTH-001")
    c = Correlator([rule])

    def event(i):
        return {
            "event_type": "alert",
            "timestamp": f"2026-12-01T00:00:{i:02d}Z",
            "source": "wyrm-honeypot",
            "host": "gateway",
            "data": {
                "alert": {"signature": "HP AUTH", "category": "honeypot",
                          "severity": 4},
                "honeypot": {"outcome": "auth_attempt", "peer_ip": "203.0.113.5"},
            },
        }

    for i in range(4):
        assert c.evaluate(event(i), now=1000 + i) == []
    alerts = c.evaluate(event(4), now=1004)
    assert len(alerts) == 1
    assert alerts[0]["data"]["ocelli"]["threshold"]["count"] == 5


def test_sigma_condition_parser():
    from ocelli import sigma

    event = {
        "event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z",
        "source": "rsyslog", "host": "h",
        "data": {"message": "Failed password for root"},
    }
    det = {
        "selection": {"message|contains": "Failed password"},
        "other": {"message|contains": "nothing"},
        "condition": "selection or other",
    }
    assert sigma.evaluate({"detection": det}, event) is True
    assert sigma.evaluate({"detection": {**det, "condition": "(other or selection) and not other"}}, event) is True
    assert sigma.evaluate({"detection": {**det, "condition": "1 of selection*"}}, event) is True
    assert sigma.evaluate({"detection": {**det, "condition": "all of them"}}, event) is False
    assert sigma.evaluate({"detection": {**det, "condition": "selection | count() > 1"}}, event) is False
    # Timeframe/aggregation rules are stateful; never match them per event.
    assert sigma.evaluate({"detection": {
        **det, "condition": "selection", "timeframe": "5m",
    }}, event) is False


def test_vpn_contract():
    ev = {
        "event_type": "alert",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-vpn",
        "host": "gateway",
        "id": "vpn-1",
        "data": {
            "vpn": {"event": "auth_failure"},
            "alert": {"signature": "WYRM VPN AUTH_FAILURE", "category": "vpn", "severity": 2},
        },
    }
    validate_event_contract(ev)
    with pytest.raises(ValidationError):
        validate_event_contract({**ev, "data": {"alert": ev["data"]["alert"]}})


def test_honeypot_contract():
    ev = {
        "event_type": "alert",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-honeypot",
        "host": "gateway",
        "id": "hp-1",
        "data": {
            "alert": {
                "signature": "WYRM HONEYPOT SSH CONNECT",
                "category": "honeypot",
                "severity": 5,
            },
            "honeypot": {
                "listener": "ssh-22",
                "service": "ssh",
                "port": 22,
                "protocol": "tcp",
                "outcome": "connected",
                "peer_ip": "203.0.113.5",
                "peer_port": 51234,
                "connection_id": "c-1",
                "duration_ms": 120,
                "bytes_in": 0,
                "bytes_out": 40,
            },
        },
    }
    validate_event_contract(ev)
    bad = json.loads(json.dumps(ev))
    bad["data"]["honeypot"]["payload"] = "secret"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(ev))
    bad["data"]["honeypot"]["port"] = 70000
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(ev))
    bad["data"]["honeypot"]["outcome"] = "exec"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)


def test_rf_contract():
    ev = {
        "event_type": "alert",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-rf",
        "host": "sensor",
        "id": "rf-1",
        "data": {
            "alert": {
                "signature": "WYRM RF JAMMING_SUSPECTED",
                "category": "rf",
                "severity": 2,
            },
            "rf": {
                "event": "jamming_suspected",
                "interface": "wlan1",
                "channel": 6,
                "band": "2.4",
                "window_seconds": 60,
                "window_start": "2026-12-01T00:00:00Z",
                "frame_count": 42,
                "baseline_frame_count": 310,
                "drop_pct": 86,
                "signal_dbm": -67,
                "noise_dbm": -92,
                "reason": "visibility drop plus noise",
            },
        },
    }
    validate_event_contract(ev)
    bad = json.loads(json.dumps(ev))
    bad["data"]["rf"]["mac"] = "aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(ev))
    bad["data"]["rf"]["event"] = "unknown"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)
    bad = json.loads(json.dumps(ev))
    bad["data"]["alert"]["category"] = "network-threat"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)


def test_health_contract():
    ev = {
        "event_type": "health",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-health",
        "host": "sensor",
        "id": "health-1",
        "data": {"status": "ok"},
    }
    validate_event_contract(ev)
    with pytest.raises(ValidationError):
        validate_event_contract({**ev, "data": {}})


def test_cases_are_time_windowed(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    for ts in ("2026-12-01T12:00:00Z", "2026-12-01T12:02:00Z"):
        s.insert({
            "event_type": "alert", "timestamp": ts, "source": "test", "host": "h",
            "data": {"alert": {"signature": "same", "severity": 2}},
        })
    assert len(s.cases(window_seconds=60)) == 2
    assert len(s.cases(window_seconds=3600)) == 1


def test_source_health_uses_source_specific_thresholds(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    s = Storage(tmp_path / "e.db")
    recent = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    s.insert(_event(event_type="inventory", source="inventory", host="h",
                    timestamp=recent, data={}))
    row = s.source_health(stale_after=60)[0]
    assert row["source"] == "inventory"
    # Daily inventory is allowed to be older than the heartbeat threshold.
    assert row["stale"] is False


def test_alert_summary_reports_true_total_and_sample(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    for i in range(2):
        s.insert(_event(event_type="alert", timestamp=f"2026-12-01T00:0{i}:00Z",
                        data={"alert": {"signature": "x", "severity": 2}}))
    summary = s.alert_summary(limit=1)
    assert summary["total"] == 2
    assert summary["sampled"] == 1
    assert summary["sample_limit"] == 1


def test_source_health_marks_old_sources_stale(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.insert(_event(event_type="health", source="wyrm-health", host="sensor",
                    timestamp="2000-01-01T00:00:00Z", data={}))
    health = s.source_health(stale_after=60)[0]
    assert health["source"] == "wyrm-health"
    assert health["stale"] is True
    assert health["age_seconds"] > 60


# ---- fail-closed auth ----

def test_corrupt_users_file_fails_closed(tmp_path: Path):
    users = tmp_path / "users.json"
    users.write_text("{not json")
    a = Auth(users)
    assert a.load_error
    assert a.enforced
    assert a.startup_error
    assert not a.authorized(None, "read")


def test_existing_empty_users_file_is_enforced(tmp_path: Path):
    users = tmp_path / "users.json"
    users.write_text("[]")
    a = Auth(users)
    assert a.enforced
    assert not a.has_users
    assert a.startup_error


def test_missing_users_file_allows_first_run(tmp_path: Path):
    a = Auth(tmp_path / "missing.json")
    assert not a.enforced
    assert a.startup_error is None


def test_require_auth_without_users_fails_closed(tmp_path: Path):
    a = Auth(tmp_path / "missing.json", require_auth=True)
    assert a.enforced
    assert a.startup_error


def test_cli_user_changes_are_audited_without_secrets(tmp_path: Path):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_user

    users = tmp_path / "users.json"
    base = dict(users_file=str(users), username="admin", password="pw",
                role="admin", revoke_tokens=False, token=None,
                all_tokens=False)
    assert _cmd_user(SimpleNamespace(action="add", **base)) == 0
    assert _cmd_user(SimpleNamespace(action="token", **base)) == 0
    assert _cmd_user(SimpleNamespace(action="revoke-token",
                                     **{**base, "all_tokens": True})) == 0
    assert _cmd_user(SimpleNamespace(action="mfa", **base)) == 0
    assert _cmd_user(SimpleNamespace(
        action="mfa", **{**base, "disable_mfa": True})) == 0
    assert _cmd_user(SimpleNamespace(
        action="add", **{**base, "username": "backup-admin"})) == 0
    assert _cmd_user(SimpleNamespace(action="disable", **base)) == 0
    assert _cmd_user(SimpleNamespace(action="enable", **base)) == 0
    audit = tmp_path / "user-audit.jsonl"
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600
    text = audit.read_text()
    assert "user_add" in text and "user_token_issue" in text
    assert "user_token_revoke" in text
    assert "user_mfa_enable" in text and "user_mfa_disable" in text
    assert "user_disable" in text and "user_enable" in text
    assert "pw" not in text


def test_auth_reloads_users_after_external_password_change(tmp_path: Path):
    users = tmp_path / "users.json"
    a = Auth(users)
    a.add_user("admin", "old-pw", role="admin")
    a.save_users()
    token = a.authenticate("admin", "old-pw")
    assert token and a.session(token)

    b = Auth(users)
    b.set_password("admin", "new-pw")
    b.save_users()

    assert a.authenticate("admin", "old-pw") is None
    assert a.authenticate("admin", "new-pw")
    assert a.session(token) is None


def test_persistent_tokens_can_be_revoked(tmp_path: Path):
    a = Auth(tmp_path / "users.json")
    a.add_user("wyrm", "pw", role="agent")
    one = a.issue_token("wyrm")
    two = a.issue_token("wyrm")
    stored = (tmp_path / "users.json").read_text()
    assert one not in stored and two not in stored
    assert "sha256:" in stored
    assert a.session(one) and a.session(two)
    assert a.revoke_token("wyrm", one) == 1
    assert a.session(one) is None and a.session(two)
    assert a.revoke_token("wyrm") == 1
    assert a.session(two) is None

    three = a.issue_token("wyrm")
    a.set_password("wyrm", "new-pw", revoke_tokens=True)
    assert a.session(three) is None
    assert a.authenticate("wyrm", "new-pw")


def test_oversized_passwords_are_rejected_without_hashing(tmp_path: Path):
    a = Auth(tmp_path / "users.json")
    with pytest.raises(ValueError):
        a.add_user("u", "x" * 2000, role="admin")
    a.add_user("u", "pw", role="admin")
    assert a.authenticate("u", "x" * 2000) is None


def test_legacy_password_hash_is_upgraded_on_login(tmp_path: Path):
    from ocelli.auth import _LEGACY_PBKDF2_ITERS, _PBKDF2_ITERS, hash_password

    users = tmp_path / "users.json"
    digest, salt = hash_password("pw", iterations=_LEGACY_PBKDF2_ITERS)
    users.write_text(json.dumps([{
        "username": "u", "role": "admin", "hash": digest, "salt": salt,
    }]))
    a = Auth(users)
    assert a.authenticate("u", "pw")
    assert a._users["u"]["iterations"] == _PBKDF2_ITERS


def test_token_bucket_rate_limiter():
    limiter = TokenBucketLimiter(per_minute=60, burst=2)
    assert limiter.allow("ip", now=0)[0] is True
    assert limiter.allow("ip", now=0)[0] is True
    allowed, retry = limiter.allow("ip", now=0)
    assert allowed is False and retry >= 1
    assert limiter.allow("ip", now=1.1)[0] is True


def test_session_ttl_expires_and_password_change_revokes(tmp_path: Path):
    users = tmp_path / "users.json"
    a = Auth(users, session_ttl=60)
    a.add_user("admin", "old", role="admin")
    token = a.authenticate("admin", "old")
    assert a.session(token)
    a._sessions[token]["created"] = time.time() - 61
    assert a.session(token) is None

    token = a.authenticate("admin", "old")
    assert a.session(token)
    a.set_password("admin", "new")
    assert a.session(token) is None


def test_saved_users_file_is_private(tmp_path: Path):
    users = tmp_path / "users.json"
    a = Auth(users)
    a.add_user("admin", "pw", role="admin")
    a.save_users()
    assert stat.S_IMODE(users.stat().st_mode) == 0o600


def test_existing_users_file_permissions_are_repaired(tmp_path: Path):
    users = tmp_path / "users.json"
    users.write_text("[]")
    users.chmod(0o644)
    Auth(users)
    assert stat.S_IMODE(users.stat().st_mode) == 0o600


# ---- secret/config permissions ----

def test_config_dump_is_private(tmp_path: Path):
    out = tmp_path / "server.json"
    config.dump(out, {"role": "server"})
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_init_keys_are_private(tmp_path: Path):
    out = tmp_path / "server.json"
    init.init("server", config_dir=tmp_path / "cfg", out=out)
    for name in ("ca.key", "server.key"):
        mode = stat.S_IMODE((tmp_path / "cfg" / name).stat().st_mode)
        assert mode == 0o600, f"{name} mode was {oct(mode)}"
    for name in ("ca.crt", "server.crt"):
        mode = stat.S_IMODE((tmp_path / "cfg" / name).stat().st_mode)
        assert mode == 0o644, f"{name} mode was {oct(mode)}"


# ---- Zeek collector (was a KeyError on first iteration) ----

def test_zeek_parses_existing_log(tmp_path: Path):
    log = tmp_path / "conn.log"
    log.write_text(
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\n"
        "#types\ttime\tstring\taddr\taddr\tport\n"
        "1700000000\tC1\t1.2.3.4\t5.6.7.8\t443\n"
    )
    ev = next(collectors.zeek(tmp_path, "h", start_at_end=False))
    assert ev["event_type"] == "flow"
    assert ev["source"] == "zeek"
    assert ev["timestamp"] == "2023-11-14T22:13:20Z"
    assert ev["data"]["id.orig_h"] == "1.2.3.4"
    assert ev["data"]["src_ip"] == "1.2.3.4"
    assert ev["data"]["dest_ip"] == "5.6.7.8"


def test_suricata_normalizes_dns_http_tls_and_alert():
    dns = collectors.suricata(json.dumps({
        "timestamp": "2026-12-01T00:00:00.000000+0100",
        "flow_id": 42,
        "event_type": "dns",
        "src_ip": "10.0.0.1",
        "dest_ip": "10.0.0.53",
        "proto": 17,
        "dns": {
            "type": "query",
            "query": [{"type": "A", "class": "IN", "name": "example.com"}],
            "answer": [{"type": "A", "name": "example.com", "ttl": 60}],
        },
    }), "h")
    assert dns["timestamp"] == "2026-12-01T00:00:00.000000+01:00"
    assert dns["id"] == "42"
    assert dns["data"]["proto_name"] == "udp"
    assert dns["data"]["query"] == "example.com"
    assert dns["data"]["dns"]["query"] == "example.com"
    assert dns["data"]["dns"]["query_records"][0]["type"] == "A"
    assert dns["data"]["dns"]["answers"] == ["example.com"]
    assert dns["data"]["message"] == "example.com"

    http = collectors.suricata(json.dumps({
        "timestamp": "2026-12-01T00:00:00Z",
        "event_type": "http",
        "src_ip": "10.0.0.1",
        "dest_ip": "10.0.0.2",
        "http": {"http_hostname": "example.com", "http_url": "/a",
                 "http_method": "GET", "http_user_agent": "curl"},
    }), "h")
    assert http["data"]["http"]["hostname"] == "example.com"
    assert http["data"]["http"]["url"] == "/a"
    assert http["data"]["http"]["method"] == "GET"
    assert http["data"]["message"] == "example.com/a"

    tls = collectors.suricata(json.dumps({
        "timestamp": "2026-12-01T00:00:00Z",
        "event_type": "tls",
        "tls": {"sni": "example.com", "version": "TLS 1.3"},
    }), "h")
    assert tls["data"]["tls"]["sni"] == "example.com"
    assert tls["data"]["message"] == "example.com"

    alert = collectors.suricata(json.dumps({
        "timestamp": "2026-12-01T00:00:00Z",
        "event_type": "alert",
        "src_ip": "10.0.0.1",
        "alert": {"signature": "ET SCAN", "severity": 2, "signature_id": 7},
    }), "h")
    assert alert["data"]["message"] == "ET SCAN"
    assert alert["data"]["alert"]["severity"] == 2
    assert alert["id"] == "7"


def test_suricata_rejects_non_object_and_unknown_types():
    assert collectors.suricata("[1, 2]", "h") is None
    assert collectors.suricata('{"event_type": "stats"}', "h") is None


def test_audit_and_firewall_fields_are_common():
    audit = collectors._audit_data(
        'type=SYSCALL msg=audit(1700000000.1:9): pid=42 uid=0 comm="sshd" exe="/usr/sbin/sshd" key="auth"'
    )
    assert audit["type"] == "SYSCALL"
    assert audit["pid"] == "42"
    assert audit["program"] == "sshd"
    assert audit["user"] == "0"
    assert audit["key"] == "auth"

    fw = collectors._firewall_data(
        "Nov 30 12:00:00 host kernel: nft drop IN=eth0 SRC=10.0.0.1 DST=10.0.0.2 "
        "PROTO=TCP SPT=1234 DPT=443"
    )
    assert fw["src_ip"] == "10.0.0.1"
    assert fw["dest_ip"] == "10.0.0.2"
    assert fw["src_port"] == "1234"
    assert fw["dest_port"] == "443"
    assert fw["proto"] == "tcp"


def test_syslog_timestamp_is_not_in_the_future():
    from datetime import datetime, timezone
    ev = collectors.syslog("Jan  1 00:00:00 host sshd[1]: hello", "h")
    ts = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))
    assert ts <= datetime.now(timezone.utc)


def test_zeek_resumes_from_durable_checkpoint(tmp_path: Path):
    log = tmp_path / "conn.log"
    log.write_text(
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\n"
        "#types\ttime\tstring\taddr\taddr\tport\n"
        "1700000000\tC1\t1.2.3.4\t5.6.7.8\t443\n"
        "1700000001\tC2\t1.2.3.5\t5.6.7.9\t80\n"
    )
    state = tmp_path / "zeek-state.json"
    first = collectors.zeek(tmp_path, "h", start_at_end=False, state_file=state)
    assert next(first)["data"]["uid"] == "C1"
    first.close()
    saved = json.loads(state.read_text())
    assert saved[str(log)][1] > 0

    second = collectors.zeek(tmp_path, "h", start_at_end=True, state_file=state)
    assert next(second)["data"]["uid"] == "C2"
    second.close()


def test_sca_accepts_json_octal_forms(tmp_path: Path):
    p = tmp_path / "f"
    p.write_text("x")
    p.chmod(0o600)
    assert collectors.sca([{"path": str(p), "mode": 600}], "h") == []
    assert collectors.sca([{"path": str(p), "mode": "0600"}], "h") == []
    assert collectors.sca([{"path": str(p), "mode": 0o600}], "h") == []
    assert collectors.sca([{"path": str(p), "mode": 0o644}], "h")[0]["data"]["issue"] == "bad-mode"


def test_syslog_extracts_program_pid_and_source_ip():
    ev = collectors.syslog(
        "Nov 30 12:00:00 host sshd[123]: Failed password for root "
        "from 203.0.113.5 port 51234 ssh2", "h"
    )
    assert ev["data"]["program"] == "sshd"
    assert ev["data"]["pid"] == "123"
    assert ev["data"]["src_ip"] == "203.0.113.5"
    assert ev["data"]["message"].startswith("Failed password for root")


def test_zeek_normalizes_dns_for_network_views(tmp_path: Path):
    log = tmp_path / "dns.log"
    log.write_text(
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.resp_h\tquery\n"
        "#types\ttime\tstring\taddr\taddr\tstring\n"
        "1700000000\tD1\t1.2.3.4\t8.8.8.8\texample.com\n"
    )
    ev = next(collectors.zeek(tmp_path, "h", start_at_end=False))
    assert ev["event_type"] == "dns"
    assert ev["data"]["src_ip"] == "1.2.3.4"
    assert ev["data"]["dns"]["query"] == "example.com"


# ---- alert file permissions / rotation ----

def test_alert_file_is_private_and_rotates(tmp_path: Path):
    from ocelli import alerting

    path = tmp_path / "alerts.jsonl"
    cfg = {"enabled": True, "outputs": ["file"], "file": str(path),
           "max_bytes": 1}
    alerting.emit({"event_type": "alert", "host": "h"}, cfg, tmp_path)
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    alerting.emit({"event_type": "alert", "host": "h"}, cfg, tmp_path)
    assert (tmp_path / "alerts.jsonl.1").exists()


def test_split_listen_handles_ipv4_ipv6_and_bare_port():
    from ocelli.server import _split_listen

    assert _split_listen("127.0.0.1:6969") == ("127.0.0.1", 6969)
    assert _split_listen("[::1]:6969") == ("::1", 6969)
    assert _split_listen("8443") == ("127.0.0.1", 8443)


# ---- TLS CA lifecycle ----

def test_init_is_idempotent_and_preserves_existing_config(tmp_path: Path):
    cfg_dir = tmp_path / "cfg"
    out = tmp_path / "server.json"
    init.init("server", config_dir=cfg_dir, out=out)
    ca_before = (cfg_dir / "ca.crt").read_bytes()
    cert_before = (cfg_dir / "server.crt").read_bytes()
    cfg = json.loads(out.read_text())
    assert cfg["tls"]["ca_sha256"]
    assert cfg["auth"]["rbac"] is True
    users = Path(cfg["auth"]["users_file"])
    assert users.exists() and Auth(users).has_users
    cfg["listen"] = "127.0.0.1:9999"
    cfg["custom"] = "keep-me"
    config.dump(out, cfg)

    init.init("server", config_dir=cfg_dir, out=out)
    assert (cfg_dir / "ca.crt").read_bytes() == ca_before
    assert (cfg_dir / "server.crt").read_bytes() == cert_before
    again = json.loads(out.read_text())
    assert again["listen"] == "127.0.0.1:9999"
    assert again["custom"] == "keep-me"
    assert again["tls"]["ca_sha256"] == cfg["tls"]["ca_sha256"]


def test_init_refuses_incomplete_ca_material(tmp_path: Path):
    cfg_dir = tmp_path / "cfg"
    out = tmp_path / "server.json"
    init.init("server", config_dir=cfg_dir, out=out)
    (cfg_dir / "ca.key").unlink()
    with pytest.raises(RuntimeError, match="incomplete"):
        init.init("server", config_dir=cfg_dir, out=out)


def test_browser_policy_installers_are_idempotent(tmp_path: Path):
    from ocelli import trust

    cfg_dir = tmp_path / "cfg"
    init.init("server", config_dir=cfg_dir, out=tmp_path / "server.json")
    ca = cfg_dir / "ca.crt"

    ff = tmp_path / "policies.json"
    trust.install_firefox_policy(ca, ff)
    trust.install_firefox_policy(ca, ff)
    data = json.loads(ff.read_text())
    assert len(data["policies"]["Certificates"]["Install"]) == 1

    chrome = tmp_path / "chrome.json"
    trust.install_chrome_policy(ca, chrome)
    trust.install_chrome_policy(ca, chrome)
    data = json.loads(chrome.read_text())
    assert len(data["CACertificates"]) == 1
    assert base64.b64decode(data["CACertificates"][0])


def test_explicit_rotation_replaces_ca_and_backs_up_public_certs(tmp_path: Path):
    cfg_dir = tmp_path / "cfg"
    server = tmp_path / "server.json"
    agent = tmp_path / "agent.json"
    init.init("server", config_dir=cfg_dir, out=server)
    init.init("agent", config_dir=cfg_dir, out=agent)
    old_ca = (cfg_dir / "ca.crt").read_bytes()
    old_key = (cfg_dir / "ca.key").read_bytes()
    old_pin = json.loads(server.read_text())["tls"]["ca_sha256"]

    result = init.rotate(cfg_dir, server, agent_config=agent,
                         deploy_trust=False)
    assert result["old_ca_sha256"] == old_pin
    assert result["new_ca_sha256"] != old_pin
    assert (cfg_dir / "ca.key").read_bytes() != old_key
    assert json.loads(server.read_text())["tls"]["ca_sha256"] == result["new_ca_sha256"]
    assert json.loads(agent.read_text())["tls"]["ca_sha256"] == result["new_ca_sha256"]
    backup = Path(result["backup"])
    assert (backup / "ca.crt").read_bytes() == old_ca
    assert not (backup / "ca.key").exists()
    from ocelli.trust import verify_pin
    verify_pin(cfg_dir / "ca.crt", result["new_ca_sha256"])


def test_platform_user_trust_commands(tmp_path: Path, monkeypatch):
    from ocelli import trust

    cfg_dir = tmp_path / "cfg"
    init.init("server", config_dir=cfg_dir, out=tmp_path / "server.json")
    ca = cfg_dir / "ca.crt"
    calls = []

    class Result:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(trust.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(trust, "_run",
                        lambda args: calls.append(args) or Result())

    trust.trust_windows_user(ca)
    assert any("-user" in c and "-addstore" in c for c in calls)

    calls.clear()
    trust.trust_macos_user(ca)
    assert any("add-trusted-cert" in c for c in calls)


def test_firefox_enterprise_roots_is_idempotent(tmp_path: Path, monkeypatch):
    from ocelli import trust

    profile = tmp_path / "profile"
    profile.mkdir()
    (profile / "prefs.js").write_text("")
    monkeypatch.setattr(trust.sys, "platform", "darwin")
    monkeypatch.setattr(trust, "firefox_profile_dirs", lambda: [profile])
    trust.enable_firefox_enterprise_roots()
    trust.enable_firefox_enterprise_roots()
    text = (profile / "user.js").read_text()
    assert text.count("security.enterprise_roots.enabled") == 1


def test_system_trust_layout_is_complete(tmp_path: Path, monkeypatch):
    from ocelli import trust

    cfg_dir = tmp_path / "cfg"
    init.init("server", config_dir=cfg_dir, out=tmp_path / "server.json")
    monkeypatch.setattr(trust.os, "geteuid", lambda: 0)
    root = tmp_path / "root"
    updated = trust.install_system(cfg_dir / "ca.crt", root=root,
                                   update_store=False)
    assert (root / "usr/local/share/ca-certificates/ocelli.crt").is_file()
    ff = root / "etc/firefox/policies/policies.json"
    chrome = root / "etc/opt/chrome/policies/managed/ocelli.json"
    assert ff.is_file() and chrome.is_file()
    assert str(root / "usr/local/share/ca-certificates/ocelli.crt") in updated


def test_ca_pin_rejects_substitution(tmp_path: Path):
    from ocelli.trust import verify_pin

    cfg_dir = tmp_path / "cfg"
    init.init("server", config_dir=cfg_dir, out=tmp_path / "server.json")
    ca = cfg_dir / "ca.crt"
    good = verify_pin(ca, None)
    assert verify_pin(ca, good) == good
    with pytest.raises(ValueError, match="mismatch"):
        verify_pin(ca, "00" * 32)


# ---- backup / retention ----

def test_storage_backup_is_consistent_and_verifiable(tmp_path: Path):
    db = tmp_path / "events.db"
    s = Storage(db)
    s.insert(_event())
    out = s.backup(tmp_path / "backup.db")
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    Storage.verify_backup(out)
    restored = Storage(out)
    assert restored.counts() == {"flow": 1}

    bad = tmp_path / "bad.db"
    bad.write_text("not sqlite")
    with pytest.raises(ValueError):
        Storage.verify_backup(bad)


def test_prune_with_vacuum_interval_does_not_raise(tmp_path: Path):
    s = Storage(tmp_path / "events.db", retention_days=0, vacuum_interval_days=30)
    s.insert(_event())
    assert s.prune() == 1
    assert s.counts() == {}


def test_merge_cases_moves_history_and_closes_source(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.set_case_state("source", due="2026-12-31", title="SSH brute",
                     host="host-a", note="source note")
    s.set_case_state("target", title="Brute force", host="host-b",
                     assignee="analyst")
    s.add_case_comment("source", "alice", "investigating")
    s.add_case_evidence("source", "alice", "hash", "abc123")
    merged = s.merge_cases("target", "source")
    assert merged["comments"] == 1 and merged["evidence"] == 1
    assert merged["case"]["id"] == "target"
    assert merged["case"]["title"] == "Brute force"
    assert merged["case"]["due"] == "2026-12-31"
    assert s.case_comments("target")[0]["body"] == "investigating"
    assert s.case_evidence("target")[0]["value"] == "abc123"
    assert s.case_comments("source") == []
    source = s.get_case_state("source")
    assert source["status"] == "closed" and source["due"] is None
    assert "Merged into target" in source["note"]
    with pytest.raises(ValueError):
        s.merge_cases("target", "target")


def test_case_attachments_are_bounded_and_move_on_merge(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    attachment = s.add_case_attachment(
        "case-a", "alice", "../evil.txt", b"hello", "sample")
    assert attachment["filename"] == "evil.txt"
    assert attachment["size"] == 5
    assert attachment["sha256"]
    assert s.case_attachments("case-a")[0]["filename"] == "evil.txt"
    assert s.get_case_attachment("case-a", attachment["id"])["data"] == b"hello"
    assert s.get_case_attachment("case-b", attachment["id"]) is None
    with pytest.raises(ValueError):
        s.add_case_attachment("case-a", "alice", "empty", b"")
    with pytest.raises(ValueError):
        s.add_case_attachment("case-a", "alice", "big",
                              b"x" * (MAX_ATTACHMENT_BYTES + 1))

    merged = s.merge_cases("case-b", "case-a")
    assert merged["attachments"] == 1
    assert s.case_attachments("case-b")[0]["id"] == attachment["id"]
    assert s.case_attachments("case-a") == []


def test_retention_prunes_case_attachments(tmp_path: Path):
    s = Storage(tmp_path / "e.db", retention_days=1)
    s.add_case_attachment("case-a", "alice", "old.txt", b"old")
    s._conn.execute(
        "UPDATE case_attachments SET ts=datetime('now','-2 days')")
    s._conn.commit()
    s.prune()
    assert s.case_attachments("case-a") == []


def test_export_cli_jsonl_bulk_and_file_safety(tmp_path: Path):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_export

    db = tmp_path / "e.db"
    s = Storage(db)
    s.insert(_event(id="one"))
    s.insert(_event(id="two", timestamp="2026-12-02T00:00:00Z"))
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({"storage": {"path": str(db)}}))

    out = tmp_path / "events.jsonl"
    args = SimpleNamespace(config=str(cfg), output=str(out), format="jsonl",
                           index="idx", since=None, until=None, force=False)
    assert _cmd_export(args) == 0
    lines = out.read_text().splitlines()
    assert len(lines) == 2 and json.loads(lines[0])["id"] == "one"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600

    # Existing outputs require --force and must not be silently truncated.
    assert _cmd_export(args) == 1

    args.format = "bulk"
    args.force = True
    args.since = "2026-12-01T12:00:00Z"
    assert _cmd_export(args) == 0
    bulk = out.read_text().splitlines()
    assert len(bulk) == 2 and json.loads(bulk[1])["id"] == "two"
    assert json.loads(bulk[0])["index"]["_index"] == "idx"

    link = tmp_path / "link.jsonl"
    link.symlink_to(out)
    args.output = str(link)
    assert _cmd_export(args) == 1


def test_archive_cli_moves_hot_events(tmp_path: Path):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_archive

    db = tmp_path / "e.db"
    s = Storage(db)
    s.insert(_event(id="old", timestamp="2026-12-01T00:00:00Z"))
    s.insert(_event(id="new", timestamp="2026-12-03T00:00:00Z"))
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({"storage": {"path": str(db)}}))
    outdir = tmp_path / "cold"
    args = SimpleNamespace(config=str(cfg), before="2026-12-02T00:00:00Z",
                           output_dir=str(outdir), format="jsonl",
                           dry_run=True, yes=False)
    assert _cmd_archive(args) == 0
    assert s.count_events_before("2026-12-02T00:00:00Z") == 1

    args.dry_run = False
    assert _cmd_archive(args) == 2
    assert s.count_events_before("2026-12-02T00:00:00Z") == 1

    args.yes = True
    assert _cmd_archive(args) == 0
    assert s.count_events_before("2026-12-02T00:00:00Z") == 0
    files = list(outdir.glob("events-before-*.jsonl"))
    assert len(files) == 1
    assert "old" in files[0].read_text() and '"new"' not in files[0].read_text()
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert stat.S_IMODE(outdir.stat().st_mode) == 0o700


def test_replica_pull_once_and_dedupe(tmp_path: Path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from ocelli.replica import pull_once

    events = [_event(id="replica-1")]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"events": events}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        s = Storage(tmp_path / "replica.db")
        s.meta_set("replica.last_ts", "2026-12-01T00:00:00Z")
        assert s.meta_get("replica.last_ts") == "2026-12-01T00:00:00Z"
        peer = f"http://127.0.0.1:{server.server_address[1]}"
        result = pull_once(s, peer, "token", allow_http=True)
        assert result["fetched"] == 1 and result["inserted"] == 1
        again = pull_once(s, peer, "token", allow_http=True)
        assert again["fetched"] == 1 and again["inserted"] == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_export_parquet_is_optional(tmp_path: Path):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_export

    db = tmp_path / "e.db"
    Storage(db).insert(_event(id="one"))
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({"storage": {"path": str(db)}}))
    out = tmp_path / "events.parquet"
    args = SimpleNamespace(config=str(cfg), output=str(out), format="parquet",
                           index="idx", since=None, until=None, force=False)
    try:
        import pyarrow  # noqa: F401
    except ImportError:
        assert _cmd_export(args) == 1
        assert not out.exists()
    else:
        assert _cmd_export(args) == 0
        assert out.exists() and out.stat().st_size > 0
        assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_tenant_audit_and_source_health_scoping(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.audit("alice", "case_view", tenant="tenant-a")
    s.audit("bob", "case_view", tenant="tenant-b")
    assert [a["actor"] for a in s.list_audit(tenant="tenant-a")] == ["alice"]
    assert {a["actor"] for a in s.list_audit()} == {"alice", "bob"}
    s.insert({**_event(id="a1"), "tenant": "tenant-a"})
    s.insert({**_event(id="b1", host="h2"), "tenant": "tenant-b"})
    assert s.source_health(tenant="tenant-a")[0]["host"] == "h"
    assert len(s.source_health()) == 2


def test_case_related_finds_shared_entities(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    ts = "2026-12-01T00:00:00Z"
    bucket = s._case_bucket(ts, 86400)

    def alert(sig, host, src):
        s.insert({
            "event_type": "alert", "timestamp": ts, "source": "test",
            "host": host,
            "data": {"alert": {"signature": sig}, "src_ip": src},
        })

    alert("SSH brute", "host-a", "1.2.3.4")
    alert("Web probe", "host-b", "1.2.3.4")
    alert("Unrelated", "host-c", "9.9.9.9")
    s.set_case_state(s.case_key("SSH brute", "host-a", bucket),
                     title="SSH brute", host="host-a")
    result = s.case_related(
        s.case_key("SSH brute", "host-a", bucket), window_seconds=86400)
    assert result["host"] == "host-a"
    assert any(e["type"] == "ip" and e["value"] == "1.2.3.4"
               for e in result["entities"])
    related = {(r["title"], r["host"]): r for r in result["related"]}
    assert ("Web probe", "host-b") in related
    assert ("Unrelated", "host-c") not in related
    assert any(e["value"] == "1.2.3.4" for e in related[("Web probe", "host-b")]["shared"])


def test_case_timeline_returns_host_events_in_order(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.set_case_state("case-a", title="SSH brute", host="host-a")
    for second, host in ((1, "host-a"), (2, "host-b"), (3, "host-a")):
        s.insert({
            "event_type": "syslog",
            "timestamp": f"2026-12-01T00:00:0{second}Z",
            "source": "rsyslog", "host": host,
            "data": {"message": f"event {second}"},
        })
    timeline = s.case_timeline("case-a")
    assert timeline["host"] == "host-a"
    assert [e["timestamp"] for e in timeline["events"]] == [
        "2026-12-01T00:00:01Z", "2026-12-01T00:00:03Z"]
    assert s.case_timeline("missing") is None


def test_overdue_cases_expose_context_and_skip_closed(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.set_case_state("case-a", due="2020-01-01", title="SSH brute",
                     host="host-a")
    s.set_case_state("case-b", due="2020-01-01", status="closed",
                     title="closed", host="host-b")
    rows = s.overdue_cases(now="2026-12-02")
    assert [r["id"] for r in rows] == ["case-a"]
    assert rows[0]["title"] == "SSH brute" and rows[0]["host"] == "host-a"


def test_rules_replay_reports_matches_without_writing(tmp_path: Path, capsys):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_rules

    db = tmp_path / "events.db"
    s = Storage(db)
    s.insert({
        "event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z",
        "source": "rsyslog", "host": "h",
        "data": {"message": "Failed password for root from 203.0.113.5"},
    })
    s.close()
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({"storage": {"path": str(db)}}))
    rc = _cmd_rules(SimpleNamespace(config=str(cfg), limit=100, json=True))
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["events"] == 1
    assert any(r["rule"] == "SIGMA-SSH-BRUTE" for r in out["rules"])


# ---- stateful correlation ----

def test_correlator_threshold_counts_within_window_and_group():
    from datetime import datetime, timezone
    from ocelli.correlate import Correlator

    rule = {
        "id": "SSH-BRUTE-TEST",
        "type": "threshold",
        "title": "SSH brute force",
        "severity": "HIGH",
        "match": {
            "event_type": "syslog",
            "all": [{"field": "data.message", "contains": "Failed password"}],
        },
        "threshold": {
            "count": 3, "window_seconds": 60, "group_by": "data.src_ip",
        },
        "throttle_seconds": 0,
    }
    c = Correlator([rule])

    def ev(src, second):
        return {
            "event_type": "syslog",
            "timestamp": f"2026-12-01T00:00:{second:02d}Z",
            "source": "rsyslog", "host": "h",
            "data": {"src_ip": src, "message": "Failed password for root"},
        }

    def ts(second):
        return datetime(2026, 12, 1, 0, 0, second, tzinfo=timezone.utc).timestamp()

    assert c.evaluate(ev("10.0.0.1", 0), now=ts(0)) == []
    assert c.evaluate(ev("10.0.0.1", 10), now=ts(10)) == []
    # Two failures from another source must not complete the first group.
    assert c.evaluate(ev("10.0.0.2", 11), now=ts(11)) == []
    assert c.evaluate(ev("10.0.0.2", 12), now=ts(12)) == []
    alerts = c.evaluate(ev("10.0.0.1", 20), now=ts(20))
    assert len(alerts) == 1
    assert alerts[0]["data"]["ocelli"]["threshold"]["count"] == 3
    # The same burst does not alert on every subsequent event.
    assert c.evaluate(ev("10.0.0.1", 21), now=ts(21)) == []


def test_correlator_sequence_requires_order_and_group_and_expiry():
    from datetime import datetime, timedelta, timezone
    from ocelli.correlate import Correlator

    rule = {
        "id": "SCAN-EXPLOIT-TEST",
        "type": "sequence",
        "title": "Scan then exploit",
        "severity": "CRITICAL",
        "sequence": [
            {"event_type": "alert",
             "all": [{"field": "data.alert.signature", "contains": "SCAN"}]},
            {"event_type": "alert",
             "all": [{"field": "data.alert.signature", "contains": "EXPLOIT"}]},
        ],
        "window_seconds": 60,
        "group_by": "data.src_ip",
        "throttle_seconds": 0,
    }
    c = Correlator([rule])

    base = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)

    def ev(src, sig, second):
        return {
            "event_type": "alert",
            "timestamp": (base + timedelta(
                seconds=second)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "suricata", "host": "h",
            "data": {"src_ip": src,
                     "alert": {"signature": sig, "severity": 2}},
        }

    def ts(second):
        return (base + timedelta(seconds=second)).timestamp()

    # Out of order does not fire.
    assert c.evaluate(ev("10.0.0.1", "EXPLOIT", 0), now=ts(0)) == []
    assert c.evaluate(ev("10.0.0.1", "SCAN", 5), now=ts(5)) == []
    # A different source does not continue the first source's sequence.
    assert c.evaluate(ev("10.0.0.2", "EXPLOIT", 6), now=ts(6)) == []
    alerts = c.evaluate(ev("10.0.0.1", "EXPLOIT", 10), now=ts(10))
    assert len(alerts) == 1
    assert alerts[0]["data"]["ocelli"]["sequence"]["steps"] == 2

    # Expired first step must restart.
    assert c.evaluate(ev("10.0.0.1", "SCAN", 0), now=ts(0)) == []
    assert c.evaluate(ev("10.0.0.1", "EXPLOIT", 120), now=ts(120)) == []


# ---- agent send classification ----

class _Response:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self):
        return self._body


def test_follow_resumes_from_durable_checkpoint(tmp_path: Path):
    log = tmp_path / "input.log"
    log.write_text("one\ntwo\nthree\n")
    cp = tmp_path / "tail.json"
    cp.write_text(json.dumps({"inode": log.stat().st_ino, "offset": 0}))

    first = collectors.follow(log, cp)
    assert next(first) == "one\n"
    first.close()
    saved = json.loads(cp.read_text())
    assert saved["inode"] == log.stat().st_ino
    assert saved["offset"] == len("one\n")
    assert stat.S_IMODE(cp.stat().st_mode) == 0o600

    second = collectors.follow(log, cp)
    assert next(second) == "two\n"
    second.close()


def test_agent_heartbeat_shape_and_stable_window_id(tmp_path: Path):
    spool = agent.Spool(tmp_path / "spool")
    ev = agent._heartbeat("host1", spool, 3, ["rsyslog"], ["fim"], 60, 1000)
    assert ev["event_type"] == "health"
    assert ev["source"] == "ocelli-agent"
    assert ev["id"] == ev["id"]
    assert ev["id"] == agent._heartbeat(
        "host1", spool, 4, ["rsyslog"], ["fim"], 60, 1001
    )["id"]
    assert ev["data"]["health"]["queue_depth"] == 3
    assert ev["data"]["health"]["spool_batches"] == 0


def test_spool_durable_queue_permissions_and_byte_cap(tmp_path: Path):
    spool = agent.Spool(tmp_path / "spool", max_bytes=1024)
    batch = [{"event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z",
              "source": "rsyslog", "host": "h", "data": {"message": "x"}}]
    assert spool.put(batch) is True
    assert spool.count() == 1
    assert spool.size() > 0
    assert stat.S_IMODE((tmp_path / "spool").stat().st_mode) == 0o700
    files = list((tmp_path / "spool").glob("batch-*.json"))
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600

    replayed = list(spool.batches())
    assert len(replayed) == 1
    assert replayed[0][1] == batch
    spool.remove(replayed[0][0])
    assert spool.count() == 0
    assert spool.size() == 0

    # The cap is enforced before writing, not after filling the disk.
    assert spool.put([{"pad": "x" * 2000}]) is False
    assert spool.count() == 0


def test_spool_discards_corrupt_files(tmp_path: Path):
    spool = agent.Spool(tmp_path / "spool")
    bad = tmp_path / "spool" / "batch-00000000000000000001-1-dead.json"
    bad.write_text("{not json")
    assert list(spool.batches()) == []
    assert not bad.exists()


def test_shipper_raises_permanent_on_401(monkeypatch):
    def fail(*_a, **_k):
        raise HTTPError("https://x/ingest", 401, "unauthorized", {}, None)

    monkeypatch.setattr(agent, "urlopen", fail)
    ship = agent.Shipper("https://x")
    with pytest.raises(agent.PermanentSendError):
        ship.send([_event()])


def test_shipper_retries_transient_500(monkeypatch):
    def fail(*_a, **_k):
        raise HTTPError("https://x/ingest", 500, "server error", {}, None)

    monkeypatch.setattr(agent, "urlopen", fail)
    ship = agent.Shipper("https://x")
    assert ship.send([_event()]) is False


def test_shipper_accepts_partial_rejects(monkeypatch):
    body = json.dumps({"accepted": 1, "rejected": [{"error": "bad"}]}).encode()
    monkeypatch.setattr(agent, "urlopen", lambda *_a, **_k: _Response(200, body))
    ship = agent.Shipper("https://x")
    assert ship.send([_event()]) is True


def test_shipper_permanent_on_all_rejected(monkeypatch):
    body = json.dumps({"accepted": 0, "rejected": [{"error": "bad"}]}).encode()
    monkeypatch.setattr(agent, "urlopen", lambda *_a, **_k: _Response(200, body))
    ship = agent.Shipper("https://x")
    with pytest.raises(agent.PermanentSendError):
        ship.send([_event()])


def test_shipper_dead_letters_rejected_batch(tmp_path: Path):
    path = tmp_path / "failed.jsonl"
    ship = agent.Shipper("https://x", dead_letter_path=path)
    ship.dead_letter([_event(id="bad")], "schema")
    row = json.loads(path.read_text().strip())
    assert row["error"] == "schema"
    assert row["events"][0]["id"] == "bad"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_wyrm_device_inventory_contract():
    ev = {
        "event_type": "inventory",
        "timestamp": "2026-12-01T00:00:00Z",
        "source": "wyrm-devices",
        "host": "sensor",
        "sensor_id": "sensor-wifi-01-wifi",
        "id": "wyrm-devices:test",
        "data": {"device": {
            "mac": "aa:bb:cc:dd:ee:ff", "kind": "ap",
            "vendor": "Example", "ssids": ["lab"], "channels": [6],
            "pmf": True, "first_seen": "2026-12-01T00:00:00Z",
            "last_seen": "2026-12-01T00:00:00Z",
            "counters": {"frames": 10, "beacons": 8},
        }},
    }
    validate_event_contract(ev)
    for field, value in (("mac", "nope"), ("kind", "client"),
                         ("channels", ["6"])):
        bad = json.loads(json.dumps(ev))
        bad["data"]["device"][field] = value
        with pytest.raises(ValidationError):
            validate_event_contract(bad)
    bad = json.loads(json.dumps(ev))
    bad["event_type"] = "alert"
    with pytest.raises(ValidationError):
        validate_event_contract(bad)


def test_agent_refuses_plaintext_http_outside_loopback():
    from ocelli import agent
    with pytest.raises(ValueError, match="HTTPS"):
        agent.Shipper("http://sensor.example:6969")
    agent.Shipper("http://127.0.0.1:6969")
    agent.Shipper("https://sensor.example:6969")


def test_device_inventory_stable_filter(tmp_path: Path):
    s = Storage(tmp_path / "devices.db")
    for mac, stable in (("aa:bb:cc:dd:ee:01", True),
                        ("aa:bb:cc:dd:ee:02", False)):
        s.insert({
            "event_type": "inventory", "timestamp": "2026-12-07T00:00:00Z",
            "source": "wyrm-devices", "host": "sensor", "id": f"dev-{mac}",
            "data": {"device": {"mac": mac, "kind": "ap", "stable": stable}},
        })
    res = s.search(
        event_type="inventory",
        filters=[{"field": "data.device.stable", "op": "eq", "value": True}],
    )
    assert res["total"] == 1
    assert res["hits"][0]["data"]["device"]["mac"] == "aa:bb:cc:dd:ee:01"


def test_user_passwd_missing_account_is_a_clean_error(tmp_path, capsys):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_user
    args = SimpleNamespace(
        action="passwd", users_file=str(tmp_path / "users.json"),
        username="nobody", password="new-password",
        config=str(tmp_path / "missing-server.json"),
        revoke_tokens=False, sso=False,
    )
    assert _cmd_user(args) == 2
    err = capsys.readouterr().err
    assert "no such user" in err
    assert "Traceback" not in err


def test_strict_producer_identity_requires_id_version_and_registered_source():
    base = {
        "event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z",
        "source": "rsyslog", "host": "h", "id": "e-1",
        "schema_version": 1, "data": {"message": "x"},
    }
    validate_producer_identity(base)
    for missing in ("id", "schema_version", "source"):
        bad = dict(base)
        bad.pop(missing)
        with pytest.raises(ValidationError):
            validate_producer_identity(bad)
    with pytest.raises(ValidationError):
        validate_producer_identity({**base, "source": "unregistered"})
    with pytest.raises(ValidationError):
        validate_producer_identity({**base, "schema_version": 2})
