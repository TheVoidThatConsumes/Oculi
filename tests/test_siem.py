"""Tests for Oculi 1-7 SIEM features + Gossamer-rule alignment."""
from __future__ import annotations

import json
from pathlib import Path

from oculi.auth import Auth, hash_password, verify_password
from oculi.correlate import Correlator
from oculi.enrich import enrich
from oculi.storage import Storage


# ---- #3 auth + RBAC ----

def test_password_hash_and_verify():
    digest, salt = hash_password("hunter2")
    assert verify_password("hunter2", digest, salt)
    assert not verify_password("wrong", digest, salt)


def test_auth_disabled_when_no_users():
    a = Auth()
    assert not a.enforced
    assert a.authorized(None, "read")


def test_rbac_roles(tmp_path: Path):
    users = tmp_path / "users.json"
    a = Auth(users_file=users)
    a.add_user("admin", "x", role="admin")
    a.add_user("reader", "y", role="viewer")
    a.save_users()

    a2 = Auth(users_file=users)
    assert a2.enforced

    admin_tok = a2.authenticate("admin", "x")
    viewer_tok = a2.authenticate("reader", "y")
    assert admin_tok and viewer_tok

    assert a2.authorized(admin_tok, "ingest")
    assert a2.authorized(admin_tok, "save_search")
    assert a2.authorized(viewer_tok, "read")
    assert not a2.authorized(viewer_tok, "ingest")
    assert not a2.authorized(viewer_tok, "save_search")
    assert not a2.authorized("bad-token", "read")


def test_authenticate_rejects_bad_password(tmp_path: Path):
    a = Auth(users_file=tmp_path / "u.json")
    a.add_user("u", "secret", role="analyst")
    assert a.authenticate("u", "secret") is not None
    assert a.authenticate("u", "nope") is None
    assert a.authenticate("nobody", "x") is None


# ---- #4 correlation ----

def test_correlation_generates_alert():
    corr = Correlator(rules=[{
        "id": "SSH-BRUTE-001",
        "title": "SSH brute force attempt",
        "severity": "HIGH",
        "category": "network-privilege-escalation",
        "match": {"event_type": "syslog", "all": [{"field": "data.message", "contains": "Failed password"}]},
    }])
    event = {"event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z",
             "source": "rsyslog", "host": "h", "data": {"message": "sshd: Failed password for root"}}
    alerts = corr.evaluate(event)
    assert len(alerts) == 1
    a = alerts[0]
    assert a["event_type"] == "alert"
    assert a["source"] == "oculi-correlation"
    assert a["data"]["alert"]["signature"] == "SSH brute force attempt"
    assert a["data"]["alert"]["metadata"]["oculi_rule"] == ["SSH-BRUTE-001"]


def test_correlation_no_match():
    corr = Correlator(rules=[{"id": "X", "match": {"event_type": "alert"}}])
    assert corr.evaluate({"event_type": "dns", "data": {}}) == []


def test_correlation_throttle():
    corr = Correlator(rules=[{"id": "T", "match": {"event_type": "syslog"}, "throttle_seconds": 300}])
    ev = {"event_type": "syslog", "host": "h", "data": {}}
    assert len(corr.evaluate(ev, now=1000)) == 1
    assert corr.evaluate(ev, now=1001) == []  # within throttle window
    assert len(corr.evaluate(ev, now=1400)) == 1  # after window





def test_enrich_noop_without_db():
    ev = {"event_type": "flow", "data": {"src_ip": "8.8.8.8"}}
    assert enrich(ev, None) == ev


def test_enrich_ignores_private_ip(monkeypatch):
    """Private addresses are never sent to the GeoIP lookup."""
    from oculi import enrich as enrich_mod

    looked: list[str] = []
    monkeypatch.setattr(enrich_mod, "_get_reader", lambda db: object())
    monkeypatch.setattr(enrich_mod, "_lookup",
                        lambda reader, ip: looked.append(ip) or {"iso": "US"})
    ev = {"event_type": "flow",
          "data": {"src_ip": "10.0.0.1", "dest_ip": "8.8.8.8"}}
    out = enrich(ev, "unused-in-this-test")
    assert looked == ["8.8.8.8"]
    assert out["data"]["geoip"] == {"dest_ip": {"iso": "US"}}


# ---- #6 search + saved searches + #2 retention ----

def test_free_text_search_and_until(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    s.insert({"event_type": "syslog", "timestamp": "2026-12-01T00:00:00Z", "source": "rsyslog", "host": "h", "data": {"message": "Failed password root"}})
    s.insert({"event_type": "dns", "timestamp": "2026-12-02T00:00:00Z", "source": "suricata", "host": "h", "data": {"dns": {"query": "evil.example"}}})
    assert len(s.query(q="failed password")) == 1
    assert len(s.query(q="evil.example")) == 1
    assert len(s.query(q="nothing")) == 0
    assert len(s.query(since="2026-12-01T00:00:00Z", until="2026-12-01T23:59:59Z")) == 1


def test_saved_searches(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    sid = s.save_search("brute", "q=Failed+password&event_type=syslog")
    assert any(x["name"] == "brute" for x in s.list_saved_searches())
    assert s.delete_saved_search(sid)
    assert s.list_saved_searches() == []


def test_retention_prune(tmp_path: Path):
    s = Storage(tmp_path / "e.db", retention_days=90)
    s.insert({"event_type": "dns", "timestamp": "2000-01-01T00:00:00Z", "source": "s", "host": "h", "data": {}})
    s.insert({"event_type": "dns", "timestamp": "2026-12-01T00:00:00Z", "source": "s", "host": "h", "data": {}})
    removed = s.prune()
    assert removed == 1
    assert len(s.query(limit=1000)) == 1


# ---- #7 push ----

def test_sse_subscribe_notify(tmp_path: Path):
    s = Storage(tmp_path / "e.db")
    q = s.subscribe()
    s.insert({"event_type": "alert", "timestamp": "2026-12-01T00:00:00Z", "source": "s", "host": "h", "data": {}})
    ev = q.get(timeout=1)
    assert ev["event_type"] == "alert"
    s.unsubscribe(q)
    s.insert({"event_type": "dns", "timestamp": "2026-12-01T00:00:00Z", "source": "s", "host": "h", "data": {}})
    assert q.empty()


def test_alerting_file_output(tmp_path: Path):
    from oculi.alerting import emit
    alert = {"event_type": "alert", "data": {"alert": {"signature": "x"}}}
    out = tmp_path / "alerts.jsonl"
    emit(alert, {"enabled": True, "outputs": ["file"], "file": str(out)})
    assert out.exists()
    assert json.loads(out.read_text().strip())["event_type"] == "alert"


def test_alerting_disabled(tmp_path: Path):
    from oculi.alerting import emit
    out = tmp_path / "alerts.jsonl"
    emit({"event_type": "alert"}, {"enabled": False}, tmp_path)
    assert not out.exists()


def test_frontend_role_map_matches_server():
    """The console mirrors ROLE_ACTIONS; a drifted copy would mis-gate the UI."""
    import re
    from pathlib import Path

    from oculi.auth import ROLE_ACTIONS

    main_js = (Path(__file__).resolve().parents[1]
               / "oculi/web/static/main.js").read_text()
    block = main_js[main_js.index("const ROLE_ACTIONS = {"):]
    block = block[:block.index("};")]
    frontend = {
        role: set(re.findall(r"'([^']+)'", actions))
        for role, actions in re.findall(r"(\w+): \[([^\]]*)\]", block)
    }
    assert frontend == {role: set(actions)
                        for role, actions in ROLE_ACTIONS.items()}


def test_external_session_drops_when_mapped_role_changes(tmp_path):
    """An SSO session copies the role at login; a SCIM demotion must end it."""
    from oculi.auth import Auth

    users = tmp_path / "users.json"
    a = Auth(users, require_auth=True)
    a.upsert_scim_user("alice", "analyst", "default", external_id="sub-1")
    a.save_users()
    a.reload_if_changed()  # adopt the file we just wrote
    token = a.external_login("alice@idp.example", "analyst", "default",
                             subject="sub-1")
    assert a.session(token)["username"] == "alice"
    # Another process (the CLI or SCIM) demotes the account on disk.
    b = Auth(users, require_auth=True)
    b.update_user("alice", role="viewer")
    b.save_users()
    a.reload_if_changed()
    assert a.session(token) is None
