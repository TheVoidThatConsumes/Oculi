"""Tests for the Oculi collectors."""
from __future__ import annotations

import json
from pathlib import Path

from oculi.collectors import fim, sca, inventory, syslog, suricata, follow


def test_fim_detects_add_modify_remove(tmp_path: Path):
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "a.txt").write_text("hello")
    state = tmp_path / "fim.json"

    events = fim([str(watched)], state, "h")
    kinds = {e["data"]["change"] for e in events}
    assert kinds == {"added"}

    (watched / "a.txt").write_text("changed")
    (watched / "b.txt").write_text("new")
    events = fim([str(watched)], state, "h")
    by_path = {e["data"]["path"]: e["data"]["change"] for e in events}
    assert by_path[str(watched / "a.txt")] == "modified"
    assert by_path[str(watched / "b.txt")] == "added"

    (watched / "a.txt").unlink()
    events = fim([str(watched)], state, "h")
    kinds = {e["data"]["change"] for e in events}
    assert "removed" in kinds


def test_sca_detects_missing_and_bad_mode(tmp_path: Path):
    good = tmp_path / "good"
    good.write_text("x")
    good.chmod(0o600)
    bad = tmp_path / "bad"
    bad.write_text("x")
    bad.chmod(0o644)

    events = sca(
        [
            {"path": str(good), "mode": 0o600},
            {"path": str(bad), "mode": 0o600},
            {"path": str(tmp_path / "missing"), "mode": 0o600},
        ],
        "h",
    )
    issues = {e["data"].get("path"): e["data"]["issue"] for e in events}
    assert issues[str(bad)] == "bad-mode"
    assert issues[str(tmp_path / "missing")] == "missing"
    assert str(good) not in issues


def test_inventory_reports_os():
    events = inventory("h")
    assert len(events) == 1
    assert events[0]["event_type"] == "inventory"
    assert events[0]["data"]["hostname"]


def test_follow_survives_rotation(tmp_path: Path):
    import queue
    import threading
    import time as _time

    log = tmp_path / "eve.json"
    log.write_text("old\n")

    lines: queue.Queue = queue.Queue()

    def consume():
        for line in follow(log):
            lines.put(line)

    # follow() starts at the current end, so let it open the file first.
    threading.Thread(target=consume, daemon=True).start()
    _time.sleep(0.3)

    with log.open("a") as f:
        f.write("first\n")
    assert lines.get(timeout=3) == "first\n"

    # Rotate: the old inode stays open, so the replacement gets a new inode.
    log.rename(tmp_path / "eve.json.1")
    log.write_text("second\n")
    assert lines.get(timeout=3) == "second\n"


def test_stream_factories_keep_their_own_path(monkeypatch):
    from oculi import agent

    calls = []
    monkeypatch.setattr(
        agent.collectors, "suricata_stream",
        lambda p, h, checkpoint=None: calls.append(("suricata", p)) or iter(()),
    )
    monkeypatch.setattr(
        agent.collectors, "syslog_stream",
        lambda p, h, include=None, exclude=None, checkpoint=None:
        calls.append(("rsyslog", p)) or iter(()),
    )

    streams = agent._build_streams(
        {"suricata_eve": "/a/eve.json", "rsyslog": "/b/syslog"}, "h"
    )
    for _, factory in streams:
        list(factory())

    assert calls == [("suricata", "/a/eve.json"), ("rsyslog", "/b/syslog")]


def test_syslog_and_suricata_normalize():
    assert syslog("line", "h")["event_type"] == "syslog"
    assert syslog("", "h") is None
    alert = json.dumps({"event_type": "alert", "timestamp": "2026-11-30T12:00:00Z"})
    assert suricata(alert, "h")["event_type"] == "alert"


def test_syslog_include_filter():
    assert syslog("systemd: Started thing", "h", include="sshd|failed") is None
    ev = syslog("sshd[1]: Failed password for root", "h", include="sshd|failed")
    assert ev is not None and ev["event_type"] == "syslog"


def test_syslog_exclude_filter():
    assert syslog("ngrok: ERR_NGROK_4018", "h", exclude="ngrok") is None
    assert syslog("sshd: Failed password", "h", exclude="ngrok") is not None


def test_lan_inventory_parses_neigh_and_leases():
    from oculi.collectors import lan_inventory, parse_ip_neigh

    neigh = """192.168.1.10 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
192.168.1.11 dev wlan0  FAILED
192.168.1.12 dev eth0 lladdr 11:22:33:44:55:66 STALE
fe80::1 dev wlan0 lladdr 22:33:44:55:66:77 STALE
"""
    assert [d["ip"] for d in parse_ip_neigh(neigh)] == [
        "192.168.1.10", "192.168.1.12"]
    leases = ["1797000000 aa:bb:cc:dd:ee:ff 192.168.1.10 tablet 01:aa"]
    events = lan_inventory("h", neigh_text=neigh, lease_texts=leases)
    assert len(events) == 2
    first = events[0]
    assert first["source"] == "inventory" and first["event_type"] == "inventory"
    assert first["data"]["device"]["hostname"] == "tablet"
    assert first["data"]["device"]["stable"] is True
    assert first["id"].startswith(
        "lan-inventory:aa:bb:cc:dd:ee:ff:192.168.1.10:")
    # Stable ids: the server dedupes repeats and keeps state changes.
    again = lan_inventory("h", neigh_text=neigh, lease_texts=leases)
    assert [e["id"] for e in again] == [e["id"] for e in events]
