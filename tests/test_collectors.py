"""Tests for the Ocelli collectors."""
from __future__ import annotations

import json
from pathlib import Path

from ocelli.collectors import fim, sca, inventory, syslog, suricata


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


def test_syslog_and_suricata_normalize():
    assert syslog("line", "h")["event_type"] == "syslog"
    assert syslog("", "h") is None
    alert = json.dumps({"event_type": "alert", "timestamp": "2026-11-30T12:00:00Z"})
    assert suricata(alert, "h")["event_type"] == "alert"
