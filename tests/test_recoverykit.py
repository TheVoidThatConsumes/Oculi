"""One-time recovery-kit download tokens."""
from __future__ import annotations

from pathlib import Path

import pytest

from ocelli import recoverykit


def test_issue_and_consume_once(tmp_path, monkeypatch):
    monkeypatch.setattr(recoverykit, "BASE", tmp_path)
    kit = tmp_path / "ocelli-recovery-20260101.tar.gz.gpg"
    kit.write_bytes(b"encrypted-kit")
    issued = recoverykit.issue("admin", ttl=60)
    assert issued["id"] == kit.name
    token = issued["download_url"].rsplit("/", 1)[-1]
    assert recoverykit.consume(token, "admin") == kit
    assert recoverykit.consume(token, "admin") is None


def test_wrong_actor_cannot_consume(tmp_path, monkeypatch):
    monkeypatch.setattr(recoverykit, "BASE", tmp_path)
    kit = tmp_path / "ocelli-recovery-20260101.tar.gz.gpg"
    kit.write_bytes(b"encrypted-kit")
    issued = recoverykit.issue("admin", ttl=60)
    token = issued["download_url"].rsplit("/", 1)[-1]
    assert recoverykit.consume(token, "other") is None


def test_missing_kit_is_explicit(tmp_path, monkeypatch):
    monkeypatch.setattr(recoverykit, "BASE", tmp_path)
    with pytest.raises(FileNotFoundError):
        recoverykit.issue("admin")
