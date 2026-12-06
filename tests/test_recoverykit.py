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


def test_recovery_kit_script_excludes_raft_and_passphrase(tmp_path):
    import os
    import shutil
    import subprocess

    gpg = shutil.which("gpg")
    if not gpg:
        pytest.skip("gpg not installed")

    home = tmp_path / "home"
    state = home / ".local" / "state" / "ocelli-free"
    backup = home / ".local" / "state" / "ocelli-backup"
    config = home / ".config" / "ocelli"
    for directory in (state / "openbao-raft", state / "openbao-raft-shamir-backup",
                      backup, config):
        directory.mkdir(parents=True)
    (state / "pg-password").write_text("pg-secret")
    (state / "tenant-keys.json").write_text('{"key":"wrapped"}')
    (state / "openbao-raft" / "vault.db").write_text("raft-secret")
    (state / "openbao-raft-shamir-backup" / "vault.db").write_text("old-raft")
    (backup / "password").write_text("restic-secret")
    (config / "recovery-passphrase").write_text("recovery-secret")
    passfile = tmp_path / "passphrase"
    passfile.write_text("test-recovery-passphrase")
    passfile.chmod(0o600)

    script = Path(__file__).resolve().parents[1] / "enterprise" / "free" / "backup" / "ocelli-recovery-kit.sh"
    env = dict(os.environ, HOME=str(home),
               OCELLI_RECOVERY_PASSPHRASE_FILE=str(passfile))
    subprocess.run(["bash", str(script)], env=env, check=True,
                   capture_output=True, text=True)

    archives = sorted((backup / "recovery").glob("ocelli-recovery-*.tar.gz.gpg"))
    assert archives
    decrypted = subprocess.run(
        [gpg, "--batch", "--yes", "--quiet", "--decrypt",
         "--passphrase-file", str(passfile), str(archives[-1])],
        check=True, capture_output=True).stdout
    listing = subprocess.run(["tar", "-tzf", "-"], input=decrypted,
                             check=True, capture_output=True).stdout.decode()
    assert "openbao-raft" not in listing
    assert "recovery-passphrase" not in listing
    assert ".local/state/ocelli-free/pg-password" in listing
    assert ".local/state/ocelli-free/tenant-keys.json" in listing
