"""Recovery readiness drill checks.

These tests ensure the check itself catches the failure mode from the
2026-12-09 incident: service startup gated on TPM-sealed credentials.
"""
from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_recovery_readiness.py"


def _load():
    spec = importlib.util.spec_from_file_location("recovery_readiness", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _fixture(tmp_path: Path):
    units = tmp_path / "units"
    units.mkdir()
    cred = tmp_path / "credential.secret"
    cred.write_text("not-a-real-secret\n")
    cred.chmod(0o600)
    (units / "ocelli-server.service").write_text(
        f"LoadCredential=ocelli-test:{cred}\n")
    (units / "ocelli-backup.service").write_text(
        f"LoadCredential=ocelli-test:{cred}\n")
    db = tmp_path / "events.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT)")
    conn.execute("INSERT INTO events(payload) VALUES ('{}')")
    conn.commit()
    conn.close()
    db.chmod(0o600)
    return units, db, cred


def test_recovery_readiness_accepts_direct_credentials(tmp_path: Path):
    module = _load()
    units, db, _ = _fixture(tmp_path)
    result = module.verify(units, db)
    assert result["ok"] is True, result


def test_recovery_readiness_rejects_tpm_sealed_credentials(tmp_path: Path):
    module = _load()
    units, db, _ = _fixture(tmp_path)
    with (units / "ocelli-server.service").open("a") as fh:
        fh.write("LoadCredentialEncrypted=ocelli-test:sealed.cred\n")
    result = module.verify(units, db)
    assert result["ok"] is False
    assert any("TPM-sealed" in check["name"] and not check["ok"]
               for check in result["checks"])


def test_recovery_readiness_checks_installed_backup_script(tmp_path: Path):
    module = _load()
    units, db, _ = _fixture(tmp_path)
    script = tmp_path / "ocelli-backup"
    script.write_text("sqlite3 \"$SQLITE_DB\" \".backup\"\n"
                      "SQLITE_DB=events-recovery.db\n")
    assert module.verify(units, db, backup_script=script)["ok"] is True
    script.write_text("echo old backup script\n")
    result = module.verify(units, db, backup_script=script)
    assert result["ok"] is False
    assert any("includes SQLite" in check["name"] and not check["ok"]
               for check in result["checks"])


def test_recovery_readiness_rejects_loose_credential_permissions(
        tmp_path: Path):
    module = _load()
    units, db, cred = _fixture(tmp_path)
    cred.chmod(0o644)
    result = module.verify(units, db)
    assert result["ok"] is False
    assert any("mode 0600" in check["name"] and not check["ok"]
               for check in result["checks"])
