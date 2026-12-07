"""Offline SSO recovery-code regressions."""
from __future__ import annotations

import json
import stat
from pathlib import Path

from ocelli import password_recovery


def test_recovery_code_is_per_user_and_hashed(tmp_path: Path):
    path = tmp_path / "recovery.json"
    code, info = password_recovery.rotate(path, "admin")
    assert info["user"]["configured"] is True
    data = json.loads(path.read_text())
    assert data["version"] == 2
    assert "admin" in data["users"]
    assert code not in path.read_text()
    assert data["users"]["admin"]["hash"].startswith("sha256:")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert password_recovery.verify(path, "admin", code)
    assert not password_recovery.verify(path, "admin", code + "x")
    assert not password_recovery.verify(path, "other", code)


def test_recovery_codes_are_independent(tmp_path: Path):
    path = tmp_path / "recovery.json"
    admin_code, _ = password_recovery.rotate(path, "admin")
    analyst_code, _ = password_recovery.rotate(path, "analyst")
    assert admin_code != analyst_code
    assert password_recovery.verify(path, "admin", admin_code)
    assert not password_recovery.verify(path, "admin", analyst_code)
    assert password_recovery.verify(path, "analyst", analyst_code)
    assert password_recovery.status(path)["users"] == ["admin", "analyst"]
    assert password_recovery.consume(path, "admin")
    assert not password_recovery.verify(path, "admin", admin_code)
    assert password_recovery.verify(path, "analyst", analyst_code)
    assert not password_recovery.consume(path, "admin")
    assert password_recovery.disable(path, "analyst")
    assert not password_recovery.verify(path, "admin", admin_code)
    assert not password_recovery.verify(path, "analyst", analyst_code)
    assert not path.exists()
