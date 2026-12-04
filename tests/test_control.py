"""Control-plane contracts and protection safety checks."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from ocelli import control


class _Auth:
    has_users = True

    def list_users(self):
        return [{"username": "admin", "role": "admin"}]


def test_capabilities_are_explicit_and_non_secret():
    handler = SimpleNamespace(
        storage=object(), auth=_Auth(), oidc=None, saml=None,
        tls=True, geoip_db=None,
    )
    caps = control.capabilities(handler)
    assert caps["api_version"] == "v1"
    assert caps["storage"]["available"] is True
    assert caps["identity"]["local"] is True
    assert caps["identity"]["oidc"] is False
    assert caps["ha"] is False
    assert "password" not in str(caps).lower()
    assert "token" not in str(caps).lower()


def test_setup_state_reports_admin_complete():
    handler = SimpleNamespace(
        storage=object(), auth=_Auth(), oidc=None, saml=None, tls=True,
    )
    state = control.setup_state(handler)
    assert state["complete"] is True
    assert next(s for s in state["steps"] if s["id"] == "admin")["state"] == "complete"


def test_restore_requires_explicit_confirmation_and_safe_id():
    with pytest.raises(ValueError):
        control.start_restore("admin", "abc123", "yes")
    with pytest.raises(ValueError):
        control.start_restore("admin", "--help", "RESTORE")
    with pytest.raises(ValueError):
        control.start_restore("admin", "../escape", "RESTORE")


def test_protection_config_never_persists_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(control, "BASE", tmp_path)
    monkeypatch.setattr(control, "CONFIG", tmp_path / "protection.json")
    monkeypatch.setattr(control, "REPO", tmp_path / "repo")
    result = control.save_protection({
        "target": {"kind": "s3", "secret_key": "must-not-persist"},
        "retention": {"daily": 7},
    })
    assert result["config"]["retention"]["daily"] == 7
    raw = (tmp_path / "protection.json").read_text()
    assert "must-not-persist" not in raw
