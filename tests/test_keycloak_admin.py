"""Keycloak SSO administrator guard tests."""
from __future__ import annotations

from oculi.keycloak_admin import last_admin_blocked

ADMINS = {"admin@example.com"}


def test_blocks_removing_last_sso_admin():
    target = {"id": "1", "email": "admin@example.com", "enabled": True}
    assert last_admin_blocked(target, ADMINS, 0, [target]) is True


def test_allows_removal_when_local_admin_exists():
    target = {"id": "1", "email": "admin@example.com", "enabled": True}
    assert last_admin_blocked(target, ADMINS, 1, [target]) is False


def test_allows_removal_when_another_sso_admin_exists():
    target = {"id": "1", "email": "admin@example.com", "enabled": True}
    other = {"id": "2", "email": "admin@example.com", "enabled": True}
    assert last_admin_blocked(target, ADMINS, 0, [target, other]) is False


def test_non_admin_or_disabled_target_is_not_blocked():
    viewer = {"id": "1", "email": "viewer@example.com", "enabled": True}
    disabled = {"id": "2", "email": "admin@example.com", "enabled": False}
    assert last_admin_blocked(viewer, ADMINS, 0, [viewer]) is False
    assert last_admin_blocked(disabled, ADMINS, 0, [disabled]) is False


def test_logout_user_posts_to_the_session_endpoint(monkeypatch):
    from oculi.keycloak_admin import KeycloakAdmin

    calls = []
    admin = KeycloakAdmin.__new__(KeycloakAdmin)
    monkeypatch.setattr(admin, "_request",
                        lambda method, path: calls.append((method, path)))
    admin.logout_user("abc-123")
    assert calls == [("POST", "/users/abc-123/logout")]
