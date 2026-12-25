"""Identity lifecycle: deletion safeguards, validation and MFA invalidation."""
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from oculi import mfa
from oculi.auth import Auth


def _auth(tmp_path: Path) -> Auth:
    auth = Auth(tmp_path / "users.json")
    auth.add_user("admin", "admin-password", role="admin")
    auth.save_users()
    return auth


def test_delete_user_removes_account_sessions_and_tokens(tmp_path: Path):
    auth = _auth(tmp_path)
    auth.add_user("bob", "bob-password", role="viewer")
    auth.save_users()

    admin_token = auth.authenticate("admin", "admin-password")
    bob_token = auth.authenticate("bob", "bob-password")
    bob_api_token = auth.issue_token("bob")
    assert auth.session(bob_token)
    assert auth.session(bob_api_token)

    result = auth.delete_user("bob", actor="admin")
    assert result == {
        "username": "bob",
        "deleted": True,
        "sessions_revoked": 1,
    }
    assert auth.session(bob_token) is None
    assert auth.session(bob_api_token) is None
    assert auth.session(admin_token)["username"] == "admin"
    assert all(u["username"] != "bob" for u in auth.list_users())
    assert auth.authenticate("bob", "bob-password") is None

    # Deletion is durable and users.json remains private, parseable JSON.
    users_file = tmp_path / "users.json"
    assert stat.S_IMODE(users_file.stat().st_mode) == 0o600
    stored = json.loads(users_file.read_text())
    assert [u["username"] for u in stored] == ["admin"]
    reopened = Auth(users_file)
    assert all(u["username"] != "bob" for u in reopened.list_users())


def test_delete_user_protects_last_enabled_admin(tmp_path: Path):
    auth = _auth(tmp_path)
    with pytest.raises(ValueError, match="last enabled admin"):
        auth.delete_user("admin")
    assert auth.authenticate("admin", "admin-password")

    auth.add_user("admin2", "admin2-password", role="admin")
    auth.save_users()
    auth.delete_user("admin")
    with pytest.raises(ValueError, match="last enabled admin"):
        auth.delete_user("admin2")

    # Disabled admins do not satisfy the enabled-admin requirement, and can
    # themselves be deleted when another enabled admin remains.
    auth.add_user("admin3", "admin3-password", role="admin")
    auth.save_users()
    auth.set_disabled("admin2", True)
    auth.delete_user("admin2")
    with pytest.raises(ValueError, match="last enabled admin"):
        auth.delete_user("admin3")


def test_delete_user_refuses_self_delete(tmp_path: Path):
    auth = _auth(tmp_path)
    auth.add_user("admin2", "admin2-password", role="admin")
    auth.save_users()
    with pytest.raises(ValueError, match="own account"):
        auth.delete_user("admin", actor="admin")
    assert any(u["username"] == "admin" for u in auth.list_users())


def test_delete_user_validates_and_requires_existing_account(tmp_path: Path):
    auth = _auth(tmp_path)
    for invalid in ("", " admin", "admin ", "bad name", "x" * 201,
                    "line\nbreak"):
        with pytest.raises(ValueError):
            auth.delete_user(invalid)
    with pytest.raises(ValueError, match="no such user"):
        auth.delete_user("missing")


def test_user_input_validation(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    with pytest.raises(ValueError):
        auth.add_user("", "password", role="viewer")
    with pytest.raises(ValueError):
        auth.add_user("bad name", "password", role="viewer")
    with pytest.raises(ValueError):
        auth.add_user("x" * 201, "password", role="viewer")
    with pytest.raises(ValueError, match="role"):
        auth.add_user("alice", "password", role="root")
    with pytest.raises(ValueError, match="tenant"):
        auth.add_user("alice", "password", tenant="t" * 65)
    with pytest.raises(ValueError, match="tenant"):
        auth.add_user("alice", "password", tenant="tenant\nbreak")

    auth.add_user("alice@example.com", "password", role="analyst",
                  tenant="tenant-a")
    with pytest.raises(ValueError, match="role"):
        auth.update_user("alice@example.com", role="root")
    with pytest.raises(ValueError, match="tenant"):
        auth.update_user("alice@example.com", tenant="t" * 65)
    user = auth.scim_user("alice@example.com")
    assert user["role"] == "analyst" and user["tenant"] == "tenant-a"


def test_mfa_enrollment_returns_one_time_api_payload(tmp_path: Path):
    auth = _auth(tmp_path)
    token = auth.authenticate("admin", "admin-password")

    payload = auth.enroll_mfa("admin")
    assert payload["enabled"] is True
    assert payload["username"] == "admin"
    assert payload["provisioning_uri"].startswith("otpauth://totp/")
    assert payload["secret"] in payload["provisioning_uri"]
    assert len(payload["recovery_codes"]) == 10
    assert auth.session(token) is None

    status = auth.mfa_status("admin")
    assert status == {"enabled": True, "recovery_codes": 10}
    assert "secret" not in status

    # The one-time values are not returned again.
    with pytest.raises(ValueError, match="already enabled"):
        auth.enroll_mfa("admin")
    assert auth.authenticate_ex("admin", "admin-password")[0] == "mfa_required"

    stored = (tmp_path / "users.json").read_text()
    assert payload["secret"] in stored  # needed to verify future TOTP codes
    assert all(code not in stored for code in payload["recovery_codes"])
    assert "sha256:" in stored

    # A new process sees the enrolled state.
    reopened = Auth(tmp_path / "users.json")
    assert reopened.mfa_status("admin")["enabled"] is True


def test_mfa_rotation_and_disable_invalidate_sessions(tmp_path: Path):
    auth = _auth(tmp_path)
    secret, uri, codes = auth.enable_mfa("admin")
    assert uri.startswith("otpauth://totp/")
    assert codes

    token = auth.authenticate("admin", "admin-password", mfa.code_at(secret))
    assert token and auth.session(token)

    new_codes = auth.regenerate_recovery("admin")
    assert len(new_codes) == 10
    assert auth.session(token) is None

    # A new recovery code still works after rotation.
    token = auth.authenticate("admin", "admin-password", new_codes[0])
    assert token and auth.session(token)
    auth.disable_mfa("admin")
    assert auth.session(token) is None
    assert auth.mfa_status("admin") == {
        "enabled": False, "recovery_codes": 0}
    assert auth.authenticate_ex("admin", "admin-password")[0] == "ok"


def test_mfa_requires_enabled_state_for_disable_and_regenerate(tmp_path: Path):
    auth = _auth(tmp_path)
    with pytest.raises(ValueError, match="not enabled"):
        auth.disable_mfa("admin")
    with pytest.raises(ValueError, match="not enabled"):
        auth.regenerate_recovery("admin")
    with pytest.raises(ValueError, match="no such user"):
        auth.enroll_mfa("missing")


def test_external_login_does_not_inherit_a_local_admin_by_username(tmp_path: Path):
    auth = _auth(tmp_path)
    token = auth.external_login("admin", "viewer", "default",
                                subject="idp-subject-1")
    session = auth.session(token)
    assert session["username"] == "admin"
    assert session["role"] == "viewer"
    assert not auth.authorized(token, "user_manage")


def test_external_login_uses_explicit_scim_subject_mapping(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    auth.upsert_scim_user("alice", "analyst", "tenant-a",
                          external_id="idp-subject-alice")
    token = auth.external_login("alice@idp.example", "viewer", "default",
                                subject="idp-subject-alice")
    session = auth.session(token)
    assert session["username"] == "alice"
    assert session["role"] == "analyst"
    assert session["tenant"] == "tenant-a"

    auth.set_disabled("alice", True)
    with pytest.raises(ValueError, match="disabled"):
        auth.external_login("alice@idp.example", "viewer", "default",
                            subject="idp-subject-alice")


def test_last_enabled_admin_cannot_be_demoted_or_disabled(tmp_path: Path):
    auth = _auth(tmp_path)
    with pytest.raises(ValueError, match="last enabled admin"):
        auth.update_user("admin", role="analyst")
    with pytest.raises(ValueError, match="last enabled admin"):
        auth.set_disabled("admin", True)

    auth.add_user("admin2", "admin2-password", role="admin")
    auth.save_users()
    auth.update_user("admin", role="analyst")
    assert auth.scim_user("admin")["role"] == "analyst"
    with pytest.raises(ValueError, match="last enabled admin"):
        auth.set_disabled("admin2", True)


def test_add_user_requires_force_to_replace_an_account(tmp_path: Path):
    auth = _auth(tmp_path)
    with pytest.raises(ValueError, match="already exists"):
        auth.add_user("admin", "another-password", role="viewer")
    assert auth.authenticate("admin", "admin-password")
    auth.add_user("admin", "another-password", role="admin", replace=True)
    assert auth.authenticate("admin", "another-password")


def test_sessions_survive_a_restart_without_storing_tokens(tmp_path: Path):
    auth = _auth(tmp_path)
    token = auth.authenticate("admin", "admin-password")
    assert token

    sessions_file = tmp_path / "sessions.json"
    assert sessions_file.is_file()
    assert stat.S_IMODE(sessions_file.stat().st_mode) == 0o600
    assert token not in sessions_file.read_text()

    restarted = Auth(tmp_path / "users.json")
    assert restarted.session(token)["username"] == "admin"
    restarted.logout(token)
    assert Auth(tmp_path / "users.json").session(token) is None


def test_expired_persisted_session_is_dropped(tmp_path: Path):
    auth = Auth(tmp_path / "users.json", session_ttl=60)
    auth.add_user("admin", "admin-password", role="admin")
    auth.save_users()
    token = auth.authenticate("admin", "admin-password")
    sessions_file = tmp_path / "sessions.json"
    data = json.loads(sessions_file.read_text())
    for record in data.values():
        record["created"] = 0
    sessions_file.write_text(json.dumps(data))

    assert Auth(tmp_path / "users.json", session_ttl=60).session(token) is None


def test_mfa_is_not_enabled_until_confirmed(tmp_path: Path):
    auth = _auth(tmp_path)
    secret, uri, codes = auth.prepare_mfa("admin")
    assert uri.startswith("otpauth://totp/")
    assert secret and len(codes) >= 8
    # Preparing alone changes nothing: an aborted enrollment leaves no factor.
    assert auth.mfa_status("admin")["enabled"] is False
    assert auth.authenticate("admin", "admin-password")

    with pytest.raises(ValueError):
        auth.confirm_mfa("admin", "not-a-secret", codes)
    auth.confirm_mfa("admin", secret, codes)
    assert auth.mfa_status("admin")["enabled"] is True
    assert auth.authenticate_ex("admin", "admin-password")[0] == "mfa_required"
    with pytest.raises(ValueError):
        auth.confirm_mfa("admin", secret, codes)  # already enabled


def test_provisioning_qr_matches_the_encoded_matrix():
    qrcode = pytest.importorskip("qrcode")
    uri = mfa.provisioning_uri("admin", mfa.new_secret())
    expected = qrcode.QRCode(
        border=1, error_correction=qrcode.constants.ERROR_CORRECT_M)
    expected.add_data(uri)
    expected.make(fit=True)
    matrix = expected.get_matrix()
    rendered = mfa.provisioning_qr(uri).splitlines()
    assert len(rendered) == len(matrix)
    for line, row in zip(rendered, matrix):
        assert line.count("\x1b[40m") == sum(1 for cell in row if cell)
        assert line.count("\x1b[47m") == sum(1 for cell in row if not cell)


def test_external_login_keeps_a_disable_without_subject_mapping(tmp_path: Path):
    """Deprovisioning must not depend on SCIM setting externalId."""
    auth = _auth(tmp_path)
    auth.add_user("eve", "pw", role="viewer")
    auth.set_disabled("eve", True)
    with pytest.raises(ValueError, match="disabled"):
        auth.external_login("eve", "analyst", "default", subject="unmapped")


def test_role_change_invalidates_persisted_session(tmp_path: Path):
    """A role change applied by another process must drop a persisted session."""
    auth = _auth(tmp_path)
    auth.add_user("bob", "bob-password", role="viewer")
    auth.save_users()
    bob_token = auth.authenticate("bob", "bob-password")
    assert auth.session(bob_token)["role"] == "viewer"

    # Simulate the CLI/another process changing the role in users.json.
    other = Auth(tmp_path / "users.json")
    other.update_user("bob", role="admin")

    # The server re-reads users.json on the next access and must invalidate
    # the stale session rather than keep the previous (broader) role.
    assert auth.session(bob_token) is None


def test_tenant_change_invalidates_persisted_session(tmp_path: Path):
    auth = _auth(tmp_path)
    auth.add_user("bob", "bob-password", role="viewer", tenant="tenant-a")
    auth.save_users()
    bob_token = auth.authenticate("bob", "bob-password")
    assert auth.session(bob_token)["tenant"] == "tenant-a"

    other = Auth(tmp_path / "users.json")
    other.update_user("bob", tenant="tenant-b")
    assert auth.session(bob_token) is None


def test_disable_via_update_user_revokes_persistent_tokens(tmp_path: Path):
    """Disabling a user through update_user must revoke API tokens for good."""
    auth = _auth(tmp_path)
    auth.add_user("bob", "bob-password", role="viewer")
    auth.save_users()
    api_token = auth.issue_token("bob")
    assert auth.session(api_token)

    auth.update_user("bob", disabled=True)
    assert auth.session(api_token) is None

    # Re-enabling must not restore the revoked token.
    auth.update_user("bob", disabled=False)
    assert auth.session(api_token) is None


def test_mfa_enrollment_via_second_process_invalidates_persisted_session(tmp_path: Path):
    """CLI MFA enrollment (a separate process) must revoke existing sessions."""
    auth = _auth(tmp_path)
    token = auth.authenticate("admin", "admin-password")
    assert auth.session(token)

    other = Auth(tmp_path / "users.json")
    other.enable_mfa("admin")

    # The server detects the MFA change and must drop the old session so it
    # cannot keep authorizing without the second factor.
    assert auth.session(token) is None


def test_scim_subject_reassignment_revokes_old_subject_sessions(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    auth.upsert_scim_user("alice", "analyst", "tenant-a",
                          external_id="subject-old")
    token = auth.external_login("alice@idp.example", "viewer", "default",
                                subject="subject-old")
    assert auth.session(token)

    auth.upsert_scim_user("alice", "analyst", "tenant-a",
                          external_id="subject-new")
    assert auth.session(token) is None
