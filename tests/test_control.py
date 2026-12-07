"""Control-plane contracts and protection safety checks."""
from __future__ import annotations

import json
import stat
import time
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


def _wait_for_job(jobs, job_id, states=("succeeded", "failed"), timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = jobs.get(job_id)
        if job and job["state"] in states:
            return job
        time.sleep(0.01)
    raise AssertionError(f"job {job_id} did not reach {states}: {jobs.get(job_id)}")


def test_jobs_persist_history_across_instances(tmp_path):
    path = tmp_path / "control" / "jobs.json"
    jobs = control.Jobs(path)
    created = jobs.create("backup", "admin", lambda: "backup output")
    assert created["state"] == "queued"
    done = _wait_for_job(jobs, created["id"])
    assert done["state"] == "succeeded"
    assert done["progress"] == 100
    assert done["result"] == "backup output"
    assert done["finished"] >= done["created"]

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    payload = json.loads(path.read_text())
    assert payload["version"] == 1
    assert payload["jobs"][0]["id"] == created["id"]

    # A fresh process (new Jobs instance) sees the completed record.
    reopened = control.Jobs(path)
    persisted = reopened.get(created["id"])
    assert persisted is not None
    assert persisted["state"] == "succeeded"
    assert persisted["kind"] == "backup"
    assert persisted["actor"] == "admin"
    assert persisted["result"] == "backup output"


def test_jobs_recover_interrupted_queued_and_running_on_startup(tmp_path):
    path = tmp_path / "jobs.json"
    now = time.time()
    path.write_text(json.dumps({
        "version": 1,
        "jobs": [
            {"id": "a" * 16, "kind": "backup", "actor": "admin",
             "state": "running", "progress": 5, "message": "running",
             "created": now - 20, "updated": now - 10},
            {"id": "b" * 16, "kind": "restore-staging", "actor": "admin",
             "state": "queued", "progress": 0, "message": "queued",
             "created": now - 5, "updated": now - 5},
            {"id": "c" * 16, "kind": "verify", "actor": "admin",
             "state": "succeeded", "progress": 100, "message": "complete",
             "created": now - 40, "updated": now - 30,
             "result": "ok", "finished": now - 30},
        ],
    }))

    jobs = control.Jobs(path)
    for job_id in ("a" * 16, "b" * 16):
        job = jobs.get(job_id)
        assert job["state"] == "failed"
        assert job["interrupted"] is True
        assert "restart" in job["message"].lower()
        assert job["finished"] >= now
    ok = jobs.get("c" * 16)
    assert ok["state"] == "succeeded" and ok["result"] == "ok"

    # Recovery is idempotent: a second startup preserves the failed history.
    again = control.Jobs(path)
    assert again.get("a" * 16)["state"] == "failed"
    assert again.get("a" * 16)["interrupted"] is True


def test_jobs_are_bounded_and_prune_oldest_finished(tmp_path):
    path = tmp_path / "jobs.json"
    jobs = control.Jobs(path, max_jobs=3)
    created = []
    for i in range(6):
        job_id = jobs.create(
            "verify", "admin", lambda i=i: f"result-{i}")["id"]
        _wait_for_job(jobs, job_id)
        created.append(job_id)
    jobs.prune()

    kept = jobs.list(limit=100)
    assert len(kept) == 3
    kept_ids = {job["id"] for job in kept}
    assert created[-1] in kept_ids
    assert created[0] not in kept_ids
    assert all(job["state"] in ("succeeded", "failed") for job in kept)
    assert len(json.loads(path.read_text())["jobs"]) == 3


def test_offsite_green_requires_matching_success_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(control, "BASE", tmp_path)
    monkeypatch.setattr(control, "REPO", tmp_path / "repo")
    monkeypatch.setattr(control, "PASSWORD", tmp_path / "password")
    monkeypatch.setattr(control, "CONFIG", tmp_path / "protection.json")
    monkeypatch.setattr(control, "OFFSITE_MARKER", tmp_path / "offsite-ok.json")
    monkeypatch.delenv("OCELLI_BACKUP_REMOTE", raising=False)
    target = {
        "kind": "s3", "endpoint": "https://s3.example.invalid",
        "bucket": "ocelli-backups", "prefix": "siem/",
        "access_key_id": "AKIATEST",
    }
    control.save_protection({
        "target": target, "offsite": {"intended": True, "kind": "s3"},
    })
    assert control.protection()["config"]["offsite"]["configured"] is False

    (tmp_path / "offsite-ok.json").write_text(json.dumps({
        "ok": True, "kind": "s3", "target": control._offsite_signature(target),
        "finished": 123,
    }))
    state = control.protection()
    assert state["config"]["offsite"]["configured"] is True
    assert state["status"]["offsite_last_copy"] == 123

    control.save_protection({
        "target": {**target, "bucket": "different"},
        "offsite": {"intended": True, "kind": "s3"},
    })
    assert control.protection()["config"]["offsite"]["configured"] is False


def test_offsite_env_intent_is_not_green_without_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(control, "BASE", tmp_path)
    monkeypatch.setattr(control, "REPO", tmp_path / "repo")
    monkeypatch.setattr(control, "PASSWORD", tmp_path / "password")
    monkeypatch.setattr(control, "CONFIG", tmp_path / "protection.json")
    monkeypatch.setattr(control, "OFFSITE_MARKER", tmp_path / "offsite-ok.json")
    monkeypatch.setenv("OCELLI_BACKUP_REMOTE", "remote:backups")
    control.save_protection({"target": {"kind": "local", "path": str(tmp_path)}})
    state = control.protection()
    assert state["config"]["offsite"]["configured"] is False
    assert state["warning"].startswith("Local backup only")


def test_live_restore_status_reads_durable_result(tmp_path, monkeypatch):
    result = tmp_path / "live-restore" / "result.json"
    result.parent.mkdir(parents=True)
    result.write_text(json.dumps({
        "ok": True, "state": "succeeded", "snapshot": "abc123",
        "finished": 123, "verification": {"events": 10},
        "pre_cutover_db": "ocelli_pre_live_x",
    }))
    monkeypatch.setattr(control, "LIVE_RESTORE_RESULT", result)
    monkeypatch.setattr(control, "LIVE_RESTORE_HELPER", tmp_path / "missing")
    from ocelli import maintenance
    monkeypatch.setattr(maintenance, "FILE", tmp_path / "maintenance.json")
    state = control.live_restore_status()
    assert state["state"] == "succeeded"
    assert state["ok"] is True
    assert state["snapshot"] == "abc123"
    assert state["available"] is False
    assert state["maintenance"]["enabled"] is False


def test_live_restore_start_requires_phrase_and_helper(tmp_path, monkeypatch):
    with pytest.raises(ValueError):
        control.start_live_restore("admin", "abc123", "RESTORE")
    with pytest.raises(ValueError):
        control.start_live_restore("admin", "../escape", "LIVE-RESTORE")
    monkeypatch.setattr(control, "LIVE_RESTORE_HELPER", tmp_path / "missing")
    with pytest.raises(RuntimeError):
        control.start_live_restore("admin", "abc123", "LIVE-RESTORE")


def test_capabilities_do_not_overreport_missing_backup_helpers(tmp_path, monkeypatch):
    monkeypatch.setattr(control, "BACKUP_SCRIPT", tmp_path / "missing-backup")
    monkeypatch.setattr(control, "LIVE_RESTORE_HELPER", tmp_path / "missing-restore")
    handler = SimpleNamespace(
        storage=object(), auth=_Auth(), oidc=None, saml=None,
        tls=True, geoip_db=None,
    )
    caps = control.capabilities(handler)
    assert caps["backup"]["schedule"] is False
    assert caps["backup"]["restore"] is False
