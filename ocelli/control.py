"""Small, typed control-plane primitives for the Ocelli UI.

The HTTP layer deliberately does not shell out directly.  This module owns
allowlisted protection operations (backup/verify/staging restore), keeps their
job state, and exposes capability/protection status without returning secrets.
It is intentionally small; the product can replace the in-process job manager
with a durable worker without changing the API contract.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

HOME = Path.home()
BASE = HOME / ".local" / "state" / "ocelli-backup"
REPO = BASE / "repo"
PASSWORD = BASE / "password"
CONFIG = HOME / ".local" / "state" / "ocelli" / "control" / "protection.json"
RESTIC = HOME / ".local" / "bin" / "restic"
BACKUP_SCRIPT = HOME / ".local" / "bin" / "ocelli-backup"
RESTORE_ROOT = Path("/var/tmp") / "ocelli-restore"

_DEFAULT_PROTECTION = {
    "target": {"kind": "local", "path": str(REPO)},
    "schedule": {"enabled": True, "at": "03:30"},
    "retention": {"daily": 14, "weekly": 8, "monthly": 12},
    "offsite": {"configured": False, "kind": None},
}


def _env() -> dict[str, str]:
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = str(REPO)
    env["RESTIC_PASSWORD_FILE"] = str(PASSWORD)
    env["RESTIC_COMPRESSION"] = "max"
    env["RESTIC_CACHE_DIR"] = "/tmp/ocelli-restic-cache"
    return env


class Jobs:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def create(self, kind: str, actor: str, runner) -> dict[str, Any]:
        job_id = uuid.uuid4().hex[:16]
        now = time.time()
        record = {
            "id": job_id, "kind": kind, "actor": actor,
            "state": "queued", "progress": 0,
            "message": "queued", "created": now, "updated": now,
        }
        with self._lock:
            self._jobs[job_id] = record
            # Keep the control surface bounded in a long-running process.
            if len(self._jobs) > 100:
                for old in sorted(self._jobs.values(),
                                  key=lambda x: x["created"])[:20]:
                    self._jobs.pop(old["id"], None)

        def work() -> None:
            self._set(job_id, state="running", progress=5,
                      message="running")
            try:
                result = runner()
                self._set(job_id, state="succeeded", progress=100,
                          message="complete", result=result,
                          finished=time.time())
            except Exception as exc:  # noqa: BLE001
                self._set(job_id, state="failed", progress=100,
                          message=str(exc)[:500], finished=time.time())

        threading.Thread(target=work, daemon=True,
                         name=f"ocelli-job-{kind}").start()
        return dict(record)

    def _set(self, job_id: str, **values: Any) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.update(values)
            job["updated"] = time.time()

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None


JOBS = Jobs()


def _read_protection() -> dict[str, Any]:
    if not CONFIG.exists():
        return json.loads(json.dumps(_DEFAULT_PROTECTION))
    try:
        data = json.loads(CONFIG.read_text())
        if isinstance(data, dict):
            out = json.loads(json.dumps(_DEFAULT_PROTECTION))
            for key in ("target", "schedule", "retention", "offsite"):
                if isinstance(data.get(key), dict):
                    out[key].update(data[key])
            return out
    except (OSError, json.JSONDecodeError):
        pass
    return json.loads(json.dumps(_DEFAULT_PROTECTION))


def _write_protection(data: dict[str, Any]) -> dict[str, Any]:
    current = _read_protection()
    for key in ("target", "schedule", "retention", "offsite"):
        if isinstance(data.get(key), dict):
            current[key].update(data[key])
    # Deliberately do not accept credentials here.  S3/SMB secrets must be
    # written through the secret broker, not stored in this JSON file.
    current["target"].pop("password", None)
    current["target"].pop("secret", None)
    current["target"].pop("access_key", None)
    current["target"].pop("secret_key", None)
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(current, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG)
    return current


def _restic_snapshots() -> list[dict[str, Any]]:
    if not RESTIC.is_file() or not REPO.exists():
        return []
    try:
        proc = subprocess.run(
            [str(RESTIC), "snapshots", "--json", "--no-cache", "--no-lock"],
            env=_env(), capture_output=True, text=True, timeout=30,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            print(f"ocelli: restic snapshots failed: {proc.stderr[-500:]}",
                  file=sys.stderr)
            return []
        rows = json.loads(proc.stdout or "[]")
        out = []
        for row in reversed(rows[-20:]):
            out.append({
                "id": row.get("short_id") or row.get("id"),
                "time": row.get("time"),
                "hostname": row.get("hostname"),
                "paths": row.get("paths") or [],
                "size": row.get("summary", {}).get("total_bytes_processed")
                        if isinstance(row.get("summary"), dict) else None,
            })
        return out
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"ocelli: restic snapshots unavailable: {exc}",
              file=sys.stderr)
        return []


def capabilities(handler) -> dict[str, Any]:
    """Return non-secret capability state for the UI and setup wizard."""
    storage_cls = type(getattr(handler, "storage", None)).__name__.lower()
    if "postgres" in storage_cls:
        storage = "postgres"
    elif "sqlite" in storage_cls:
        storage = "sqlite"
    else:
        storage = storage_cls or "unknown"
    auth = getattr(handler, "auth", None)
    local_auth = bool(auth and getattr(auth, "has_users", False))
    oidc = getattr(handler, "oidc", None)
    saml = getattr(handler, "saml", None)
    if ((oidc and oidc.cfg.get("disable_local"))
            or (saml and saml.cfg.get("disable_local"))):
        local_auth = False
    tpm = Path("/dev/tpmrm0").exists()
    offsite = bool(os.environ.get("OCELLI_BACKUP_REMOTE"))
    return {
        "api_version": "v1",
        "storage": {"backend": storage, "available": bool(storage)},
        "backup": {
            "local": REPO.exists(),
            "offsite": offsite,
            "targets": ["local", "usb", "smb", "s3"],
            "schedule": True,
            "restore": True,
        },
        "seal": {"tpm2": tpm, "shamir": True, "hardware_backed": tpm},
        "identity": {
            "local": local_auth,
            "local_breakglass": bool(auth and getattr(auth, "has_users", False)),
            "oidc": bool(oidc),
            "saml": bool(saml),
        },
        "ha": False,
        "web": True,
        "geoip": bool(getattr(handler, "geoip_db", None)),
        "offline": True,
    }


def setup_state(handler) -> dict[str, Any]:
    auth = getattr(handler, "auth", None)
    users = auth.list_users() if auth and getattr(auth, "has_users", False) else []
    return {
        "complete": bool(users),
        "steps": [
            {"id": "system", "state": "complete"},
            {"id": "admin", "state": "complete" if users else "pending"},
            {"id": "tls", "state": "complete" if getattr(handler, "tls", False) else "pending"},
            {"id": "data", "state": "complete" if bool(getattr(handler, "storage", None)) else "pending"},
            {"id": "protection", "state": "configured" if REPO.exists() else "optional"},
        ],
    }


def protection() -> dict[str, Any]:
    snaps = _restic_snapshots()
    config = _read_protection()
    config["offsite"]["configured"] = bool(os.environ.get("OCELLI_BACKUP_REMOTE"))
    return {
        "config": config,
        "status": {
            "password_set": PASSWORD.exists(),
            "repo_present": REPO.exists(),
            "snapshots": len(snaps),
            "last_backup": snaps[0]["time"] if snaps else None,
            "last_snapshot": snaps[0]["id"] if snaps else None,
            "offsite": config["offsite"]["configured"],
        },
        "snapshots": snaps,
        "warning": None if config["offsite"]["configured"] else
                   "Local backup only. Configure an off-site target.",
    }


def save_protection(payload: dict[str, Any]) -> dict[str, Any]:
    return {"config": _write_protection(payload)}


def job(job_id: str) -> dict[str, Any] | None:
    return JOBS.get(job_id)


def start_backup(actor: str) -> dict[str, Any]:
    # The server unit is deliberately confined (ProtectHome=read-only).  The
    # backup unit owns the writable staging/repository paths, so trigger that
    # unit rather than running the script under the web server's sandbox.
    if not BACKUP_SCRIPT.is_file():
        raise RuntimeError("backup engine is not installed")
    return JOBS.create("backup", actor, lambda: subprocess.run(
        ["systemctl", "--user", "start", "--wait", "ocelli-backup.service"],
        capture_output=True, text=True, timeout=7200, check=True,
    ).stdout[-4000:])


def start_verify(actor: str) -> dict[str, Any]:
    if not RESTIC.is_file():
        raise RuntimeError("restic is not installed")
    return JOBS.create("verify", actor, lambda: subprocess.run(
        [str(RESTIC), "check", "--read-data-subset=10%", "--no-cache", "--no-lock"],
        env=_env(), capture_output=True, text=True, timeout=1800, check=True,
        stdin=subprocess.DEVNULL,
    ).stdout[-4000:])


def start_restore(actor: str, snapshot: str, confirm: str) -> dict[str, Any]:
    if confirm != "RESTORE":
        raise ValueError("type RESTORE to confirm a staging restore")
    if (not snapshot or snapshot.startswith("-")
            or any(c not in "abcdefghijklmnopqrstuvwxyz"
                   "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
                   for c in snapshot)):
        raise ValueError("invalid snapshot id")
    if not RESTIC.is_file():
        raise ValueError("restic is not installed")
    target = RESTORE_ROOT / uuid.uuid4().hex[:12]
    target.mkdir(parents=True, exist_ok=True)
    helper = HOME / ".local" / "bin" / "ocelli-restore-staging"
    if not helper.is_file():
        raise ValueError("staging restore helper is not installed")
    unit = "ocelli-restore-" + uuid.uuid4().hex[:12]

    def _restore() -> str:
        proc = subprocess.run(
            ["systemd-run", "--user", "--wait", "--collect", "--pipe",
             "--unit", unit, str(helper), snapshot, str(target)],
            capture_output=True, text=True, timeout=3600,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout or
                                "restore failed").strip()[-1200:])
        return (proc.stdout or "")[-4000:]

    return JOBS.create("restore-staging", actor, _restore)
