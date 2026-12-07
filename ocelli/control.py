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
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from . import maintenance
from . import protectionsecrets

try:  # POSIX advisory locking; the fallback is thread-only.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

HOME = Path.home()


def _state_dir() -> Path:
    """Match ``ocelli init``'s XDG/AppData state-directory default."""
    if os.name == "nt":
        base = (os.environ.get("LOCALAPPDATA")
                or os.environ.get("APPDATA") or str(HOME))
    else:
        base = (os.environ.get("XDG_STATE_HOME")
                or str(HOME / ".local" / "state"))
    return Path(base) / "ocelli"


BASE = HOME / ".local" / "state" / "ocelli-backup"
REPO = BASE / "repo"
PASSWORD = BASE / "password"
STATE = _state_dir()
CONTROL = STATE / "control"
CONFIG = CONTROL / "protection.json"
JOBS_FILE = CONTROL / "jobs.json"
OFFSITE_MARKER = BASE / "offsite-ok.json"
LIVE_RESTORE_DIR = BASE / "live-restore"
LIVE_RESTORE_RESULT = LIVE_RESTORE_DIR / "result.json"
LIVE_RESTORE_HELPER = HOME / ".local" / "bin" / "ocelli-restore-live"
RESTIC = HOME / ".local" / "bin" / "restic"
BACKUP_SCRIPT = HOME / ".local" / "bin" / "ocelli-backup"
RESTORE_ROOT = Path("/var/tmp") / "ocelli-restore"

_DEFAULT_PROTECTION = {
    "target": {"kind": "local", "path": str(REPO)},
    "schedule": {"enabled": True, "at": "03:30"},
    "retention": {"daily": 14, "weekly": 8, "monthly": 12},
    "offsite": {"configured": False, "kind": None},
}


_SECRET_KEYS = frozenset({
    "password", "passwd", "secret", "secret_key", "access_key",
    "session_token", "credentials", "token", "private_key",
})
_TARGET_KINDS = frozenset({"local", "usb", "smb", "s3"})
_OFFSITE_KINDS = frozenset({"none", "smb", "s3", "usb"})


def _strip_secret_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _strip_secret_keys(item)
                for key, item in value.items()
                if str(key).lower() not in _SECRET_KEYS}
    if isinstance(value, list):
        return [_strip_secret_keys(item) for item in value]
    return value


def _env() -> dict[str, str]:
    env = os.environ.copy()
    env["RESTIC_REPOSITORY"] = str(REPO)
    env["RESTIC_PASSWORD_FILE"] = str(PASSWORD)
    env["RESTIC_COMPRESSION"] = "max"
    env["RESTIC_CACHE_DIR"] = "/tmp/ocelli-restic-cache"
    return env


def _target_for_response(target: dict[str, Any]) -> dict[str, Any]:
    out = _strip_secret_keys(dict(target))
    kind = str(out.get("kind", "local")).lower()
    out["kind"] = kind if kind in _TARGET_KINDS else "local"
    if out["kind"] == "smb":
        out["has_password"] = protectionsecrets.status("smb")["password"]
    elif out["kind"] == "s3":
        out["has_secret_key"] = protectionsecrets.status("s3")["secret_key"]
    return out


def _offsite_signature(target: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": "s3",
        "endpoint": str(target.get("endpoint") or ""),
        "bucket": str(target.get("bucket") or ""),
        "prefix": str(target.get("prefix") or target.get("path") or ""),
        "access_key_id": str(target.get("access_key_id") or ""),
    }


def _offsite_marker(target: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        marker = json.loads(OFFSITE_MARKER.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(marker, dict) or marker.get("ok") is not True:
        return {}
    if target is not None and marker.get("target") != _offsite_signature(target):
        return {}
    return marker


def _offsite_configured(target: dict[str, Any] | None = None) -> bool:
    # An environment variable is only intent.  Green requires a marker written
    # by the off-site copy helper after a successful copy.
    return bool(_offsite_marker(target))


def _secure_s3_endpoint(endpoint: str) -> str:
    endpoint = str(endpoint or "").strip().rstrip("/")
    if not endpoint.lower().startswith(("http://", "https://")):
        endpoint = "https://" + endpoint
    parsed = urlsplit(endpoint)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host not in (
            "localhost", "127.0.0.1", "::1"):
        raise ValueError("S3 endpoint must use HTTPS outside loopback")
    return endpoint


def _s3_repository(target: dict[str, Any]) -> str:
    endpoint = _secure_s3_endpoint(str(target.get("endpoint") or ""))
    bucket = str(target.get("bucket") or "").strip()
    prefix = str(target.get("prefix") or target.get("path") or "").strip("/")
    if not endpoint or not bucket:
        raise ValueError("S3 endpoint and bucket are required")
    return f"s3:{endpoint}/{bucket}" + (f"/{prefix}" if prefix else "")


def test_target(target: dict[str, Any] | None = None) -> dict[str, Any]:
    """Test a protection target without mutating it.

    Local/USB paths are checked on disk.  S3 uses restic's native client to
    contact the configured repository; an uninitialised repository is reported
    as reachable but not ready.  SMB needs an OS mount and therefore degrades
    explicitly instead of pretending a file share is a repository.
    """
    configured = _read_protection()["target"]
    candidate = dict(configured)
    if isinstance(target, dict):
        candidate.update(_strip_secret_keys(target))
    kind = str(candidate.get("kind") or "local").lower()
    if kind not in _TARGET_KINDS:
        raise ValueError("target.kind must be local, usb, smb, or s3")
    if kind == "local":
        path = Path(str(candidate.get("path") or REPO))
        if path.exists():
            return {"ok": True, "kind": "local", "message": "local repository is present"}
        return {"ok": False, "kind": "local", "error": "local repository is not present"}
    if kind == "usb":
        path = Path(str(candidate.get("path") or ""))
        if not str(candidate.get("path") or ""):
            raise ValueError("USB target path is required")
        if path.exists():
            return {"ok": True, "kind": "usb", "message": "USB target is present"}
        return {"ok": False, "kind": "usb", "error": "USB target path is not present"}
    if kind == "smb":
        raise NotImplementedError(
            "SMB off-site transport requires an OS-mounted share; mount it "
            "and configure a local restic repository on that mount")
    credentials = protectionsecrets.get("s3")
    secret = credentials.get("secret_key")
    access_key = str(candidate.get("access_key_id") or "").strip()
    if not secret or not access_key:
        raise ValueError("S3 access key ID and write-only secret key are required")
    if not RESTIC.is_file():
        raise RuntimeError("restic is not installed")
    env = _env()
    env["AWS_ACCESS_KEY_ID"] = access_key
    env["AWS_SECRET_ACCESS_KEY"] = secret
    region = str(candidate.get("region") or "").strip()
    if region:
        env["AWS_DEFAULT_REGION"] = region
    repository = _s3_repository(candidate)
    try:
        proc = subprocess.run(
            [str(RESTIC), "snapshots", "--json", "--no-cache", "--no-lock"],
            env={**env, "RESTIC_REPOSITORY": repository},
            capture_output=True, text=True, timeout=30,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "kind": "s3", "error": f"S3 test failed: {exc}"}
    if proc.returncode == 0:
        return {"ok": True, "kind": "s3", "message": "S3 repository is reachable"}
    detail = (proc.stderr or proc.stdout or "").strip()[-500:]
    if "repository does not exist" in detail.lower():
        return {"ok": True, "kind": "s3", "initialized": False,
                "message": "S3 endpoint is reachable; the repository is not initialised yet"}
    return {"ok": False, "kind": "s3", "error": f"S3 test failed: {detail}"}


_JOB_STATES = frozenset({"queued", "running", "succeeded", "failed"})
_INTERRUPTED_MESSAGE = "interrupted by server restart before completion"
_MAX_RESULT_CHARS = 8000


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        value = str(value)
    return value[:limit]


def _bounded_json(value: Any, limit: int = _MAX_RESULT_CHARS) -> Any:
    """Keep persisted results JSON-serialisable and bounded."""
    try:
        encoded = json.dumps(value, default=str)
    except (TypeError, ValueError):
        return _text(repr(value), limit)
    if len(encoded) > limit:
        return encoded[:limit] + "...[truncated]"
    return value


def _timestamp(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _normalize_job(row: Any) -> dict[str, Any] | None:
    """Validate a persisted row; drop unknown fields and unsafe values."""
    if not isinstance(row, dict):
        return None
    job_id = _text(row.get("id", ""), 64)
    if not job_id or any(
            c not in "abcdefghijklmnopqrstuvwxyz"
                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
            for c in job_id):
        return None
    state = str(row.get("state") or "")
    if state not in _JOB_STATES:
        state = "failed"
    try:
        progress = max(0, min(100, int(row.get("progress", 0))))
    except (TypeError, ValueError):
        progress = 0
    record: dict[str, Any] = {
        "id": job_id,
        "kind": _text(row.get("kind", "unknown"), 64) or "unknown",
        "actor": _text(row.get("actor", ""), 200),
        "state": state,
        "progress": progress,
        "message": _text(row.get("message", ""), 500),
        "created": _timestamp(row.get("created")),
        "updated": _timestamp(row.get("updated")),
    }
    if "result" in row:
        record["result"] = _bounded_json(row["result"])
    if row.get("error") is not None:
        record["error"] = _text(row["error"], 500)
    if row.get("finished") is not None:
        record["finished"] = _timestamp(row["finished"])
    if row.get("interrupted") is True:
        record["interrupted"] = True
    return record


class Jobs:
    """Durable, bounded job history stored as a private JSON file.

    The public contract (``create``/``get`` plus the ``JOBS`` singleton) is
    unchanged.  Writes are atomic and serialised with a process lock and an
    advisory file lock so a CLI or a second process cannot clobber history.
    Jobs left ``queued``/``running`` by a previous process are marked failed on
    load: no orphaned job can report progress forever after a restart.
    """

    def __init__(self, path: str | Path | None = None,
                 max_jobs: int = 100, recover: bool = True) -> None:
        self.path = Path(path) if path else JOBS_FILE
        self.max_jobs = max(1, int(max_jobs))
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._seen_mtime_ns: int | None = None
        self._jobs = self._read()
        if recover:
            self._recover_interrupted()

    # -- persistence -----------------------------------------------------

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        if fcntl is None:
            yield
            return
        lock_path = self.path.with_name(self.path.name + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(lock_path.parent, 0o700)
        except OSError:
            pass
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                os.chmod(lock_path, 0o600)
            except OSError:
                pass
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read(self) -> dict[str, dict[str, Any]]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self._seen_mtime_ns = None
            return {}
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ocelli: cannot read job store {self.path}: {exc}",
                  file=sys.stderr)
            return {}
        if isinstance(raw, dict):
            rows = raw.get("jobs")
        elif isinstance(raw, list):
            rows = raw
        else:
            rows = None
        if not isinstance(rows, list):
            print(f"ocelli: ignoring malformed job store {self.path}",
                  file=sys.stderr)
            return {}
        jobs: dict[str, dict[str, Any]] = {}
        for row in rows:
            job = _normalize_job(row)
            if job is not None:
                jobs[job["id"]] = job
        try:
            self._seen_mtime_ns = self.path.stat().st_mtime_ns
        except OSError:
            self._seen_mtime_ns = None
        return jobs

    def _write(self, jobs: dict[str, dict[str, Any]]) -> None:
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        payload = {
            "version": 1,
            "jobs": sorted(jobs.values(), key=lambda x: x["created"]),
        }
        tmp = parent / f".{self.path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
            try:
                dir_fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
            self._seen_mtime_ns = self.path.stat().st_mtime_ns
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass

    def _refresh_locked(self) -> None:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError:
            return
        if self._seen_mtime_ns is not None and mtime == self._seen_mtime_ns:
            return
        self._jobs = self._read()

    def _mutate(self, change) -> bool:
        """Apply ``change(jobs) -> bool`` under both locks; persist on change."""
        with self._lock:
            with self._file_lock():
                jobs = self._read()
                changed = bool(change(jobs))
                if changed:
                    self._prune_locked(jobs)
                    self._write(jobs)
                self._jobs = jobs
                return changed

    def _prune_locked(self, jobs: dict[str, dict[str, Any]]) -> int:
        removed = 0
        overflow = len(jobs) - self.max_jobs
        if overflow <= 0:
            return 0
        # Only finished jobs are discarded, oldest first.  Queued/running
        # jobs must stay visible while a worker owns them; a burst of active
        # jobs may temporarily exceed the history bound.
        terminal = sorted(
            (j for j in jobs.values()
             if j["state"] in ("succeeded", "failed")),
            key=lambda x: x["created"],
        )
        for job in terminal[:overflow]:
            jobs.pop(job["id"], None)
            removed += 1
        return removed

    def _recover_interrupted(self) -> None:
        def change(jobs: dict[str, dict[str, Any]]) -> bool:
            interrupted = [j for j in jobs.values()
                           if j["state"] in ("queued", "running")]
            if not interrupted:
                return False
            now = time.time()
            for job in interrupted:
                job["state"] = "failed"
                job["message"] = _INTERRUPTED_MESSAGE
                job["error"] = _INTERRUPTED_MESSAGE
                job["interrupted"] = True
                job["finished"] = now
                job["updated"] = now
            return True

        self._mutate(change)

    def prune(self) -> int:
        """Drop the oldest records beyond ``max_jobs``; return removed count."""
        with self._lock:
            with self._file_lock():
                jobs = self._read()
                removed = self._prune_locked(jobs)
                if removed:
                    self._write(jobs)
                self._jobs = jobs
                return removed

    # -- public API ------------------------------------------------------

    def create(self, kind: str, actor: str, runner) -> dict[str, Any]:
        job_id = uuid.uuid4().hex[:16]
        now = time.time()
        record = {
            "id": job_id, "kind": _text(kind, 64) or "unknown",
            "actor": _text(actor, 200),
            "state": "queued", "progress": 0,
            "message": "queued", "created": now, "updated": now,
        }

        def change(jobs: dict[str, dict[str, Any]]) -> bool:
            jobs[job_id] = dict(record)
            return True

        self._mutate(change)

        def work() -> None:
            self._set(job_id, state="running", progress=5,
                      message="running")
            try:
                result = runner()
                self._set(job_id, state="succeeded", progress=100,
                          message="complete", result=_bounded_json(result),
                          finished=time.time())
            except Exception as exc:  # noqa: BLE001
                message = _text(str(exc) or exc.__class__.__name__, 500)
                self._set(job_id, state="failed", progress=100,
                          message=message, error=message,
                          finished=time.time())

        threading.Thread(target=work, daemon=True,
                         name=f"ocelli-job-{record['kind']}").start()
        return dict(record)

    def _set(self, job_id: str, **values: Any) -> None:
        now = time.time()
        clean: dict[str, Any] = {}
        if "state" in values:
            state = str(values["state"])
            if state not in _JOB_STATES:
                raise ValueError(f"invalid job state: {state}")
            clean["state"] = state
        if "progress" in values:
            try:
                clean["progress"] = max(0, min(100, int(values["progress"])))
            except (TypeError, ValueError):
                clean["progress"] = 0
        if "message" in values:
            clean["message"] = _text(values["message"], 500)
        if "error" in values:
            clean["error"] = _text(values["error"], 500)
        if "result" in values:
            clean["result"] = _bounded_json(values["result"])
        if "finished" in values:
            clean["finished"] = _timestamp(values["finished"], now)
        if "interrupted" in values:
            clean["interrupted"] = bool(values["interrupted"])

        def change(jobs: dict[str, dict[str, Any]]) -> bool:
            job = jobs.get(job_id)
            if job is None:
                return False
            job.update(clean)
            job["updated"] = now
            return True

        self._mutate(change)

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._refresh_locked()
            job = self._jobs.get(job_id)
            return dict(job) if job else None

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return newest job records first (bounded, non-secret)."""
        limit = max(0, min(100, int(limit)))
        with self._lock:
            self._refresh_locked()
            rows = sorted(self._jobs.values(),
                          key=lambda x: x["created"], reverse=True)
            return [dict(job) for job in rows[:limit]]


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
    # Deliberately do not accept credentials or client-asserted off-site
    # state here.  S3/SMB secrets go through the write-only credential store.
    current["target"] = _strip_secret_keys(current["target"])
    current["target"].pop("has_password", None)
    current["target"].pop("has_secret_key", None)
    kind = str(current["target"].get("kind") or "local").lower()
    if kind not in _TARGET_KINDS:
        raise ValueError("target.kind must be local, usb, smb, or s3")
    current["target"]["kind"] = kind
    offsite = current.get("offsite")
    if isinstance(offsite, dict):
        kind = str(offsite.get("kind") or "none").lower()
        offsite["kind"] = kind if kind in _OFFSITE_KINDS else "none"
        offsite["configured"] = False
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
    offsite = _offsite_configured(_read_protection()["target"])
    schedule_available = bool(
        BACKUP_SCRIPT.is_file() and shutil.which("systemctl"))
    restore_available = bool(
        LIVE_RESTORE_HELPER.is_file() and shutil.which("systemd-run"))
    return {
        "api_version": "v1",
        "storage": {"backend": storage, "available": bool(storage)},
        "backup": {
            "local": REPO.exists(),
            "offsite": offsite,
            "targets": ["local", "usb", "smb", "s3"],
            "schedule": schedule_available,
            "restore": restore_available,
            "verify": bool(RESTIC.is_file()),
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
    marker = _offsite_marker(config.get("target") or {})
    config["target"] = _target_for_response(config.get("target") or {})
    config["offsite"]["configured"] = _offsite_configured(config["target"])
    return {
        "config": config,
        "status": {
            "password_set": PASSWORD.exists(),
            "repo_present": REPO.exists(),
            "snapshots": len(snaps),
            "last_backup": snaps[0]["time"] if snaps else None,
            "last_snapshot": snaps[0]["id"] if snaps else None,
            "offsite": config["offsite"]["configured"],
            "offsite_last_copy": marker.get("finished"),
        },
        "snapshots": snaps,
        "live_restore": live_restore_status(),
        "warning": None if config["offsite"]["configured"] else
                   "Local backup only. Configure an off-site target.",
    }


def save_protection(payload: dict[str, Any]) -> dict[str, Any]:
    current = _write_protection(payload)
    current["target"] = _target_for_response(current.get("target") or {})
    return {"config": current}


def live_restore_status() -> dict[str, Any]:
    payload: dict[str, Any] = {}
    try:
        raw = json.loads(LIVE_RESTORE_RESULT.read_text())
        if isinstance(raw, dict):
            payload = raw
    except (OSError, json.JSONDecodeError):
        pass
    return {
        "state": payload.get("state") or "none",
        "ok": payload.get("ok"),
        "snapshot": payload.get("snapshot"),
        "started": payload.get("started"),
        "finished": payload.get("finished"),
        "error": payload.get("error") or "",
        "verification": payload.get("verification") or {},
        "pre_cutover_db": payload.get("pre_cutover_db"),
        "run_dir": payload.get("run_dir"),
        "available": LIVE_RESTORE_HELPER.is_file(),
        "helper": str(LIVE_RESTORE_HELPER),
        "maintenance": maintenance.status(),
    }


def live_restore_preflight(snapshot: str) -> dict[str, Any]:
    snapshot = str(snapshot or "")[:100]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", snapshot):
        raise ValueError("valid snapshot id required")
    if not LIVE_RESTORE_HELPER.is_file():
        raise RuntimeError("live restore helper is not installed")
    try:
        proc = subprocess.run(
            [str(LIVE_RESTORE_HELPER), snapshot, "--preflight",
             "--state-dir", str(STATE), "--backup-base", str(BASE)],
            capture_output=True, text=True, timeout=180,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"preflight failed to run: {exc}") from exc
    try:
        result = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        result = {"ok": False, "error": (proc.stderr or "")[-800:]}
    result["exit"] = proc.returncode
    return result


def start_live_restore(actor: str, snapshot: str, confirm: str) -> dict[str, Any]:
    if confirm != "LIVE-RESTORE":
        raise ValueError("type LIVE-RESTORE to confirm a live cutover")
    snapshot = str(snapshot or "")[:100]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", snapshot):
        raise ValueError("valid snapshot id required")
    if not LIVE_RESTORE_HELPER.is_file():
        raise RuntimeError("live restore helper is not installed")
    runner = shutil.which("systemd-run")
    if not runner:
        raise RuntimeError("systemd-run is not available")
    unit = "ocelli-live-restore-" + uuid.uuid4().hex[:12]
    try:
        subprocess.run(
            [runner, "--user", "--unit", unit, "--collect",
             str(LIVE_RESTORE_HELPER), snapshot,
             "--confirm", "LIVE-RESTORE", "--actor", str(actor or "")[:200],
             "--state-dir", str(STATE), "--backup-base", str(BASE)],
            check=True, capture_output=True, text=True, timeout=30,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"cannot start live restore: {exc}") from exc
    return {
        "state": "queued",
        "ok": None,
        "snapshot": snapshot,
        "unit": unit,
        "message": "preflight will run before services are stopped; "
                   "the control plane will restart during cutover",
    }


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
