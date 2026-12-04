#!/usr/bin/env python3
"""Maintenance-gated live cutover restore for the single-node Ocelli profile.

The staging helper never touches the live database.  This helper is the
allowlisted cutover path: preflight, safety dump, restore into a side database,
verify, stop services, rename databases, start services, and roll back on any
failure.  It requires the exact confirmation phrase ``LIVE-RESTORE``.

Run it from a user systemd unit, never from the Web server sandbox: the server
is stopped during the database swap.  ``--preflight`` and ``--drill`` are
read-only/non-cutover modes used before the real maintenance window.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

HOME = Path.home()
SNAPSHOT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
IDENT_RE = re.compile(r"^[A-Za-z0-9_]{1,63}$")
CONFIRM_PHRASE = "LIVE-RESTORE"


class RestoreError(RuntimeError):
    pass


def _state_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or HOME
    else:
        base = os.environ.get("OCELLI_STATE_DIR") \
            or os.environ.get("XDG_STATE_HOME") or HOME / ".local" / "state"
    return Path(base) / "ocelli"


def _backup_base() -> Path:
    return Path(os.environ.get("OCELLI_BACKUP_BASE")
                or HOME / ".local" / "state" / "ocelli-backup")


def _stamp() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def _log(message: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {message}", file=sys.stderr,
          flush=True)


def _maintenance_path(state: Path) -> Path:
    return state / "maintenance.json"


def _maintenance_enabled(state: Path) -> bool:
    try:
        payload = json.loads(_maintenance_path(state).read_text())
    except FileNotFoundError:
        return False
    except (OSError, json.JSONDecodeError):
        return True
    return bool(payload.get("enabled")) if isinstance(payload, dict) else True


def _maintenance_enable(state: Path, reason: str, actor: str) -> None:
    target = _maintenance_path(state)
    target.parent.mkdir(parents=True, exist_ok=True)
    document = {"enabled": True, "reason": reason[:500], "actor": actor[:200],
                "started": time.time(), "until": None}
    tmp = target.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(document, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(target)


def _maintenance_disable(state: Path) -> None:
    try:
        _maintenance_path(state).unlink()
    except FileNotFoundError:
        pass


def _ident(value: str) -> str:
    if not IDENT_RE.match(value):
        raise RestoreError(f"unsafe database identifier: {value!r}")
    return value


def _run(cmd: Iterable[str], *, env: dict[str, str] | None = None,
         stdin=None, stdout=None, check: bool = True,
         timeout: int | None = None) -> subprocess.CompletedProcess:
    argv = [str(part) for part in cmd]
    _log("run: " + " ".join(argv))
    try:
        capture = stdout is None
        proc = subprocess.run(
            argv, env=env, stdin=stdin,
            stdout=subprocess.PIPE if capture else stdout,
            stderr=subprocess.PIPE, text=capture,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RestoreError(f"cannot run {argv[0]}: {exc}") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or "")[-1200:] if isinstance(proc.stderr, str) \
            else ""
        raise RestoreError(f"command failed ({proc.returncode}): "
                           f"{argv[0]} {detail}".strip())
    return proc


class LiveRestore:
    def __init__(self, args):
        self.args = args
        self.state = Path(args.state_dir) if args.state_dir else _state_dir()
        self.backup = Path(args.backup_base) if args.backup_base else _backup_base()
        self.repo = self.backup / "repo"
        self.password = self.backup / "password"
        self.restic = Path(args.restic)
        self.docker = args.docker
        self.systemctl = args.systemctl
        self.curl = args.curl
        self.container = args.container
        self.database = args.database
        self.server_unit = args.server_unit
        self.agent_unit = args.agent_unit
        self.health_url = args.health_url
        self.admin_password_file = Path(args.admin_password_file)
        self.snapshot = args.snapshot
        self.actor = args.actor or os.environ.get("USER", "unknown")
        self.force = bool(args.force)
        self.run_dir: Path | None = None
        self.log_file = None
        self.result_file = self.backup / "live-restore" / "result.json"
        self.old_db = ""
        self.new_db = ""
        self.old_renamed = False
        self.new_renamed = False
        self.services_stopped = False
        self.dump_path: Path | None = None
        self.pre_cutover_dump: Path | None = None
        self.is_drill = False

    # ---- logging / result -------------------------------------------------
    def say(self, message: str) -> None:
        _log(message)
        if self.log_file:
            self.log_file.write(message + "\n")
            self.log_file.flush()

    def result(self, **updates) -> dict[str, Any]:
        self.result_file.parent.mkdir(parents=True, exist_ok=True)
        document = {}
        try:
            document = json.loads(self.result_file.read_text())
        except (OSError, json.JSONDecodeError):
            pass
        document.update(updates)
        tmp = self.result_file.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(document, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(self.result_file)
        return document

    # ---- PostgreSQL helpers ----------------------------------------------
    def _docker_env(self) -> dict[str, str]:
        env = os.environ.copy()
        try:
            env["PGPASSWORD"] = self.admin_password_file.read_text().strip()
        except OSError as exc:
            raise RestoreError(f"admin database password is unreadable: {exc}") from exc
        env["PGCONNECT_TIMEOUT"] = "10"
        return env

    def psql(self, sql: str, database: str = "postgres",
             check: bool = True) -> str:
        proc = _run([
            self.docker, "exec", "-e", "PGPASSWORD", "-e", "PGCONNECT_TIMEOUT",
            self.container, "psql", "-U", "postgres", "-d", database,
            "-Atc", sql,
        ], env=self._docker_env(), check=check, timeout=120)
        return (proc.stdout or "").strip()

    def _terminate(self, *databases: str) -> None:
        if not databases:
            return
        names = [name.replace("'", "''") for name in databases]
        self.psql(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            f"WHERE datname IN ({','.join(repr(n) for n in names)}) "
            "AND pid <> pg_backend_pid();")
        time.sleep(1)

    def _database_exists(self, name: str) -> bool:
        return self.psql(
            f"SELECT 1 FROM pg_database WHERE datname = {name!r}") == "1"

    def _rename_database(self, old: str, new: str) -> None:
        _ident(old)
        _ident(new)
        self.psql(f'ALTER DATABASE "{old}" RENAME TO "{new}";')

    def _create_database(self, name: str) -> None:
        _ident(name)
        _run([
            self.docker, "exec", "-e", "PGPASSWORD", "-e", "PGCONNECT_TIMEOUT",
            self.container, "createdb", "-U", "postgres", name,
        ], env=self._docker_env(), timeout=120)

    def _drop_database(self, name: str) -> None:
        _ident(name)
        self._terminate(name)
        _run([
            self.docker, "exec", "-e", "PGPASSWORD", "-e", "PGCONNECT_TIMEOUT",
            self.container, "dropdb", "-U", "postgres", "--if-exists", name,
        ], env=self._docker_env(), timeout=120)

    def _pg_dump(self, target: Path) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as handle:
            _run([
                self.docker, "exec", "-e", "PGPASSWORD", "-e",
                "PGCONNECT_TIMEOUT", self.container, "pg_dump", "-U",
                "postgres", "-Fc", "-Z", "9", "-d", self.database,
            ], env=self._docker_env(), stdout=handle, timeout=3600)
        os.chmod(target, 0o600)

    def _pg_restore(self, dump: Path, database: str) -> None:
        with dump.open("rb") as handle:
            _run([
                self.docker, "exec", "-i", "-e", "PGPASSWORD", "-e",
                "PGCONNECT_TIMEOUT", self.container, "pg_restore", "-U",
                "postgres", "--no-owner", "--exit-on-error", "-d", database,
            ], env=self._docker_env(), stdin=handle, timeout=7200)

    # ---- service helpers --------------------------------------------------
    def _audit(self, action: str, detail: dict[str, Any]) -> bool:
        actor = str(self.actor or "").replace("'", "''")[:200]
        target = str(self.snapshot or "").replace("'", "''")[:100]
        payload = json.dumps(detail, sort_keys=True).replace("'", "''")
        sql = (
            "INSERT INTO audit_log (tenant_id, actor, action, target, detail) "
            f"VALUES ('default', '{actor}', '{action}', '{target}', "
            f"'{payload}'::jsonb);"
        )
        proc = self.psql(sql, check=False)
        return proc is not None

    def _systemctl(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return _run([self.systemctl, "--user", *args], check=check,
                    timeout=180)

    def _unit_active(self, unit: str) -> bool:
        proc = self._systemctl("is-active", "--quiet", unit, check=False)
        return proc.returncode == 0

    def _stop_services(self) -> None:
        self.say("stopping Ocelli services for cutover")
        self._systemctl("stop", self.agent_unit, self.server_unit)
        self.services_stopped = True
        deadline = time.time() + 30
        while time.time() < deadline:
            if not self._unit_active(self.server_unit) \
                    and not self._unit_active(self.agent_unit):
                return
            time.sleep(1)
        raise RestoreError("Ocelli services did not stop")

    def _start_services(self) -> None:
        self.say("starting Ocelli services")
        self._systemctl("start", self.server_unit)
        self._wait_health()
        self._systemctl("start", self.agent_unit)
        self.services_stopped = False

    def _wait_health(self, timeout: int = 90) -> None:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            proc = _run([self.curl, "-sk", "-m", "5", "-o", "/dev/null",
                         "-w", "%{http_code}", self.health_url],
                        check=False, timeout=15)
            last = (proc.stdout or "").strip()
            if last == "200":
                return
            time.sleep(2)
        raise RestoreError(f"Ocelli health check did not pass (last {last!r})")

    # ---- preflight --------------------------------------------------------
    def preflight(self) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []

        def check(name: str, ok: bool, detail: str = "") -> None:
            checks.append({"name": name, "ok": bool(ok), "detail": detail})

        check("snapshot id", bool(SNAPSHOT_RE.match(self.snapshot or "")),
              self.snapshot)
        check("restic", self.restic.is_file() and os.access(self.restic, os.X_OK),
              str(self.restic))
        check("repository", self.repo.is_dir(), str(self.repo))
        check("backup password", self.password.is_file(), str(self.password))
        check("admin password", self.admin_password_file.is_file(),
              str(self.admin_password_file))
        check("docker", shutil.which(self.docker) is not None, self.docker)
        check("systemctl", shutil.which(self.systemctl) is not None,
              self.systemctl)
        check("curl", shutil.which(self.curl) is not None, self.curl)
        if all(item["ok"] for item in checks):
            proc = _run([
                str(self.restic), "-r", str(self.repo), "--password-file",
                str(self.password), "--no-cache", "--no-lock", "snapshots", self.snapshot,
                "--json",
            ], check=False, timeout=120)
            shots = []
            try:
                shots = json.loads(proc.stdout or "[]")
            except json.JSONDecodeError:
                pass
            check("snapshot exists", proc.returncode == 0 and bool(shots),
                  f"restic exit {proc.returncode}")
        else:
            check("snapshot exists", False, "blocked by earlier check")
        if all(item["ok"] for item in checks):
            proc = _run([
                self.docker, "inspect", "-f", "{{.State.Running}}",
                self.container,
            ], check=False, timeout=30)
            check("postgres container", (proc.stdout or "").strip() == "true",
                  (proc.stdout or proc.stderr or "").strip()[:200])
        else:
            check("postgres container", False, "blocked by earlier check")
        if all(item["ok"] for item in checks):
            proc = _run([
                self.docker, "exec", "-e", "PGPASSWORD", "-e",
                "PGCONNECT_TIMEOUT", self.container, "psql", "-U", "postgres",
                "-d", "postgres", "-Atc", "select 1;",
            ], env=self._docker_env(), check=False, timeout=30)
            check("postgres query", (proc.stdout or "").strip() == "1",
                  (proc.stderr or "")[-300:])
        else:
            check("postgres query", False, "blocked by earlier check")
        if all(item["ok"] for item in checks):
            proc = _run([
                str(self.restic), "-r", str(self.repo), "--password-file",
                str(self.password), "--no-cache", "--no-lock", "ls", self.snapshot,
                str(self.backup / "staging" / "ocelli.dump"),
            ], check=False, timeout=120)
            check("snapshot database dump",
                  proc.returncode == 0 and bool((proc.stdout or "").strip()),
                  f"restic exit {proc.returncode}")
        else:
            check("snapshot database dump", False, "blocked by earlier check")
        if all(item["ok"] for item in checks):
            try:
                usage = shutil.disk_usage(self.backup)
                check("working disk space", usage.free > 2 * 1024 ** 3,
                      f"{usage.free // (1024 ** 3)} GiB free")
            except OSError as exc:
                check("working disk space", False, str(exc))
        else:
            check("working disk space", False, "blocked by earlier check")
        check("backup service idle",
              not self._unit_active("ocelli-backup.service"),
              "ocelli-backup.service")
        check("no live restore unit",
              not self._unit_active("ocelli-live-restore.service"),
              "ocelli-live-restore.service")
        jobs = self.state / "control" / "jobs.json"
        running: list[str] = []
        try:
            payload = json.loads(jobs.read_text())
            running = [str(row.get("id")) for row in payload.get("jobs", [])
                       if row.get("state") in ("queued", "running")]
        except (OSError, json.JSONDecodeError):
            pass
        check("no running control jobs", not running, ",".join(running))
        check("maintenance not already active",
              not _maintenance_enabled(self.state) or self.force,
              "use --force only to recover a previous failed cutover")
        return {
            "ok": all(item["ok"] for item in checks),
            "snapshot": self.snapshot,
            "checks": checks,
        }

    # ---- restore / verify -------------------------------------------------
    def _extract_dump(self, directory: Path) -> Path:
        target = directory / "ocelli.dump"
        self.say("extracting database dump from the encrypted snapshot")
        with target.open("wb") as handle:
            _run([
                str(self.restic), "-r", str(self.repo), "--password-file",
                str(self.password), "--no-cache", "--no-lock", "dump", self.snapshot,
                str(self.backup / "staging" / "ocelli.dump"),
            ], stdout=handle, timeout=3600)
        os.chmod(target, 0o600)
        # Verify the dump against the snapshot's own checksum manifest.
        proc = _run([
            str(self.restic), "-r", str(self.repo), "--password-file",
            str(self.password), "--no-cache", "--no-lock", "dump", self.snapshot,
            str(self.backup / "staging" / "SHA256SUMS"),
        ], check=False, timeout=120)
        expected = None
        if proc.returncode == 0:
            for line in (proc.stdout or "").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1].lstrip("./") == "ocelli.dump":
                    expected = parts[0]
                    break
        if not expected:
            raise RestoreError("snapshot checksum manifest has no ocelli.dump entry")
        import hashlib
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if digest != expected:
            raise RestoreError("restored dump checksum does not match the snapshot")
        return target

    def _verify_restored(self, database: str) -> dict[str, Any]:
        events = int(self.psql(f"SELECT count(*) FROM events;", database))
        tenants = int(self.psql(f"SELECT count(*) FROM tenants;", database))
        policies = int(self.psql(
            "SELECT count(*) FROM pg_policies WHERE schemaname='public';",
            database))
        rls = self.psql(
            "SELECT relrowsecurity FROM pg_class WHERE relname='events';",
            database)
        app_select = self.psql(
            "SELECT has_table_privilege('ocelli_app','events','SELECT');",
            database)
        result = {
            "events": events,
            "tenants": tenants,
            "policies": policies,
            "row_security": rls == "t",
            "app_select": app_select == "t",
        }
        if events < 0 or tenants < 1 or policies < 1 \
                or not result["row_security"] or not result["app_select"]:
            raise RestoreError(f"restored database failed verification: {result}")
        return result

    def _restore_side_database(self, dump: Path) -> Path:
        stamp = _stamp().lower()
        self.new_db = _ident(f"ocelli_live_{stamp}")
        if self._database_exists(self.new_db):
            raise RestoreError(f"temporary database already exists: {self.new_db}")
        self.say(f"restoring snapshot into {self.new_db}")
        self._create_database(self.new_db)
        try:
            self._pg_restore(dump, self.new_db)
            verification = self._verify_restored(self.new_db)
        except Exception:
            self._drop_database(self.new_db)
            raise
        if not self.is_drill:
            self.result(verification=verification)
        return dump

    # ---- cutover / rollback ----------------------------------------------
    def _cutover(self) -> dict[str, Any]:
        self.old_db = _ident(f"ocelli_pre_live_{_stamp().lower()}")
        if self._database_exists(self.old_db):
            raise RestoreError(f"pre-cutover database already exists: {self.old_db}")
        self._stop_services()
        self._terminate(self.database, self.new_db)
        self.say(f"renaming {self.database} -> {self.old_db}")
        self._rename_database(self.database, self.old_db)
        self.old_renamed = True
        self._rename_database(self.new_db, self.database)
        self.new_renamed = True
        self._start_services()
        # Verify the live service and the renamed database after startup.
        self.psql("SELECT count(*) FROM events;", self.database)
        self._wait_health()
        return {"pre_cutover_db": self.old_db, "restored_db": self.database}

    def rollback(self) -> dict[str, Any]:
        errors: list[str] = []
        try:
            if not self.services_stopped:
                self._stop_services()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"stop: {exc}")
        try:
            self._terminate(self.database, self.new_db, self.old_db)
            if self.new_renamed:
                failed = _ident(f"ocelli_failed_live_{_stamp().lower()}")
                self._rename_database(self.database, failed)
                self.new_renamed = False
            if self.old_renamed:
                self._rename_database(self.old_db, self.database)
                self.old_renamed = False
        except Exception as exc:  # noqa: BLE001
            errors.append(f"database rename: {exc}")
        try:
            self._start_services()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"start: {exc}")
        return {"ok": not errors, "errors": errors,
                "manual_intervention": bool(errors)}

    # ---- entrypoints ------------------------------------------------------
    def preflight_only(self) -> int:
        result = self.preflight()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    def drill(self) -> int:
        self.is_drill = True
        preflight = self.preflight()
        if not preflight["ok"]:
            print(json.dumps(preflight, indent=2))
            return 1
        self.run_dir = self.backup / "live-restore" / f"drill-{_stamp().lower()}"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.run_dir, 0o700)
        try:
            dump = self._extract_dump(self.run_dir)
            self._restore_side_database(dump)
            verification = self._verify_restored(self.new_db)
            self.say(f"drill verification: {verification}")
            print(json.dumps({"ok": True, "verification": verification}, indent=2))
            return 0
        finally:
            if self.new_db:
                try:
                    self._drop_database(self.new_db)
                except Exception as exc:  # noqa: BLE001
                    self.say(f"cleanup failed for {self.new_db}: {exc}")
            try:
                shutil.rmtree(self.run_dir)
            except OSError:
                pass

    def run(self) -> int:
        preflight = self.preflight()
        if not preflight["ok"]:
            self.result(ok=False, state="preflight-failed",
                        snapshot=self.snapshot, finished=time.time(),
                        preflight=preflight)
            print(json.dumps(preflight, indent=2))
            return 1
        self.run_dir = self.backup / "live-restore" / _stamp().lower()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.run_dir, 0o700)
        self.log_file = (self.run_dir / "restore.log").open("a", encoding="utf-8")
        os.chmod(self.run_dir / "restore.log", 0o600)
        self.result_file.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.backup / "live-restore.lock"
        lock = lock_path.open("a+")
        os.chmod(lock_path, 0o600)
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.say("another live restore is already running")
            return 2
        started = time.time()
        self.result(ok=False, state="running", snapshot=self.snapshot,
                    started=started, finished=None, actor=self.actor,
                    run_dir=str(self.run_dir), error="")
        try:
            _maintenance_enable(self.state, "live restore " + self.snapshot,
                                self.actor)
            self.say("maintenance mode enabled")
            self._pg_dump(self.run_dir / "pre-cutover.dump")
            self.pre_cutover_dump = self.run_dir / "pre-cutover.dump"
            for source in (HOME / ".config" / "ocelli" / "server.json",
                           HOME / ".config" / "ocelli" / "users.json",
                           self.state / "control" / "protection.json"):
                if source.is_file():
                    target = self.run_dir / "config" / source.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
                    os.chmod(target, 0o600)
            dump = self._extract_dump(self.run_dir)
            self._restore_side_database(dump)
            cutover = self._cutover()
            verification = self._verify_restored(self.database)
            _maintenance_disable(self.state)
            self._audit("protection_restore_live", {
                "snapshot": self.snapshot, **cutover,
                "verification": verification, "source": "headless-helper",
            })
            self.result(ok=True, state="succeeded", snapshot=self.snapshot,
                        finished=time.time(), **cutover,
                        verification=verification, error="")
            self.say("live restore succeeded")
            return 0
        except Exception as exc:  # noqa: BLE001
            self.say(f"live restore failed: {exc}")
            if self.services_stopped or self.old_renamed or self.new_renamed:
                rollback = self.rollback()
            else:
                rollback = {"ok": True, "errors": [],
                            "manual_intervention": False}
            try:
                self._audit("protection_restore_live_failed", {
                    "snapshot": self.snapshot, "error": str(exc)[:800],
                    "rollback": rollback, "source": "headless-helper",
                })
            except Exception:  # noqa: BLE001
                pass
            if rollback.get("ok"):
                try:
                    _maintenance_disable(self.state)
                except Exception:  # noqa: BLE001
                    pass
            self.result(ok=False, state="failed", snapshot=self.snapshot,
                        finished=time.time(), error=str(exc)[:1200],
                        rollback=rollback,
                        pre_cutover_db=self.old_db or None)
            return 1
        finally:
            if self.log_file:
                self.log_file.close()
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            lock.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("snapshot")
    parser.add_argument("--confirm", default="")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--drill", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--actor", default="")
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--backup-base", default=None)
    parser.add_argument("--restic", default=str(HOME / ".local" / "bin" / "restic"))
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--systemctl", default="systemctl")
    parser.add_argument("--curl", default="curl")
    parser.add_argument("--container", default="ocelli-free-postgres")
    parser.add_argument("--database", default="ocelli")
    parser.add_argument("--server-unit", default="ocelli-server")
    parser.add_argument("--agent-unit", default="ocelli-agent")
    parser.add_argument("--health-url", default="https://localhost:7777/health")
    parser.add_argument(
        "--admin-password-file",
        default=str(HOME / ".local" / "state" / "ocelli-free" / "pg-password"))
    args = parser.parse_args(argv)
    if not SNAPSHOT_RE.match(args.snapshot or ""):
        print("invalid snapshot id", file=sys.stderr)
        return 2
    restore = LiveRestore(args)
    if args.preflight:
        return restore.preflight_only()
    if args.drill:
        return restore.drill()
    if args.confirm != CONFIRM_PHRASE:
        print(f"live cutover requires --confirm {CONFIRM_PHRASE}", file=sys.stderr)
        return 2
    return restore.run()


if __name__ == "__main__":
    raise SystemExit(main())
