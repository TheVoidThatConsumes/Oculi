#!/usr/bin/env python3
"""Copy the local restic repository to the configured S3 off-site target.

This runs from the backup unit, outside the Web server sandbox.  It reads the
non-secret target from ``protection.json`` and the write-only secret from
``protection-credentials.json``; neither secret nor the S3 secret key is ever
printed.  A small marker is written only after a successful copy so the
control plane can distinguish "intended" from "actually copied".
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

HOME = Path.home()
BACKUP = Path(os.environ.get("OCELLI_BACKUP_BASE")
              or HOME / ".local" / "state" / "ocelli-backup")
LOCAL_REPO = BACKUP / "repo"
PASSWORD = BACKUP / "password"
MARKER = BACKUP / "offsite-ok.json"


def state_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or HOME
    else:
        base = os.environ.get("OCELLI_STATE_DIR") \
            or os.environ.get("XDG_STATE_HOME") or HOME / ".local" / "state"
    return Path(base) / "ocelli"


def _load(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"cannot read {path}: {exc}")


def _remote(target: dict) -> str:
    endpoint = str(target.get("endpoint") or "").strip().rstrip("/")
    bucket = str(target.get("bucket") or "").strip()
    prefix = str(target.get("prefix") or target.get("path") or "").strip("/")
    if not endpoint or not bucket:
        raise SystemExit("S3 off-site target needs an endpoint and bucket")
    if not endpoint.lower().startswith(("http://", "https://")):
        endpoint = "https://" + endpoint
    parsed = urlsplit(endpoint)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host not in (
            "localhost", "127.0.0.1", "::1"):
        raise SystemExit("S3 off-site endpoint must use HTTPS outside loopback")
    return f"s3:{endpoint}/{bucket}" + (f"/{prefix}" if prefix else "")


def _signature(target: dict) -> dict:
    return {
        "kind": "s3",
        "endpoint": str(target.get("endpoint") or ""),
        "bucket": str(target.get("bucket") or ""),
        "prefix": str(target.get("prefix") or target.get("path") or ""),
        "access_key_id": str(target.get("access_key_id") or ""),
    }


def _run(cmd: list[str], env: dict[str, str]) -> int:
    return subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True).returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--restic", default=str(HOME / ".local" / "bin" / "restic"))
    parser.add_argument("--local-repo", default=str(LOCAL_REPO))
    parser.add_argument("--password-file", default=str(PASSWORD))
    parser.add_argument("--marker", default=str(MARKER))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    state = Path(args.state_dir) if args.state_dir else state_dir()
    control = state / "control"
    config = _load(control / "protection.json", {})
    target = config.get("target") if isinstance(config.get("target"), dict) else {}
    offsite = config.get("offsite") if isinstance(config.get("offsite"), dict) else {}
    kind = str(target.get("kind") or "local").lower()
    intended_kind = str(offsite.get("kind") or "").lower()
    intended = bool(offsite.get("intended")) or kind in ("smb", "s3") \
        or intended_kind in ("smb", "s3")
    marker = Path(args.marker)
    if not intended:
        marker.unlink(missing_ok=True)
        print("offsite copy: no target configured")
        return 0
    if kind == "smb" or intended_kind == "smb":
        marker.unlink(missing_ok=True)
        print("offsite copy: SMB requires an OS-mounted share", file=sys.stderr)
        return 2
    if kind != "s3":
        marker.unlink(missing_ok=True)
        print("offsite copy: target must be S3", file=sys.stderr)
        return 2
    credentials = _load(control / "protection-credentials.json", {})
    record = credentials.get("s3") if isinstance(credentials.get("s3"), dict) else {}
    secret = str(record.get("secret_key") or "")
    access_key = str(target.get("access_key_id") or "").strip()
    if not secret or not access_key:
        marker.unlink(missing_ok=True)
        print("offsite copy: S3 access key and write-only secret are required",
              file=sys.stderr)
        return 2
    remote = _remote(target)
    env = os.environ.copy()
    env.update({
        "RESTIC_REPOSITORY": remote,
        "RESTIC_PASSWORD_FILE": str(args.password_file),
        "RESTIC_CACHE_DIR": "/tmp/ocelli-restic-cache",
        "AWS_ACCESS_KEY_ID": access_key,
        "AWS_SECRET_ACCESS_KEY": secret,
    })
    region = str(target.get("region") or "").strip()
    if region:
        env["AWS_DEFAULT_REGION"] = region
    if args.dry_run:
        print(f"offsite copy: would copy {args.local_repo} -> {remote}")
        return 0
    restic = str(args.restic)
    common = [restic, "--no-cache"]
    rc = _run(common + ["cat", "config"], env)
    if rc == 10:
        rc = _run(common + ["init"], env)
        if rc != 0:
            marker.unlink(missing_ok=True)
            print("offsite copy: repository initialisation failed", file=sys.stderr)
            return rc
    elif rc != 0:
        marker.unlink(missing_ok=True)
        print("offsite copy: repository is not reachable", file=sys.stderr)
        return rc
    rc = _run(common + ["copy", "--from-repo", str(args.local_repo),
                        "--from-password-file", str(args.password_file)], env)
    if rc != 0:
        marker.unlink(missing_ok=True)
        print("offsite copy: restic copy failed", file=sys.stderr)
        return rc
    marker.parent.mkdir(parents=True, exist_ok=True)
    tmp = marker.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({
        "ok": True,
        "kind": "s3",
        "target": _signature(target),
        "finished": time.time(),
    }, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(marker)
    print(f"offsite copy: {remote} updated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
