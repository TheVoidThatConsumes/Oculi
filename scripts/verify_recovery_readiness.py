#!/usr/bin/env python3
"""Check the recovery-critical invariants for the single-node Ocelli profile.

This is a drill, not a deployment tool. It verifies that service startup does
not depend on TPM-sealed credentials, that direct credential files are present
with safe permissions, and that the live SQLite database is intact.

It never reads or prints credential contents.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

UNITS = ("ocelli-server.service", "ocelli-backup.service")
CREDENTIAL_RE = re.compile(
    r"^\s*LoadCredential=(?P<name>[^:]+):(?P<path>.+?)\s*$")
ENCRYPTED_RE = re.compile(r"^\s*LoadCredentialEncrypted=", re.M)


def _check(name: str, ok: bool, detail: str = "") -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail}


def _safe_mode(path: Path, mode: int = 0o600) -> bool:
    try:
        return stat.S_IMODE(path.stat().st_mode) == mode
    except OSError:
        return False


def verify(units_dir: Path, sqlite_path: Path,
           spool_dir: Path | None = None,
           backup_script: Path | None = None) -> dict:
    checks: list[dict] = []
    for unit in UNITS:
        path = units_dir / unit
        if not path.is_file():
            checks.append(_check(f"{unit} present", False, str(path)))
            continue
        text = path.read_text(encoding="utf-8")
        checks.append(_check(f"{unit} present", True, str(path)))
        checks.append(_check(
            f"{unit} no TPM-sealed credentials",
            ENCRYPTED_RE.search(text) is None,
            "LoadCredentialEncrypted must not gate service startup"))
        for match in CREDENTIAL_RE.finditer(text):
            source = Path(os.path.expanduser(match.group("path")))
            label = f"{unit} credential {match.group('name')}"
            checks.append(_check(f"{label} present",
                                 source.is_file(), str(source)))
            checks.append(_check(f"{label} mode 0600",
                                 _safe_mode(source), oct(
                                     stat.S_IMODE(source.stat().st_mode))
                                 if source.exists() else "missing"))

    if not sqlite_path.is_file():
        checks.append(_check("SQLite recovery DB present", False,
                             str(sqlite_path)))
    else:
        checks.append(_check("SQLite recovery DB present", True,
                             str(sqlite_path)))
        checks.append(_check("SQLite recovery DB mode 0600",
                             _safe_mode(sqlite_path), oct(
                                 stat.S_IMODE(sqlite_path.stat().st_mode))))
        try:
            conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
            try:
                integrity = conn.execute("PRAGMA integrity_check").fetchone()
                checks.append(_check(
                    "SQLite integrity",
                    bool(integrity and integrity[0] == "ok"),
                    str(integrity[0] if integrity else "no result")))
                try:
                    count = conn.execute(
                        "SELECT COUNT(*) FROM events").fetchone()[0]
                    checks.append(_check("SQLite events readable", count > 0,
                                         f"{count} events"))
                except sqlite3.Error as exc:
                    checks.append(_check("SQLite events readable", False,
                                         str(exc)))
            finally:
                conn.close()
        except sqlite3.Error as exc:
            checks.append(_check("SQLite integrity", False, str(exc)))

    if backup_script is not None:
        checks.append(_check("installed backup script present",
                             backup_script.is_file(), str(backup_script)))
        if backup_script.is_file():
            text = backup_script.read_text(encoding="utf-8")
            checks.append(_check(
                "installed backup script includes SQLite",
                "events-recovery.db" in text and "sqlite" in text.lower(),
                "re-install enterprise/free/backup/ocelli-backup.sh"))

    if spool_dir is not None and spool_dir.exists():
        files = [p for p in spool_dir.rglob("*") if p.is_file()]
        size = sum(p.stat().st_size for p in files)
        checks.append(_check(
            "agent spool bounded",
            len(files) < 5000 and size < 256 * 1024 * 1024,
            f"{len(files)} files, {size} bytes"))
    return {"ok": all(c["ok"] for c in checks), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--units-dir", default="~/.config/systemd/user")
    parser.add_argument(
        "--sqlite",
        default="~/.local/state/ocelli/events-recovery.db")
    parser.add_argument("--spool-dir", default="~/.config/ocelli/spool")
    parser.add_argument("--backup-script", default="~/.local/bin/ocelli-backup")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = verify(
        Path(os.path.expanduser(args.units_dir)),
        Path(os.path.expanduser(args.sqlite)),
        Path(os.path.expanduser(args.spool_dir)),
        Path(os.path.expanduser(args.backup_script)),
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for check in result["checks"]:
            status = "PASS" if check["ok"] else "FAIL"
            print(f"{status:4} {check['name']}"
                  + (f" — {check['detail']}" if check["detail"] else ""))
        print("RECOVERY READY" if result["ok"] else "RECOVERY NOT READY")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
