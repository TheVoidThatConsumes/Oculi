#!/usr/bin/env python3
"""Daily metadata redaction with a rolling pre-run SQLite backup.

The backup is a consistent copy taken through SQLite's backup API, archived
and passed to the redaction job, which refuses a real run without one.
"""
from __future__ import annotations

import argparse
import sqlite3
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ocelli.config import load  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--days", type=int, default=None)
    parser.add_argument("--keep", type=int, default=7)
    parser.add_argument("--backup-dir", default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    cfg = load(args.config)
    storage = cfg.get("storage") or {}
    if str(storage.get("backend", "sqlite")).lower() != "sqlite":
        raise SystemExit("the daily wrapper supports the SQLite backend only")
    db = Path(str(storage.get("path") or ""))
    if not db.is_file():
        raise SystemExit(f"database not found: {db}")

    days = args.days or int((cfg.get("privacy") or {}).get(
        "metadata_retention_days") or 0)
    if days <= 0:
        raise SystemExit("metadata retention is not configured")

    outdir = Path(args.backup_dir or (db.parent / "redaction-backups"))
    outdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    copy = outdir / f"events-{stamp}.db"
    source = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    target = sqlite3.connect(copy)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    archive = outdir / f"events-{stamp}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(copy, arcname=copy.name)
    copy.unlink()

    for old in sorted(outdir.glob("events-*.tar.gz"), reverse=True)[args.keep:]:
        old.unlink(missing_ok=True)

    command = [sys.executable,
               str(Path(__file__).with_name("redact_metadata.py")),
               "--config", args.config, "--days", str(days),
               "--backup", str(archive)]
    if not args.dry_run:
        command += ["--confirm", "REDACT"]
    return subprocess.call(command)


if __name__ == "__main__":
    raise SystemExit(main())
