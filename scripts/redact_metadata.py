#!/usr/bin/env python3
"""Age out sensitive event metadata. Dry-run by default.

Real redaction requires an explicit confirmation token and a verified backup
archive. Identity/index fields are preserved by ocelli.privacy.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ocelli.config import load  # noqa: E402
from ocelli.storage import Storage  # noqa: E402


def verify_backup(path: str) -> str:
    """Read only the first archive member: cheap proof it is a valid tarball."""
    try:
        with tarfile.open(path, "r|gz") as tar:
            first = tar.next()
    except (OSError, tarfile.TarError) as exc:
        raise SystemExit(f"backup is not a readable .tar.gz: {exc}") from exc
    if first is None:
        raise SystemExit("backup archive is empty")
    return first.name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--days", type=int, default=None,
                        help="metadata retention; defaults to privacy.metadata_retention_days")
    parser.add_argument("--batch", type=int, default=500)
    parser.add_argument("--backup", help="verified state archive required for a real run")
    parser.add_argument("--confirm", help='must be exactly "REDACT" to write')
    parser.add_argument("--tenant", help="PostgreSQL: one tenant (default: all visible)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    cfg = load(args.config)
    storage_cfg = cfg.get("storage") or {}
    backend = str(storage_cfg.get("backend", "sqlite")).lower()

    privacy = cfg.get("privacy") or {}
    days = args.days if args.days is not None else privacy.get("metadata_retention_days")
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 0
    if days <= 0:
        raise SystemExit("metadata retention days are not configured (--days or privacy.metadata_retention_days)")

    dry_run = args.confirm != "REDACT"
    if not dry_run:
        if not args.backup:
            raise SystemExit("--backup is required for a real redaction")
        first = verify_backup(args.backup)
        print(f"backup verified: {args.backup} (first member: {first})",
              file=sys.stderr)
    else:
        print("dry run: no rows will be written (use --confirm REDACT)",
              file=sys.stderr)

    if backend == "postgres":
        from ocelli.envelope import EnvelopeCipher
        from ocelli.pgstorage import PostgresStorage

        dsn = storage_cfg.get("dsn") or os.environ.get("OCELLI_PG_DSN")
        if not dsn:
            raise SystemExit("postgres backend requires storage.dsn or OCELLI_PG_DSN")
        enc_cfg = storage_cfg.get("encryption") or {}
        if not enc_cfg.get("enabled"):
            raise SystemExit("postgres backend requires storage.encryption")
        if not dry_run and not os.path.isfile(args.backup):
            raise SystemExit("--backup must be a readable pg_dump for a real run")
        cipher = EnvelopeCipher.from_config(enc_cfg)
        storage = PostgresStorage(dsn, envelope=cipher,
                                  tenant=args.tenant or "default")
        try:
            if args.tenant:
                tenants = [args.tenant]
            else:
                import psycopg
                with psycopg.connect(dsn) as conn:
                    tenants = [row[0] for row in conn.execute(
                        "SELECT id FROM tenants ORDER BY id").fetchall()]
            results = {}
            for tenant in tenants:
                results[tenant] = storage.redact_metadata(
                    days, dry_run=dry_run, batch=args.batch, tenant=tenant)
        finally:
            storage.close()
        print(json.dumps(results, indent=2, sort_keys=True))
        return 0

    storage = Storage(storage_cfg.get("path"))
    try:
        stats = storage.redact_metadata(days, dry_run=dry_run,
                                        batch=args.batch)
    finally:
        storage.close()
    print(json.dumps(stats, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
