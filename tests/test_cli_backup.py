"""CLI backup/restore safety regressions."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from oculi.cli import _cmd_backup, _cmd_restore
from oculi.storage import Storage


def _config(tmp_path: Path, db: Path) -> Path:
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({
        "role": "server",
        "storage": {"backend": "sqlite", "path": str(db)},
    }))
    return cfg


def test_backup_refuses_to_replace_without_force(tmp_path: Path):
    db = tmp_path / "events.db"
    s = Storage(db)
    s.insert({"event_type": "flow", "source": "test", "host": "h", "id": "1"})
    s.close()
    cfg = _config(tmp_path, db)
    out = tmp_path / "backup.bak"
    args = SimpleNamespace(config=str(cfg), out=str(out), force=False, keep=0)
    assert _cmd_backup(args) == 0
    assert out.exists()
    assert _cmd_backup(args) == 2
    args.force = True
    assert _cmd_backup(args) == 0


def test_restore_keeps_a_safety_copy_of_a_corrupt_database(tmp_path: Path):
    source = tmp_path / "source.db"
    s = Storage(source)
    s.insert({"event_type": "flow", "source": "test", "host": "h", "id": "1"})
    backup = s.backup(tmp_path / "good.bak")
    s.close()

    target = tmp_path / "target.db"
    target.write_bytes(b"not a sqlite database")
    cfg = _config(tmp_path, target)
    result = _cmd_restore(SimpleNamespace(
        config=str(cfg), from_path=str(backup), yes=True))
    assert result == 0
    assert target.read_bytes().startswith(b"SQLite format 3")
    safe = target.with_name(target.name + ".pre-restore")
    assert safe.read_bytes() == b"not a sqlite database"
    assert Storage(target).counts() == {"flow": 1}


def test_restore_binary_must_match_server_major(tmp_path: Path, monkeypatch):
    import pytest
    from oculi.pgstorage import find_pg_restore

    fake = tmp_path / "pg_restore-16"
    fake.write_text("#!/bin/sh\necho 'pg_restore (PostgreSQL) 16.15'\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.delenv("OCULI_PG_RESTORE", raising=False)
    assert find_pg_restore(16).endswith("pg_restore-16")
    with pytest.raises(RuntimeError, match="PostgreSQL 15"):
        find_pg_restore(15)


def test_postgres_connection_env_keeps_password_out_of_argv():
    from oculi.pgstorage import pg_connection_env
    env, database = pg_connection_env(
        "postgresql://backup:p%40ss@db.example:15432/oculi?sslmode=require")
    assert database == "oculi"
    assert env["PGPASSWORD"] == "p@ss"
    assert env["PGHOST"] == "db.example"
    assert env["PGPORT"] == "15432"
    assert env["PGUSER"] == "backup"
    assert env["PGSSLMODE"] == "require"


def test_s3_repository_requires_https_outside_loopback():
    import pytest
    from oculi.control import _s3_repository
    with pytest.raises(ValueError, match="HTTPS"):
        _s3_repository({"kind": "s3", "endpoint": "http://s3.example",
                        "bucket": "backups"})
    assert _s3_repository({
        "kind": "s3", "endpoint": "http://127.0.0.1:9000",
        "bucket": "backups",
    }) == "s3:http://127.0.0.1:9000/backups"


def test_pg_connection_env_parses_keyword_value_dsn(monkeypatch):
    from oculi.pgstorage import pg_connection_env

    monkeypatch.delenv("PGPASSWORD", raising=False)
    env, database = pg_connection_env(
        "host=db.example port=5433 dbname=oculi user=ops password=s3cret")
    assert database == "oculi"
    assert env["PGHOST"] == "db.example"
    assert env["PGPORT"] == "5433"
    assert env["PGUSER"] == "ops"
    assert env["PGPASSWORD"] == "s3cret"
    # A URI without a path uses libpq's default: the user name.
    _, database = pg_connection_env("postgresql://alice@db.example")
    assert database == "alice"
