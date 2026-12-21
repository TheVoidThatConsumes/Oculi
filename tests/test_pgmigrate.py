"""End-to-end SQLite -> PostgreSQL migration test (Docker required)."""
from __future__ import annotations

import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from oculi.envelope import EnvelopeCipher, FileKeyStore, LocalKeyProvider
from oculi.pgmigrate import migrate, verify
from oculi.storage import Storage

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def pg_dsn():
    if not shutil.which("docker"):
        pytest.skip("docker not installed")
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        pytest.skip("docker daemon unavailable")
    name = "oculi-pg-test-" + uuid.uuid4().hex[:8]
    # A free port per run: a fixed one collides with other tests and drills.
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    subprocess.run(
        ["docker", "run", "-d", "--name", name,
         "-e", "POSTGRES_PASSWORD=oculi-test",
         "-e", "POSTGRES_DB=oculi",
         "-p", f"127.0.0.1:{port}:5432", "postgres:16"],
        check=True, capture_output=True)
    try:
        ready = False
        for _ in range(60):
            r = subprocess.run(
                ["docker", "exec", name, "psql", "-U", "postgres",
                 "-d", "oculi", "-c", "SELECT 1"],
                capture_output=True)
            if r.returncode == 0:
                ready = True
                break
            time.sleep(1)
        if not ready:
            logs = subprocess.run(["docker", "logs", "--tail", "20", name],
                                  capture_output=True, text=True).stderr
            pytest.fail(f"postgres did not start: {logs}")
        schema = (ROOT / "enterprise/postgres/schema.sql").read_bytes()
        r = subprocess.run(
            ["docker", "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1",
             "-U", "postgres", "-d", "oculi"],
            input=schema, capture_output=True)
        if r.returncode:
            pytest.fail(r.stderr.decode())
        yield f"postgresql://postgres:oculi-test@127.0.0.1:{port}/oculi"
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def _source(tmp_path: Path) -> tuple[Path, EnvelopeCipher]:
    db = tmp_path / "events.db"
    s = Storage(db)
    eid = s.insert({"id": "e1", "event_type": "flow", "source": "suricata",
              "host": "sensor", "timestamp": "2026-12-03T10:00:00Z",
              "tenant": "tenant-a",
              "data": {"src_ip": "203.0.113.9", "password": "hidden"}})
    s.insert({"id": "e2", "event_type": "alert", "source": "sagan",
              "host": "sensor2", "timestamp": "2026-12-03T11:00:00Z",
              "tenant": "tenant-b",
              "data": {"alert": {"signature": "test", "severity": 3}}})
    s.audit("alice", "case_view", "case-1", tenant="tenant-a")
    s.set_case_state("case-1", status="open", tenant="tenant-a",
                     title="Test case")
    s.add_case_comment("case-1", "alice", "looked at it")
    s.add_case_evidence("case-1", "alice", "hash", "abc")
    s.add_case_attachment("case-1", "alice", "note.txt", b"evidence")
    s.set_alert_state(eid, status="ack", assignee="alice", note="seen")
    s.save_report({"repo": "demo", "dependencies": [{"name": "pkg"}]})
    s.save_object("dashboard", "dash", {"panels": []})
    s.save_search("dns", "q=example.com")
    s.record_reject({"time": "2026-12-03T12:00:00Z", "event_type": "flow",
                     "source": "x", "host": "h",
                     "error": "bad schema", "tenant": "tenant-a"})
    s.close()
    cipher = EnvelopeCipher(
        LocalKeyProvider(tmp_path / "kek.bin"),
        FileKeyStore(tmp_path / "keys.json"))
    return db, cipher


def test_migrate_and_verify(tmp_path: Path, pg_dsn: str):
    db, cipher = _source(tmp_path)
    counts = migrate(db, pg_dsn, cipher)
    assert counts["events"] == 2
    assert counts["case_evidence"] == 1
    assert counts["case_attachments"] == 1
    assert counts["reports"] == 1
    assert counts["saved_objects"] == 1
    assert counts["saved_searches"] == 1
    assert counts["alert_state"] == 1
    assert counts["tenants"] >= 2
    result = verify(db, pg_dsn, cipher)
    assert result["match"] is True, result
    assert result["decrypted_sample"] == 2

    with psycopg.connect(pg_dsn) as pg:
        with pg.cursor() as cur:
            cur.execute("SELECT tenant_id, payload_enc FROM events ORDER BY id")
            rows = cur.fetchall()
            assert {r[0] for r in rows} == {"tenant-a", "tenant-b"}
            for tenant, payload in rows:
                event = cipher.decrypt_event(bytes(payload), tenant)
                assert event["event_type"] in ("flow", "alert")

            cur.execute("SET ROLE oculi_app")
            cur.execute("SET oculi.tenant_id = 'tenant-a'")
            cur.execute("SELECT count(*) FROM events")
            assert cur.fetchone()[0] == 1
            cur.execute("RESET ROLE")

    # Re-running must not duplicate events or comments.
    counts2 = migrate(db, pg_dsn, cipher)
    assert counts2["events"] == 2
    with psycopg.connect(pg_dsn) as pg:
        with pg.cursor() as cur:
            cur.execute("SELECT count(*) FROM events")
            assert cur.fetchone()[0] == 2
            cur.execute("SELECT count(*) FROM case_comments")
            assert cur.fetchone()[0] == 1
