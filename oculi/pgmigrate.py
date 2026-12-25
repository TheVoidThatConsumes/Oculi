"""SQLite -> enterprise PostgreSQL migration (phase 1).

Copies events, audit rows, case state/comments, and ingest rejects into the
RLS/partitioned schema.  Event payloads are envelope-encrypted per tenant;
searchable metadata is written to ``payload_meta``.

The migration is idempotent for events: rows without an ``event_id`` get a
stable ``oculi-sqlite-<rowid>`` id so a re-run does not duplicate them.
Audit/reject/comment rows use a natural-key existence check.
"""
from __future__ import annotations

import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any

from .envelope import EnvelopeCipher


def _connect(dsn: str):
    try:
        import psycopg  # type: ignore
    except ImportError as exc:  # pragma: no cover - exercised by installs
        raise RuntimeError(
            "PostgreSQL support requires psycopg: pip install 'oculi[postgres]'"
        ) from exc
    return psycopg.connect(dsn)


def _tables(con: sqlite3.Connection) -> set[str]:
    return {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def _ts(value: Any) -> datetime.datetime | None:
    if value is None or value == "":
        return None
    text = str(value).strip()
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _month(dt: datetime.datetime) -> tuple[str, str]:
    start = dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start.month == 12:
        end = start.replace(year=start.year + 1, month=1)
    else:
        end = start.replace(month=start.month + 1)
    return start.date().isoformat(), end.date().isoformat()


def ensure_event_partition(cur, dt: datetime.datetime,
                           created: set[str]) -> None:
    """Create the monthly partition for ``dt`` if it does not exist."""
    start, end = _month(dt)
    name = "events_" + start[:7].replace("-", "_")
    if name in created:
        return
    # DDL does not accept bind parameters in PostgreSQL; start/end are
    # generated ISO dates, not user input.
    cur.execute(
        f"CREATE TABLE IF NOT EXISTS {name} PARTITION OF events "
        f"FOR VALUES FROM ('{start}') TO ('{end}')")
    cur.execute(
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO oculi_app")
    created.add(name)


def _tenant_set(con: sqlite3.Connection, tables: set[str]) -> list[str]:
    tenants = {"default"}
    for table in ("events", "audit_log", "case_state", "ingest_rejects"):
        if table not in tables:
            continue
        try:
            rows = con.execute(
                f"SELECT DISTINCT tenant FROM {table} "
                "WHERE tenant IS NOT NULL AND tenant <> ''").fetchall()
        except sqlite3.DatabaseError:
            continue
        tenants.update(str(r[0])[:64] for r in rows)
    return sorted(tenants)


def _case_tenant_map(con: sqlite3.Connection, tables: set[str]) -> dict[str, str]:
    if "case_state" not in tables:
        return {}
    try:
        rows = con.execute(
            "SELECT id, tenant FROM case_state").fetchall()
    except sqlite3.DatabaseError:
        return {}
    return {str(r[0]): (str(r[1]) if r[1] else "default") for r in rows}


def migrate(sqlite_path: str | Path, dsn: str, cipher: EnvelopeCipher, *,
            batch: int = 500, dry_run: bool = False) -> dict[str, Any]:
    """Copy a SQLite Oculi database into an initialized Postgres schema."""
    path = Path(sqlite_path)
    if not path.is_file():
        raise FileNotFoundError(path)
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    tables = _tables(con)
    if "events" not in tables:
        raise ValueError("source is not an Oculi database (no events table)")
    tenants = _tenant_set(con, tables)
    counts: dict[str, int] = {"tenants": 0, "events": 0, "audit": 0,
                              "case_state": 0, "case_comments": 0,
                              "case_evidence": 0, "case_attachments": 0,
                              "reports": 0, "saved_objects": 0,
                              "saved_searches": 0, "alert_state": 0,
                              "rejects": 0, "skipped": 0}
    if dry_run:
        counts["events"] = int(con.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        for table, key in (("audit_log", "audit"), ("case_state", "case_state"),
                           ("case_comments", "case_comments"),
                           ("ingest_rejects", "rejects")):
            if table in tables:
                counts[key] = int(con.execute(
                    f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        con.close()
        counts["dry_run"] = True
        return counts

    pg = _connect(dsn)
    created_partitions: set[str] = set()
    event_map: dict[int, int] = {}
    try:
        with pg.transaction():
            with pg.cursor() as cur:
                for tenant in tenants:
                    cur.execute(
                        "INSERT INTO tenants(id, name) VALUES (%s, %s) "
                        "ON CONFLICT (id) DO NOTHING", (tenant, tenant))
                    counts["tenants"] += 1
                    wrapped = cipher.ensure_key(tenant)
                    cur.execute(
                        "INSERT INTO tenant_keys(tenant_id, key_id, wrapped_dek) "
                        "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                        (tenant, wrapped.key_id, wrapped.wrapped))

                rows = con.execute(
                    "SELECT id, event_id, event_type, source, host, ts, tenant, "
                    "payload FROM events ORDER BY id").fetchall()
                for row in rows:
                    try:
                        event = json.loads(row["payload"])
                    except (TypeError, json.JSONDecodeError):
                        counts["skipped"] += 1
                        continue
                    if not isinstance(event, dict):
                        counts["skipped"] += 1
                        continue
                    tenant = str(row["tenant"] or event.get("tenant") or "default")[:64]
                    dt = _ts(row["ts"])
                    if dt is None:
                        counts["skipped"] += 1
                        continue
                    ensure_event_partition(cur, dt, created_partitions)
                    payload, meta = cipher.encrypt_event(event, tenant)
                    severity = meta.get("alert_severity", meta.get("severity"))
                    try:
                        severity = int(severity) if severity is not None else None
                    except (TypeError, ValueError):
                        severity = None
                    event_id = row["event_id"] or f"oculi-sqlite-{row['id']}"
                    cur.execute(
                        "INSERT INTO events(tenant_id, event_id, event_type, "
                        "source, host, ts, severity, key_id, payload_enc, "
                        "payload_meta) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb) "
                        "ON CONFLICT DO NOTHING RETURNING id",
                        (tenant, str(event_id), str(row["event_type"]),
                         str(row["source"]), str(row["host"]), dt, severity,
                         cipher.key_id_for(payload), payload,
                         json.dumps(meta, sort_keys=True)))
                    inserted = cur.fetchone()
                    if inserted:
                        event_map[int(row["id"])] = int(inserted[0])
                    counts["events"] += 1

                if "audit_log" in tables:
                    for row in con.execute(
                            "SELECT ts, tenant, actor, action, target, detail, "
                            "prev_hash, entry_hash FROM audit_log ORDER BY id"):
                        dt = _ts(row["ts"])
                        if dt is None:
                            counts["skipped"] += 1
                            continue
                        # Preserve the exact bytes the SQLite chain was hashed
                        # over: the stored detail is the canonical JSON string
                        # from the original audit() call, so pass it straight to
                        # ::jsonb. Re-parsing/re-serializing here would change
                        # the bytes and invalidate entry_hash/prev_hash.
                        detail = row["detail"]
                        if isinstance(detail, str):
                            try:
                                json.loads(detail)
                                detail_json = detail
                            except json.JSONDecodeError:
                                detail_json = json.dumps({"text": detail})
                        else:
                            detail_json = json.dumps(detail or {})
                        cur.execute(
                            "INSERT INTO audit_log(ts, tenant_id, actor, action, "
                            "target, detail, prev_hash, entry_hash) "
                            "SELECT %s,%s,%s,%s,%s,%s::jsonb,%s,%s "
                            "WHERE NOT EXISTS (SELECT 1 FROM audit_log WHERE "
                            "tenant_id=%s AND ts=%s AND actor=%s AND action=%s "
                            "AND target IS NOT DISTINCT FROM %s)",
                            (dt, str(row["tenant"] or "default"),
                             str(row["actor"]), str(row["action"]),
                             row["target"], detail_json,
                             row["prev_hash"], row["entry_hash"],
                             str(row["tenant"] or "default"), dt,
                             str(row["actor"]), str(row["action"]),
                             row["target"]))
                        counts["audit"] += 1

                case_tenants = _case_tenant_map(con, tables)
                if "case_state" in tables:
                    for row in con.execute(
                            "SELECT id, status, assignee, title, host, note, due, "
                            "tenant FROM case_state ORDER BY id"):
                        tenant = str(row["tenant"] or "default")
                        cur.execute(
                            "INSERT INTO case_state(tenant_id, id, status, "
                            "assignee, title, host, note, due, updated) "
                            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,now()) "
                            "ON CONFLICT (tenant_id, id) DO UPDATE SET "
                            "status=EXCLUDED.status, assignee=EXCLUDED.assignee, "
                            "title=EXCLUDED.title, host=EXCLUDED.host, "
                            "note=EXCLUDED.note, due=EXCLUDED.due, updated=now()",
                            (tenant, str(row["id"]), str(row["status"] or "open"),
                             row["assignee"], row["title"], row["host"],
                             row["note"],
                             (_ts(row["due"]).date() if _ts(row["due"]) else None)))
                        counts["case_state"] += 1

                if "case_comments" in tables:
                    for row in con.execute(
                            "SELECT case_id, ts, actor, body "
                            "FROM case_comments ORDER BY id"):
                        tenant = case_tenants.get(str(row["case_id"]), "default")
                        dt = _ts(row["ts"])
                        if dt is None:
                            counts["skipped"] += 1
                            continue
                        cur.execute(
                            "INSERT INTO case_comments(tenant_id, case_id, ts, "
                            "actor, body) SELECT %s,%s,%s,%s,%s WHERE NOT EXISTS "
                            "(SELECT 1 FROM case_comments WHERE tenant_id=%s AND "
                            "case_id=%s AND ts=%s AND actor=%s AND body=%s)",
                            (tenant, str(row["case_id"]), dt, str(row["actor"]),
                             str(row["body"]), tenant, str(row["case_id"]), dt,
                             str(row["actor"]), str(row["body"])))
                        counts["case_comments"] += 1

                if "case_evidence" in tables:
                    for row in con.execute(
                            "SELECT case_id, ts, actor, kind, value, note "
                            "FROM case_evidence ORDER BY id"):
                        tenant = case_tenants.get(str(row["case_id"]), "default")
                        dt = _ts(row["ts"])
                        if dt is None:
                            counts["skipped"] += 1
                            continue
                        cur.execute(
                            "INSERT INTO case_evidence(tenant_id,case_id,ts,"
                            "actor,kind,value,note) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                            (tenant, str(row["case_id"]), dt, str(row["actor"]),
                             str(row["kind"]), str(row["value"]), row["note"]))
                        counts["case_evidence"] += 1

                if "case_attachments" in tables:
                    for row in con.execute(
                            "SELECT case_id, ts, actor, filename, sha256, size, "
                            "note, data FROM case_attachments ORDER BY id"):
                        tenant = case_tenants.get(str(row["case_id"]), "default")
                        dt = _ts(row["ts"])
                        if dt is None:
                            counts["skipped"] += 1
                            continue
                        raw = bytes(row["data"])
                        if raw.startswith(b"OCL1"):
                            try:
                                raw = cipher.decrypt_bytes(
                                    raw, tenant, purpose=b"attachment")
                            except Exception:
                                counts["skipped"] += 1
                                continue
                        stored = cipher.encrypt_bytes(
                            raw, tenant, purpose=b"attachment")
                        cur.execute(
                            "INSERT INTO case_attachments(tenant_id,case_id,ts,"
                            "actor,filename,sha256,size,note,data) "
                            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (tenant, str(row["case_id"]), dt, str(row["actor"]),
                             str(row["filename"]), str(row["sha256"]),
                             int(row["size"]), row["note"], stored))
                        counts["case_attachments"] += 1

                if "reports" in tables:
                    for row in con.execute(
                            "SELECT tenant, name, payload, created "
                            "FROM reports ORDER BY id"):
                        tenant = str(row["tenant"] or "default")
                        try:
                            payload = json.loads(row["payload"])
                        except (TypeError, json.JSONDecodeError):
                            counts["skipped"] += 1
                            continue
                        cur.execute(
                            "INSERT INTO reports(tenant_id,name,payload) "
                            "VALUES (%s,%s,%s::jsonb)",
                            (tenant, row["name"], json.dumps(payload)))
                        counts["reports"] += 1

                if "saved_objects" in tables:
                    for row in con.execute(
                            "SELECT tenant, type, name, payload FROM saved_objects "
                            "ORDER BY id"):
                        try:
                            payload = json.loads(row["payload"])
                        except (TypeError, json.JSONDecodeError):
                            counts["skipped"] += 1
                            continue
                        cur.execute(
                            "INSERT INTO saved_objects(tenant_id,type,name,payload) "
                            "VALUES (%s,%s,%s,%s::jsonb)",
                            (str(row["tenant"] or "default"), str(row["type"]),
                             str(row["name"]), json.dumps(payload)))
                        counts["saved_objects"] += 1

                if "saved_searches" in tables:
                    for row in con.execute(
                            "SELECT tenant, name, query FROM saved_searches "
                            "ORDER BY id"):
                        cur.execute(
                            "INSERT INTO saved_searches(tenant_id,name,query) "
                            "VALUES (%s,%s,%s)",
                            (str(row["tenant"] or "default"), str(row["name"]),
                             str(row["query"])))
                        counts["saved_searches"] += 1

                if "alert_state" in tables:
                    for row in con.execute(
                            "SELECT eid, status, assignee, note, reason "
                            "FROM alert_state ORDER BY eid"):
                        eid = event_map.get(int(row["eid"]))
                        if eid is None:
                            counts["skipped"] += 1
                            continue
                        tenant = "default"
                        cur.execute(
                            "INSERT INTO alert_state(tenant_id,eid,status,"
                            "assignee,note,reason) VALUES (%s,%s,%s,%s,%s,%s) "
                            "ON CONFLICT (tenant_id,eid) DO UPDATE SET "
                            "status=EXCLUDED.status, assignee=EXCLUDED.assignee, "
                            "note=EXCLUDED.note, reason=EXCLUDED.reason, "
                            "updated=now()",
                            (tenant, eid, str(row["status"] or "open"),
                             row["assignee"], row["note"], row["reason"]))
                        counts["alert_state"] += 1

                if "ingest_rejects" in tables:
                    for row in con.execute(
                            "SELECT ts, tenant, event_type, source, host, error "
                            "FROM ingest_rejects ORDER BY id"):
                        dt = _ts(row["ts"])
                        if dt is None:
                            counts["skipped"] += 1
                            continue
                        tenant = str(row["tenant"] or "default")
                        cur.execute(
                            "INSERT INTO ingest_rejects(ts, tenant_id, event_type, "
                            "source, host, error) SELECT %s,%s,%s,%s,%s,%s "
                            "WHERE NOT EXISTS (SELECT 1 FROM ingest_rejects WHERE "
                            "tenant_id=%s AND ts=%s AND error=%s)",
                            (dt, tenant, row["event_type"], row["source"],
                             row["host"], str(row["error"]), tenant, dt,
                             str(row["error"])))
                        counts["rejects"] += 1
    finally:
        pg.close()
        con.close()
    return counts


def verify(sqlite_path: str | Path, dsn: str, cipher: EnvelopeCipher) -> dict[str, Any]:
    """Compare source/target counts and decrypt one event per tenant."""
    path = Path(sqlite_path)
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    tables = _tables(con)
    source = {"events": int(con.execute(
        "SELECT COUNT(*) FROM events").fetchone()[0])}
    for table, key in (("audit_log", "audit"), ("case_state", "case_state"),
                       ("case_comments", "case_comments"),
                       ("ingest_rejects", "rejects")):
        source[key] = (int(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                       if table in tables else 0)
    con.close()
    pg = _connect(dsn)
    target: dict[str, int] = {}
    decrypted = 0
    try:
        with pg.cursor() as cur:
            for table, key in (("events", "events"), ("audit_log", "audit"),
                               ("case_state", "case_state"),
                               ("case_comments", "case_comments"),
                               ("ingest_rejects", "rejects")):
                cur.execute(f"SELECT COUNT(*) FROM {table}")
                target[key] = int(cur.fetchone()[0])
            cur.execute("SELECT tenant_id, payload_enc FROM events "
                        "ORDER BY id LIMIT 1000")
            for tenant, payload in cur.fetchall():
                cipher.decrypt_event(bytes(payload), str(tenant))
                decrypted += 1
    finally:
        pg.close()
    return {"source": source, "target": target,
            "match": source == target, "decrypted_sample": decrypted}
