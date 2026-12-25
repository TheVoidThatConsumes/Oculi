"""SQLite storage backend for Oculi.

Single-file, WAL-mode, offline. Events are stored as JSON in a TEXT column and
indexed by event_type, source, host, and timestamp for fast dashboard queries.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from . import sanitize
from .auditlog import GENESIS, audit_hash


# Field names reach SQLite's json_extract() as a JSON path.  Allowing quotes,
# parentheses or whitespace here is a SQL-injection vector, so only dotted
# identifiers are accepted.  Values are always bound parameters.
_FIELD_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")
_TOP_LEVEL_FIELDS = {"event_type", "source", "host", "ts"}

# Case attachments are stored as SQLite BLOBs so `oculi backup` includes
# them.  Keep the cap low enough for the local single-node model.
MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024

# Some collectors are intentionally low-frequency.  A 15-minute heartbeat
# threshold is right for Wyrm health but would make daily inventory look dead.
_SOURCE_STALE_AFTER = {
    "wyrm-health": 900,
    "wyrm-devices": 86_400,
    "fim": 7_200,
    "sca": 7_200,
    "inventory": 172_800,
    "malware": 172_800,
}


def _day_aligned(value) -> bool:
    """True when a bound falls on a UTC day boundary (or is absent)."""
    return not value or bool(re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T00:00:00Z", str(value)))


def valid_field(field: str) -> bool:
    return bool(_FIELD_RE.fullmatch(str(field or "")))


class Storage:
    """A thin SQLite wrapper for Oculi events.

    Thread-safe: the server serves requests from a thread pool, so a single
    connection is guarded by a lock (SQLite connections are not usable across
    threads by default).
    """

    def __init__(self, path: str | Path, retention_days: int = 90,
                 vacuum_interval_days: int = 30, envelope=None):
        self.path = Path(path)
        # Aggregations above this many matching events run on the newest
        # window and say so; totals and the event page stay exact.
        self._agg_scan_cap = 200_000
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self.vacuum_interval_days = max(0, int(vacuum_interval_days))
        # Optional per-tenant envelope cipher.  When set, case attachments are
        # encrypted at rest; legacy plaintext attachments remain readable.
        self.envelope = envelope
        self._lock = threading.Lock()
        self._fts = False
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init()
        # Event payloads and SBOM reports are sensitive; keep the database and
        # its WAL sidecars private even when the process umask is permissive.
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(str(self.path) + suffix, 0o600)
            except OSError:
                pass

    def _init(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        # Readers can briefly overlap a writer; wait instead of failing an
        # ingest/search with "database is locked".
        self._conn.execute("PRAGMA busy_timeout=5000")
        # Aggregations rescan the same pages. A bounded page cache and memory
        # map take a five-aggregation search from ~8s to ~6.5s over 1.4M
        # events without assuming a large host.
        self._conn.execute("PRAGMA cache_size=-65536")
        self._conn.execute("PRAGMA mmap_size=268435456")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id   TEXT,
                event_type TEXT NOT NULL,
                source     TEXT NOT NULL,
                host       TEXT NOT NULL,
                ts         TEXT NOT NULL,
                tenant     TEXT NOT NULL DEFAULT 'default',
                payload    TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_source ON events(source)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_host ON events(host)"
        )
        # Aggregations group by JSON fields; without an expression index every
        # row pays a json_extract. These two dominate the default overview.
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_src_ip "
            "ON events(json_extract(payload, '$.data.src_ip'))"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_geo_src "
            "ON events(json_extract(payload, '$.data.geoip.src_ip.iso'))"
        )
        # Source health groups by source/host/sensor over the newest rows;
        # a covering index keeps that from scanning the whole table.
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_health "
            "ON events(source, host, json_extract(payload, '$.sensor_id'), ts)"
        )
        # Exact daily counts by dimension. Kept in step with inserts and
        # retention so wide-range aggregations do not need to sample.
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_stats (
                day        TEXT NOT NULL,
                source     TEXT NOT NULL,
                host       TEXT NOT NULL,
                event_type TEXT NOT NULL,
                tenant     TEXT NOT NULL DEFAULT 'default',
                n          INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day, source, host, event_type, tenant)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_daily_stats_tenant "
            "ON daily_stats(tenant, day)"
        )
        # One atomic statement: an interrupted backfill rolls back instead of
        # leaving a partial rollup that looks complete.
        if (self._conn.execute("SELECT 1 FROM events LIMIT 1").fetchone()
                and not self._conn.execute(
                    "SELECT 1 FROM daily_stats LIMIT 1").fetchone()):
            self._conn.execute(
                "INSERT INTO daily_stats(day, source, host, event_type, tenant, n) "
                "SELECT substr(ts,1,10), source, host, event_type, tenant, COUNT(*) "
                "FROM events GROUP BY 1,2,3,4,5"
            )
            self._conn.commit()
        try:
            self._conn.execute("ALTER TABLE events ADD COLUMN event_id TEXT")
        except sqlite3.OperationalError:
            pass  # already present
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id "
            "ON events(event_id) WHERE event_id IS NOT NULL"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS saved_objects (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                type       TEXT NOT NULL,
                name       TEXT NOT NULL,
                payload    TEXT NOT NULL,
                tenant     TEXT NOT NULL DEFAULT 'default',
                created    TEXT NOT NULL DEFAULT (datetime('now')),
                updated    TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS saved_searches (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                query      TEXT NOT NULL,
                tenant     TEXT NOT NULL DEFAULT 'default',
                created    TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_state (
                id       TEXT PRIMARY KEY,
                status   TEXT NOT NULL DEFAULT 'open',
                assignee TEXT,
                note     TEXT,
                due      TEXT,
                title    TEXT,
                host     TEXT,
                tenant   TEXT,
                severity TEXT,
                category TEXT,
                updated  TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_comments (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                ts      TEXT NOT NULL DEFAULT (datetime('now')),
                actor   TEXT NOT NULL,
                body    TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_case_comments_case "
            "ON case_comments(case_id, id)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_evidence (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                ts      TEXT NOT NULL DEFAULT (datetime('now')),
                actor   TEXT NOT NULL,
                kind    TEXT NOT NULL,
                value   TEXT NOT NULL,
                note    TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_case_evidence_case "
            "ON case_evidence(case_id, id)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_attachments (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id  TEXT NOT NULL,
                ts       TEXT NOT NULL DEFAULT (datetime('now')),
                actor    TEXT NOT NULL,
                filename TEXT NOT NULL,
                sha256   TEXT NOT NULL,
                size     INTEGER NOT NULL,
                note     TEXT,
                data     BLOB NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_case_attachments_case "
            "ON case_attachments(case_id, id)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_activity (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                ts      TEXT NOT NULL DEFAULT (datetime('now')),
                actor   TEXT NOT NULL,
                action  TEXT NOT NULL,
                detail  TEXT NOT NULL DEFAULT '{}'
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_case_activity_case "
            "ON case_activity(case_id, id)"
        )
        for column in ("due", "title", "host", "tenant", "severity", "category"):
            try:
                self._conn.execute(f"ALTER TABLE case_state ADD COLUMN {column} TEXT")
            except sqlite3.OperationalError:
                pass  # already present
        try:
            self._conn.execute("ALTER TABLE alert_state ADD COLUMN reason TEXT")
        except sqlite3.OperationalError:
            pass  # already present
        for table in ("saved_objects", "saved_searches", "reports",
                      "audit_log", "ingest_rejects"):
            try:
                self._conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN tenant TEXT NOT NULL "
                    "DEFAULT 'default'")
            except sqlite3.OperationalError:
                pass  # already present
        for column in ("prev_hash", "entry_hash"):
            try:
                self._conn.execute(
                    f"ALTER TABLE audit_log ADD COLUMN {column} TEXT")
            except sqlite3.OperationalError:
                pass  # already present
        try:
            self._conn.execute("ALTER TABLE events ADD COLUMN tenant TEXT")
        except sqlite3.OperationalError:
            pass  # already present
        # Backfill only the rows that still need it.  New databases get the
        # column via CREATE TABLE, and a migrated database has no NULL rows
        # after the first pass, so restarts do not rescan every event payload.
        if self._conn.execute(
                "SELECT 1 FROM events WHERE tenant IS NULL LIMIT 1").fetchone():
            self._conn.execute(
                "UPDATE events SET tenant=COALESCE("
                "json_extract(payload,'$.tenant'),'default') "
                "WHERE tenant IS NULL"
            )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_tenant_ts "
            "ON events(tenant, ts)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ingest_rejects (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         TEXT NOT NULL,
                event_type TEXT,
                source     TEXT,
                host       TEXT,
                error      TEXT NOT NULL,
                tenant     TEXT NOT NULL DEFAULT 'default'
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_state (
                eid      INTEGER PRIMARY KEY,
                status   TEXT NOT NULL DEFAULT 'open',
                assignee TEXT,
                note     TEXT,
                reason   TEXT,
                updated  TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                ts      TEXT NOT NULL DEFAULT (datetime('now')),
                actor   TEXT NOT NULL,
                action  TEXT NOT NULL,
                target  TEXT,
                detail  TEXT,
                tenant  TEXT NOT NULL DEFAULT 'default',
                prev_hash TEXT,
                entry_hash TEXT
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                name     TEXT,
                repo     TEXT,
                ts       TEXT,
                findings INTEGER NOT NULL DEFAULT 0,
                critical INTEGER NOT NULL DEFAULT 0,
                high     INTEGER NOT NULL DEFAULT 0,
                medium   INTEGER NOT NULL DEFAULT 0,
                low      INTEGER NOT NULL DEFAULT 0,
                info     INTEGER NOT NULL DEFAULT 0,
                dependencies INTEGER NOT NULL DEFAULT 0,
                payload  TEXT NOT NULL,
                tenant   TEXT NOT NULL DEFAULT 'default',
                created  TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                id            TEXT PRIMARY KEY,
                tenant        TEXT NOT NULL DEFAULT 'default',
                title         TEXT NOT NULL,
                summary       TEXT,
                status        TEXT NOT NULL DEFAULT 'open',
                severity      TEXT,
                category      TEXT,
                assignee      TEXT,
                created_by    TEXT,
                created_at    TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at    TEXT NOT NULL DEFAULT (datetime('now')),
                acknowledged_at TEXT,
                investigating_at TEXT,
                resolved_at   TEXT,
                closed_at     TEXT,
                sla_due_at    TEXT,
                idempotency_key TEXT,
                legacy_key    TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_cases_tenant_status "
            "ON cases(tenant, status, updated_at DESC)"
        )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_cases_tenant_idem "
            "ON cases(tenant, idempotency_key) "
            "WHERE idempotency_key IS NOT NULL"
        )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_cases_tenant_legacy "
            "ON cases(tenant, legacy_key) "
            "WHERE legacy_key IS NOT NULL"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_alerts (
                case_id  TEXT NOT NULL,
                tenant   TEXT NOT NULL DEFAULT 'default',
                alert_id TEXT NOT NULL,
                role     TEXT NOT NULL DEFAULT 'primary',
                added_by TEXT,
                added_at TEXT NOT NULL DEFAULT (datetime('now')),
                PRIMARY KEY (case_id, alert_id)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_case_alerts_tenant "
            "ON case_alerts(tenant, alert_id)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_observables (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id     TEXT NOT NULL,
                tenant      TEXT NOT NULL DEFAULT 'default',
                type        TEXT NOT NULL,
                value       TEXT NOT NULL,
                source      TEXT,
                confidence  INTEGER,
                first_seen  TEXT,
                last_seen   TEXT,
                added_by    TEXT,
                added_at    TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(case_id, type, value)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_case_observables_tenant "
            "ON case_observables(tenant, type, value)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS content_packs (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                pack_id      TEXT NOT NULL,
                name         TEXT NOT NULL,
                version      TEXT NOT NULL,
                pack_sha256  TEXT NOT NULL,
                manifest     TEXT NOT NULL,
                active       INTEGER NOT NULL DEFAULT 0,
                installed_at TEXT NOT NULL DEFAULT (datetime('now')),
                installed_by TEXT NOT NULL DEFAULT '',
                source       TEXT,
                UNIQUE(pack_id, version)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_content_packs_name "
            "ON content_packs(name, active)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS content_rules (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                pack_id    TEXT NOT NULL,
                version    TEXT NOT NULL,
                rule_id    TEXT NOT NULL,
                name       TEXT,
                title      TEXT,
                source     TEXT,
                owner      TEXT,
                status     TEXT,
                revision   TEXT,
                file       TEXT,
                fixture    TEXT,
                UNIQUE(pack_id, version, rule_id)
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS content_correlations (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                pack_id    TEXT NOT NULL,
                version    TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                name       TEXT,
                title      TEXT,
                type       TEXT,
                owner      TEXT,
                revision   TEXT,
                file       TEXT,
                fixture    TEXT,
                UNIQUE(pack_id, version, correlation_id)
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS content_installs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                pack_id     TEXT NOT NULL,
                version     TEXT NOT NULL,
                pack_sha256 TEXT NOT NULL,
                installed_at TEXT NOT NULL DEFAULT (datetime('now')),
                installed_by TEXT NOT NULL DEFAULT '',
                source      TEXT,
                action      TEXT NOT NULL DEFAULT 'install'
            )
            """
        )
        try:
            self._conn.execute("ALTER TABLE reports ADD COLUMN dependencies INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError:
            pass  # already present
        self._conn.commit()
        self._init_fts()
        # SSE subscribers (queues); not persisted. Cap concurrent subscribers
        # so a misbehaving client cannot pin an unbounded number of threads.
        self._subscribers: list = []
        self.MAX_SUBSCRIBERS = 64

    def _init_fts(self) -> None:
        """Create the FTS5 index and keep it in sync with events.

        FTS5 is optional: distros can build SQLite without it.  The LIKE
        fallback keeps search working if the virtual table cannot be created.
        """
        try:
            self._conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5("
                "event_type, source, host, payload, "
                "content='events', content_rowid='id')"
            )
            self._conn.executescript(
                """
                CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
                  INSERT INTO events_fts(rowid, event_type, source, host, payload)
                  VALUES (new.id, new.event_type, new.source, new.host, new.payload);
                END;
                CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
                  INSERT INTO events_fts(events_fts, rowid, event_type, source, host, payload)
                  VALUES ('delete', old.id, old.event_type, old.source, old.host, old.payload);
                END;
                CREATE TRIGGER IF NOT EXISTS events_au AFTER UPDATE ON events BEGIN
                  INSERT INTO events_fts(events_fts, rowid, event_type, source, host, payload)
                  VALUES ('delete', old.id, old.event_type, old.source, old.host, old.payload);
                  INSERT INTO events_fts(rowid, event_type, source, host, payload)
                  VALUES (new.id, new.event_type, new.source, new.host, new.payload);
                END;
                """
            )
            if not self._meta_get("fts.initialized"):
                self._conn.execute("INSERT INTO events_fts(events_fts) VALUES('rebuild')")
                self._meta_set("fts.initialized", "1")
            self._conn.commit()
            self._fts = True
        except sqlite3.OperationalError:
            self._fts = False
            try:
                self._conn.rollback()
            except sqlite3.Error:
                pass

    @staticmethod
    def _fts_query(q: str) -> str:
        terms = re.findall(r"[A-Za-z0-9_]+", q)[:20]
        return " AND ".join('"%s"' % term for term in terms)

    def _text_filter(self, q: str) -> tuple[str, list]:
        if self._fts:
            fts_q = self._fts_query(q)
            if fts_q:
                return ("id IN (SELECT rowid FROM events_fts "
                        "WHERE events_fts MATCH ?)"), [fts_q]
        return "LOWER(payload) LIKE ?", ["%" + q.lower() + "%"]

    def _insert_one(self, event: dict[str, Any]) -> int:
        event = sanitize.sanitize_event(event)
        event_id = event.get("id")
        event_id = str(event_id) if event_id not in (None, "") else None
        tenant = str(event.get("tenant") or "default")
        if event_id and tenant != "default":
            # Stable IDs are tenant-scoped so one tenant cannot suppress
            # another tenant's event by guessing/reusing an ID.
            event_id = f"{tenant}:{event_id}"
        cur = self._conn.execute(
            """
            INSERT OR IGNORE INTO events
                (event_id, event_type, source, host, ts, tenant, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event.get("event_type", "unknown"),
                event.get("source", "unknown"),
                event.get("host", "unknown"),
                event.get("timestamp", ""),
                str(event.get("tenant") or "default")[:64],
                json.dumps(event),
            ),
        )
        if not cur.rowcount:
            return 0
        self._conn.execute(
            "INSERT INTO daily_stats(day, source, host, event_type, tenant, n) "
            "VALUES (?, ?, ?, ?, ?, 1) "
            "ON CONFLICT(day, source, host, event_type, tenant) "
            "DO UPDATE SET n = n + 1",
            (
                str(event.get("timestamp", ""))[:10],
                str(event.get("source", "unknown")),
                str(event.get("host", "unknown")),
                str(event.get("event_type", "unknown")),
                str(event.get("tenant") or "default")[:64],
            ),
        )
        return cur.lastrowid

    def insert(self, event: dict[str, Any]) -> int:
        """Store a normalized event, notify SSE subscribers, return row id.

        Events with a stable ``id`` are idempotent: a duplicate is ignored and
        0 is returned.  The caller can use that to avoid double-counting
        retried batches (agent/Wyrm at-least-once delivery).
        """
        with self._lock:
            try:
                rowid = self._insert_one(event)
                self._conn.commit()
            except Exception:
                # Never leave a half-written transaction for the next write.
                self._conn.rollback()
                raise
        if rowid:
            self._notify(event)
        return rowid

    def insert_many(self, events: list[dict[str, Any]]) -> list[int]:
        """Insert a batch in one transaction; return one row id per event.

        Ingest batches can contain thousands of events.  Committing each one
        forces a WAL fsync per event, which dominates ingest cost on slow
        disks.  Duplicate/ignored rows return 0, exactly like ``insert``.
        """
        if not events:
            return []
        with self._lock:
            try:
                rowids = [self._insert_one(event) for event in events]
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        for rowid, event in zip(rowids, events):
            if rowid:
                self._notify(event)
        return rowids

    def _notify(self, event: dict[str, Any]) -> None:
        import queue
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

    def subscribe(self):
        import queue
        if len(self._subscribers) >= self.MAX_SUBSCRIBERS:
            return None
        q = queue.Queue(maxsize=1000)
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q) -> None:
        if q in self._subscribers:
            self._subscribers.remove(q)

    def query(
        self,
        event_type: str | None = None,
        source: str | None = None,
        host: str | None = None,
        limit: int = 100,
        since: str | None = None,
        until: str | None = None,
        q: str | None = None,
        ack_status: str | None = None,
        tenant: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        if tenant_sql:
            clauses.append(tenant_sql)
            params.extend(tenant_params)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if host:
            clauses.append("host = ?")
            params.append(host)
        if since:
            clauses.append("ts >= ?")
            params.append(since)
        if until:
            clauses.append("ts <= ?")
            params.append(until)
        if ack_status:
            status = str(ack_status).strip().lower()
            if status not in {"open", "ack", "closed"}:
                raise ValueError("ack_status must be open, ack or closed")
            if status == "open":
                clauses.append(
                    "id NOT IN (SELECT eid FROM alert_state "
                    "WHERE status IN ('ack','closed'))")
            else:
                clauses.append(
                    "id IN (SELECT eid FROM alert_state WHERE status=?)")
                params.append(status)
        if q:
            clause, qparams = self._text_filter(q)
            clauses.append(clause)
            params.extend(qparams)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload FROM events {where} ORDER BY ts DESC LIMIT ?",
                params,
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def iter_events(self, limit: int = 20_000) -> Iterator[dict[str, Any]]:
        """Yield stored events oldest-first for rule replay/backtests.

        Streams in bounded batches with a (ts, id) keyset cursor instead of
        materializing up to 200k payloads into memory at once.
        """
        limit = max(1, min(int(limit), 200_000))
        remaining = limit
        last_ts, last_id = "", 0
        while remaining > 0:
            batch = min(remaining, 10_000)
            with self._lock:
                rows = self._conn.execute(
                    "SELECT ts, id, payload FROM events WHERE "
                    "(ts > ? OR (ts = ? AND id > ?)) "
                    "ORDER BY ts ASC, id ASC LIMIT ?",
                    (last_ts, last_ts, last_id, batch),
                ).fetchall()
            if not rows:
                break
            for r in rows:
                last_ts, last_id = r["ts"], int(r["id"])
                try:
                    ev = json.loads(r["payload"])
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict):
                    yield ev
            remaining -= len(rows)
            if len(rows) < batch:
                break

    def iter_events_filtered(self, since: str | None = None,
                             until: str | None = None,
                             batch_size: int = 1000,
                             tenant: str | None = None) -> Iterator[dict]:
        """Yield events oldest-first in bounded batches for export.

        The lock is held only while each batch is read, so a large export does
        not block ingest for its full duration.
        """
        batch_size = max(1, min(int(batch_size), 10_000))
        last_id = 0
        while True:
            clauses = ["id > ?"]
            params: list[Any] = [last_id]
            tenant_sql, tenant_params = self._tenant_clause(tenant)
            if tenant_sql:
                clauses.append(tenant_sql)
                params.extend(tenant_params)
            if since:
                clauses.append("ts >= ?")
                params.append(since)
            if until:
                clauses.append("ts <= ?")
                params.append(until)
            params.append(batch_size)
            with self._lock:
                rows = self._conn.execute(
                    "SELECT id, payload FROM events WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY id ASC LIMIT ?",
                    params,
                ).fetchall()
            if not rows:
                break
            for row in rows:
                last_id = int(row["id"])
                try:
                    event = json.loads(row["payload"])
                except json.JSONDecodeError:
                    continue
                if isinstance(event, dict):
                    yield event
            if len(rows) < batch_size:
                break

    def count_tenant_events(self, tenant: str) -> int:
        with self._lock:
            return int(self._conn.execute(
                "SELECT COUNT(*) FROM events WHERE tenant=?",
                (str(tenant or "default")[:64],),
            ).fetchone()[0])

    def counts(self, tenant: str | None = None) -> dict[str, int]:
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        where = f"WHERE {tenant_sql}" if tenant_sql else ""
        # Serve from the daily_stats rollup (maintained on every insert) instead
        # of a full-table COUNT/GROUP BY on the hot /api/status and /counts path.
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_type, SUM(n) AS n FROM daily_stats {where} "
                "GROUP BY event_type",
                tenant_params,
            ).fetchall()
        return {r["event_type"]: int(r["n"]) for r in rows}

    def count_events_before(self, before: str) -> int:
        with self._lock:
            return int(self._conn.execute(
                "SELECT COUNT(*) FROM events WHERE ts < ?", (before,)
            ).fetchone()[0])

    def delete_events_before(self, before: str) -> int:
        """Delete archived hot-tier events; caller must persist the archive."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM events WHERE ts < ?", (before,))
            self._conn.execute(
                "DELETE FROM daily_stats WHERE day < ?", (str(before)[:10],))
            self._conn.commit()
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.DatabaseError:
                pass
            return cur.rowcount

    def redact_metadata(self, days: int, *, dry_run: bool = True,
                        batch: int = 500, actor: str = "system") -> dict:
        """Age out sensitive metadata while preserving identity fields.

        Events older than ``days`` have their payload rewritten in place with
        the shared redaction rules. Identity/index fields (event id, tenant,
        timestamp, type, source, host) are kept so deduplication and tenancy
        continue to work. Dry-run is the default.
        """
        from .privacy import redact_event_payload
        days = max(1, int(days))
        batch = max(1, min(int(batch), 5000))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        stats: dict = {"cutoff": cutoff, "dry_run": bool(dry_run),
                       "scanned": 0, "changed_events": 0, "fields": {},
                       "batches": 0}
        last_id = 0
        while True:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT id, payload FROM events WHERE id > ? AND ts < ? "
                    "ORDER BY id LIMIT ?", (last_id, cutoff, batch)).fetchall()
            if not rows:
                break
            updates = []
            for row in rows:
                last_id = row["id"]
                stats["scanned"] += 1
                try:
                    event = json.loads(row["payload"])
                except (TypeError, json.JSONDecodeError):
                    continue
                clean, fields = redact_event_payload(event)
                if not fields:
                    continue
                stats["changed_events"] += 1
                for key, count in fields.items():
                    stats["fields"][key] = stats["fields"].get(key, 0) + count
                updates.append((json.dumps(clean, separators=(",", ":")),
                                row["id"]))
            stats["batches"] += 1
            if updates and not dry_run:
                with self._lock:
                    self._conn.executemany(
                        "UPDATE events SET payload=? WHERE id=?", updates)
                    self._conn.commit()
                self.audit(actor, "privacy_redact",
                           target=f"through-id-{last_id}",
                           detail={"changed": len(updates),
                                   "cutoff": cutoff},
                           tenant="default")
        return stats

    def prune(self) -> int:
        """Drop events older than the retention window. Returns rows removed."""
        # Ingest normalizes timestamps to ``...Z``; compare in the same format
        # so lexical SQLite comparisons have no offset/designator surprise.
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.retention_days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._lock:
            cur = self._conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM daily_stats WHERE day < ?", (cutoff[:10],))
            # Attachments are larger than event rows; keep them under the same
            # retention window so evidence storage cannot grow forever.
            self._conn.execute(
                "DELETE FROM case_attachments "
                "WHERE ts < datetime('now', ?)",
                (f"-{max(0, int(self.retention_days))} days",),
            )
            self._conn.commit()
            try:
                # Keep the WAL from retaining deleted pages indefinitely.
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._conn.execute("PRAGMA optimize")
            except sqlite3.DatabaseError:
                pass
            self._maybe_vacuum()
            return cur.rowcount

    def _maybe_vacuum(self) -> None:
        """Reclaim deleted pages periodically, not on every prune tick."""
        if not self.vacuum_interval_days:
            return
        last = self._meta_get("vacuum.last")
        now = datetime.now(timezone.utc)
        if last:
            try:
                prev = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                if prev.tzinfo is None:
                    prev = prev.replace(tzinfo=timezone.utc)
                if (now - prev).days < self.vacuum_interval_days:
                    return
            except (TypeError, ValueError):
                pass
        try:
            self._conn.execute("VACUUM")
            self._meta_set("vacuum.last",
                           now.strftime("%Y-%m-%dT%H:%M:%SZ"))
            self._conn.commit()
        except sqlite3.DatabaseError:
            # Another reader can block VACUUM; try again on the next prune.
            pass

    def backup(self, dest: str | Path) -> Path:
        """Write a consistent online backup (safe while the server runs)."""
        target = Path(dest)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".tmp")
        # Flush the WAL so committed pages are on disk before the copy. This is
        # the only phase that needs the request lock; the page copy itself runs
        # on a separate connection below so it does not block reads/writes.
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(FULL)")
            except sqlite3.DatabaseError:
                pass
        try:
            tmp.unlink()
        except OSError:
            pass
        # Create the temp database 0600 before SQLite touches it; the process
        # umask must not expose event data during the backup.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        dst = sqlite3.connect(tmp)
        try:
            # Copy from a separate read connection to the live file: the online
            # backup API is consistent in WAL mode, and this keeps the long
            # copy off the single request connection (and its lock).
            src = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
            try:
                src.backup(dst)
            finally:
                src.close()
            dst.commit()
        finally:
            dst.close()
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        return target

    @staticmethod
    def verify_backup(path: str | Path) -> None:
        """Raise ValueError unless ``path`` is a readable Oculi database."""
        p = Path(path)
        if not p.is_file():
            raise ValueError(f"backup not found: {p}")
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            try:
                row = con.execute("PRAGMA integrity_check").fetchone()
                tables = {r[0] for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )}
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"not a SQLite database: {exc}") from exc
            if not row or row[0] != "ok":
                raise ValueError(f"backup integrity check failed: {row[0] if row else '?'}")
            if "events" not in tables:
                raise ValueError("backup is not an Oculi database (no events table)")
        finally:
            con.close()

    # ---- Elasticsearch-style search + aggregations (over SQLite) ----
    def _field_sql(self, field: str) -> str:
        if field in _TOP_LEVEL_FIELDS:
            return field
        if not valid_field(field):
            raise ValueError(f"invalid field: {field!r}")
        return "json_extract(payload, '$.%s')" % field

    @staticmethod
    def _flag_sampled(result, sampled: bool, size: int):
        if sampled and isinstance(result, dict):
            result["sampled"] = True
            result["sample_size"] = int(size)
        return result

    def _aggregate(self, conn, a: dict, source: str, where, params: list,
                   interval: int, sampled: bool = False) -> dict:
        """Compute one aggregation on a connection."""
        typ, field = a.get("type"), a.get("field")
        if typ == "date_histogram":
            iv = int(a.get("interval", interval) or interval)
            split = a.get("split")
            if split:
                fs = self._field_sql(split)
                rowsb = conn.execute(
                    f"SELECT (CAST(strftime('%s', ts) AS INTEGER)/?)*? AS b, {fs} AS k, COUNT(*) n "
                    f"FROM {source} {where()} GROUP BY b, k ORDER BY b",
                    [iv, iv] + params,
                ).fetchall()
                agg_map = {}
                for b, k, n in rowsb:
                    e = agg_map.setdefault(b, {"key": b, "count": 0, "series": {}})
                    e["count"] += n
                    e["series"][k if k is not None else "\u2014"] = n
                return {"buckets": [
                    {"key": datetime.fromtimestamp(b, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "count": e["count"], "series": e["series"]}
                    for b, e in sorted(agg_map.items())]}
            rowsb = conn.execute(
                f"SELECT (CAST(strftime('%s', ts) AS INTEGER)/?)*? AS b, COUNT(*) n FROM {source} {where()} GROUP BY b ORDER BY b",
                [iv, iv] + params,
            ).fetchall()
            return {"buckets": [
                {"key": datetime.fromtimestamp(b, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "count": n}
                for b, n in rowsb]}
        if typ in ("sample_terms", "sample_cardinality"):
            # Postgres samples a bounded window before bucketing. SQLite's
            # aggregation scan is already bounded and flags sampled results,
            # so the plain equivalent is the honest fallback rather than an
            # error that renders as an empty panel.
            typ = "terms" if typ == "sample_terms" else "cardinality"
        if typ == "terms":
            fs = self._field_sql(field)
            try:
                lim = int(a.get("size", 10))
            except (TypeError, ValueError) as exc:
                raise ValueError("aggregation size must be an integer") from exc
            if not 1 <= lim <= 1000:
                raise ValueError("aggregation size must be between 1 and 1000")
            rowsb = conn.execute(
                f"SELECT {fs} AS k, COUNT(*) n FROM {source} {where(fs + ' IS NOT NULL')} GROUP BY k ORDER BY n DESC LIMIT ?",
                params + [lim],
            ).fetchall()
            return {"buckets": [{"key": k, "count": n} for k, n in rowsb]}
        if typ == "cardinality":
            fs = self._field_sql(field)
            v = conn.execute(f"SELECT COUNT(DISTINCT {fs}) FROM {source} {where()}", params).fetchone()[0]
            return {"value": v}
        raise ValueError(f"unsupported aggregation type: {typ!r}")

    def _aggregate_all(self, aggs: list, source: str, where, params: list,
                       interval: int, sampled: bool = False) -> dict:
        """Run independent aggregations concurrently on read-only connections.

        SQLite releases the GIL while executing and WAL allows concurrent
        readers, so the scans overlap. Each worker reports its own error,
        exactly like the serial loop, and an in-memory database stays serial.
        """
        out: dict = {}
        if not self.path.is_file():
            for a in aggs:
                try:
                    out[a.get("name")] = self._flag_sampled(
                        self._aggregate(self._conn, a, source, where, params,
                                        interval),
                        sampled, self._agg_scan_cap)
                except Exception as exc:  # noqa: BLE001
                    out[a.get("name")] = {"error": str(exc)}
            return out

        def work(a):
            conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True,
                                   timeout=5)
            try:
                conn.execute("PRAGMA query_only=1")
                conn.execute("PRAGMA cache_size=-65536")
                conn.execute("PRAGMA mmap_size=268435456")
                return self._aggregate(conn, a, source, where, params, interval)
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=min(4, len(aggs))) as pool:
            futures = {pool.submit(work, a): a for a in aggs}
            for future, a in futures.items():
                try:
                    out[a.get("name")] = self._flag_sampled(
                        future.result(), sampled, self._agg_scan_cap)
                except Exception as exc:  # noqa: BLE001
                    out[a.get("name")] = {"error": str(exc)}
        return out

    def search(self, *, q=None, event_type=None, event_types=None, source=None, host=None,
               since=None, until=None, size=50, offset=0, sort="ts",
               order="desc", aggs=None, interval=60, filters=None,
               ack_status=None, assignee=None, unassigned=False,
               tenant=None, search_after=None, count=True):
        try:
            size = int(size)
            offset = int(offset)
            interval = int(interval)
        except (TypeError, ValueError) as exc:
            raise ValueError("size, offset and interval must be integers") from exc
        if not 0 <= size <= 1000:
            raise ValueError("size must be between 0 and 1000")
        if not 0 <= offset <= 10_000_000:
            raise ValueError("offset must be between 0 and 10000000")
        if not 1 <= interval <= 86_400:
            raise ValueError("interval must be between 1 and 86400")

        if q is not None and not isinstance(q, str):
            raise ValueError("q must be a string")
        if q is not None and len(q) > 2000:
            raise ValueError("q must be at most 2000 characters")
        if event_types is not None:
            if isinstance(event_types, str):
                event_types = [event_types]
            if (not isinstance(event_types, (list, tuple))
                    or len(event_types) > 50
                    or not all(isinstance(x, str) for x in event_types)):
                raise ValueError("event_types must be a list of at most 50 strings")
        if filters is not None and not isinstance(filters, (list, tuple)):
            raise ValueError("filters must be a list")
        if filters is not None and len(filters) > 50:
            raise ValueError("filters must contain at most 50 items")
        if aggs is not None and not isinstance(aggs, (list, tuple)):
            raise ValueError("aggs must be a list")
        if aggs is not None and len(aggs) > 20:
            raise ValueError("aggs must contain at most 20 items")
        if search_after is not None:
            if not (isinstance(search_after, (list, tuple))
                    and len(search_after) == 2):
                raise ValueError("search_after must be a [ts, id] pair")
        if not isinstance(count, bool):
            raise ValueError("count must be a boolean")

        for a in (aggs or []):
            if not isinstance(a, dict):
                raise ValueError("each aggregation must be an object")
            field = a.get("field")
            if field is not None and not valid_field(field):
                raise ValueError(f"invalid aggregation field: {field!r}")
            split = a.get("split")
            if split is not None and not valid_field(split):
                raise ValueError(f"invalid aggregation split: {split!r}")
            if a.get("type") in ("terms", "cardinality") and not field:
                raise ValueError(f"{a.get('type')} aggregation requires a field")
            if a.get("type") == "date_histogram":
                try:
                    iv = int(a.get("interval", interval) or interval)
                except (TypeError, ValueError) as exc:
                    raise ValueError("aggregation interval must be an integer") from exc
                if not 1 <= iv <= 86_400:
                    raise ValueError("aggregation interval must be between 1 and 86400")

        clauses, params = [], []
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        if tenant_sql:
            clauses.append(tenant_sql)
            params.extend(tenant_params)
        if event_types:
            clauses.append("event_type IN (%s)" % ",".join("?" * len(event_types)))
            params.extend(event_types)
        elif event_type:
            clauses.append("event_type=?"); params.append(event_type)
        if source: clauses.append("source=?"); params.append(source)
        if host: clauses.append("host=?"); params.append(host)
        if since: clauses.append("ts>=?"); params.append(since)
        if until: clauses.append("ts<=?"); params.append(until)
        if q:
            clause, qparams = self._text_filter(q)
            clauses.append(clause)
            params.extend(qparams)
        if ack_status:
            status = str(ack_status).strip().lower()
            if status not in {"open", "ack", "closed"}:
                raise ValueError("ack_status must be open, ack or closed")
            if status == "open":
                clauses.append(
                    "id NOT IN (SELECT eid FROM alert_state "
                    "WHERE status IN ('ack','closed'))")
            else:
                clauses.append(
                    "id IN (SELECT eid FROM alert_state WHERE status=?)")
                params.append(status)
        if assignee:
            clauses.append(
                "id IN (SELECT eid FROM alert_state WHERE assignee=?)")
            params.append(str(assignee))
        if unassigned:
            clauses.append(
                "id NOT IN (SELECT eid FROM alert_state "
                "WHERE assignee IS NOT NULL AND assignee != '')")
        for f in (filters or []):
            if not isinstance(f, dict):
                continue
            field = str(f.get("field") or "")
            op = str(f.get("op") or "contains").lower()
            # Invalid identifiers are ignored; accepted ones are safe to
            # interpolate after the strict check in _field_sql().
            if not valid_field(field):
                continue
            col = self._field_sql(field)
            val = f.get("value")
            if op == "exists":
                clauses.append(f"{col} IS NOT NULL" if f.get("value", True) else f"{col} IS NULL")
            elif op in ("eq", "equals", "="):
                clauses.append(f"{col} = ?"); params.append(val)
            elif op in ("in", "any"):
                vals = val if isinstance(val, (list, tuple)) else [val]
                if not vals:
                    clauses.append("0")
                else:
                    clauses.append(
                        f"{col} IN ({','.join('?' * len(vals))})")
                    params.extend(vals)
            elif op in ("ne", "!=", "not"):
                clauses.append(f"({col} IS NULL OR {col} != ?)"); params.append(val)
            elif op in ("contains", "like"):
                clauses.append(f"LOWER(CAST({col} AS TEXT)) LIKE ?")
                params.append("%" + str(val).lower() + "%")
            elif op in ("startswith", "prefix"):
                clauses.append(f"LOWER(CAST({col} AS TEXT)) LIKE ?")
                params.append(str(val).lower() + "%")
            elif op in ("endswith", "suffix"):
                clauses.append(f"LOWER(CAST({col} AS TEXT)) LIKE ?")
                params.append("%" + str(val).lower())
            elif op in ("gt", ">", "gte", ">=", "lt", "<", "lte", "<="):
                try:
                    num = float(val)
                except (TypeError, ValueError):
                    continue
                sqlop = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}.get(op, op)
                clauses.append(f"CAST({col} AS REAL) {sqlop} ?")
                params.append(num)

        def where(extra=None):
            cl = clauses + ([extra] if extra else [])
            return ("WHERE " + " AND ".join(cl)) if cl else ""

        order_sql = "ASC" if str(order).lower() == "asc" else "DESC"
        ts_sort = False
        if str(sort) == "severity":
            # Most severe first (1 is critical), then newest; events without
            # a severity rank last.
            order_by = ("COALESCE(CAST(json_extract(payload, "
                        "'$.data.alert.severity') AS INTEGER), 6) ASC, ts DESC")
        else:
            sort_col = sort if sort in ("ts", "event_type", "source", "host") else "ts"
            order_by = f"{sort_col} {order_sql}, id {order_sql}"
            ts_sort = sort_col == "ts"
        # Keyset pagination for the default ts sort: `search_after` carries the
        # last page's (ts, id), so the next page is a range scan instead of
        # SQLite skipping `offset` rows. `next_cursor` is returned for ts-sorted
        # pages regardless, so callers can opt into it after the first page.
        keyset_clause = ""
        keyset_params: list = []
        if search_after is not None and ts_sort:
            cursor_ts = str(search_after[0])
            cursor_id = int(search_after[1])
            if order_sql == "DESC":
                keyset_clause = "(ts < ? OR (ts = ? AND id < ?))"
            else:
                keyset_clause = "(ts > ? OR (ts = ? AND id > ?))"
            keyset_params = [cursor_ts, cursor_ts, cursor_id]
        out_aggs = {}
        with self._lock:
            total = (self._conn.execute(
                f"SELECT COUNT(*) FROM events {where()}", params).fetchone()[0]
                if count else None)
            limit_clause = "LIMIT ?" if keyset_clause else "LIMIT ? OFFSET ?"
            limit_params = ([int(size)] if keyset_clause
                            else [int(size), int(offset)])
            rows = self._conn.execute(
                f"SELECT id, ts, payload FROM events {where(keyset_clause)} "
                f"ORDER BY {order_by} {limit_clause}",
                params + keyset_params + limit_params,
            ).fetchall()
            agg_list = list(aggs or [])
            rollup_aggs: dict = {}
            if (agg_list and q is None and not filters and not ack_status
                    and not assignee and not unassigned
                    and event_type is None and not event_types
                    and not source and not host
                    and _day_aligned(since) and _day_aligned(until)
                    and all(a.get("type") == "terms"
                            and a.get("field") in ("source", "host", "event_type")
                            for a in agg_list)):
                tenant_sql, tenant_params = self._tenant_clause(tenant)
                rwhere, rparams = [], list(tenant_params)
                if tenant_sql:
                    rwhere.append(tenant_sql)
                if since:
                    rwhere.append("day >= ?"); rparams.append(str(since)[:10])
                if until:
                    rwhere.append("day <= ?"); rparams.append(str(until)[:10])
                clause = ("WHERE " + " AND ".join(rwhere)) if rwhere else ""
                for a in agg_list:
                    try:
                        lim = min(1000, max(1, int(a.get("size", 10))))
                    except (TypeError, ValueError):
                        lim = 10
                    field = a["field"]
                    rowsr = self._conn.execute(
                        f"SELECT {field} AS k, SUM(n) AS c FROM daily_stats "
                        f"{clause} GROUP BY k ORDER BY c DESC LIMIT ?",
                        rparams + [lim]).fetchall()
                    rollup_aggs[str(a.get("name"))] = {"buckets": [
                        {"key": k, "count": int(c)} for k, c in rowsr]}
            sampled = bool(agg_list) and total is not None and total > self._agg_scan_cap
            if sampled:
                agg_source = ("(SELECT * FROM events " + where()
                              + " ORDER BY ts DESC LIMIT ?)")
                agg_params = params + [int(self._agg_scan_cap)]

                def agg_where(extra=None):
                    return ("WHERE " + extra) if extra else ""
            else:
                agg_source, agg_params, agg_where = "events", params, where
            for name, value in rollup_aggs.items():
                out_aggs[name] = value
            # Aggregations the rollup already answered exactly are not
            # recomputed from the raw events.
            remaining = [a for a in agg_list
                         if a.get("name") not in rollup_aggs]
            if len(remaining) > 1:
                out_aggs.update(self._aggregate_all(
                    remaining, agg_source, agg_where, agg_params, interval,
                    sampled))
            else:
                for a in remaining:
                    try:
                        out_aggs[a.get("name")] = self._flag_sampled(
                            self._aggregate(self._conn, a, agg_source,
                                            agg_where, agg_params, interval),
                            sampled, self._agg_scan_cap)
                    except Exception as exc:  # noqa: BLE001
                        out_aggs[a.get("name")] = {"error": str(exc)}
            hits = []
            for r in rows:
                try:
                    ev = json.loads(r["payload"])
                except json.JSONDecodeError:
                    continue
                ev["_eid"] = r["id"]
                hits.append(ev)
            eids = [h["_eid"] for h in hits if h.get("event_type") == "alert"]
            if eids:
                marks = ",".join("?" * len(eids))
                states = {st["eid"]: st for st in self._conn.execute(
                    f"SELECT eid, status, assignee, note, reason FROM alert_state WHERE eid IN ({marks})",
                    eids,
                ).fetchall()}
                # One join for every alert in the page: ack state and the
                # first-class cases each alert is already linked to. This is
                # what makes edge group actions truthful without an N+1
                # request per group.
                alert_keys = [str(eid) for eid in eids]
                link_marks = ",".join("?" * len(alert_keys))
                link_sql = (
                    "SELECT ca.alert_id, ca.role, c.id AS case_id, "
                    "c.title, c.status, c.severity FROM case_alerts ca "
                    "JOIN cases c ON c.id=ca.case_id AND c.tenant=ca.tenant "
                    f"WHERE ca.alert_id IN ({link_marks})")
                link_params: list[Any] = list(alert_keys)
                if tenant:
                    link_sql += " AND ca.tenant=?"
                    link_params.append(tenant)
                links: dict[str, list[dict]] = {}
                try:
                    for row in self._conn.execute(
                            link_sql, link_params).fetchall():
                        links.setdefault(str(row["alert_id"]), []).append({
                            "id": row["case_id"],
                            "title": row["title"],
                            "status": row["status"],
                            "severity": row["severity"],
                            "role": row["role"],
                        })
                except sqlite3.Error:
                    # Older/partial databases can lack the case tables. Alert
                    # search is core and must degrade to "no links", not fail.
                    links = {}
                for h in hits:
                    if h.get("event_type") != "alert":
                        continue
                    st = states.get(h["_eid"])
                    h["ack_status"] = st["status"] if st else "open"
                    h["ack_assignee"] = st["assignee"] if st else None
                    h["ack_note"] = st["note"] if st else None
                    h["ack_reason"] = st["reason"] if st else None
                    h["case_links"] = links.get(str(h["_eid"]), [])
        result: dict[str, Any] = {"total": total, "hits": hits,
                                  "aggregations": out_aggs}
        if ts_sort:
            # A full page means there may be more; expose the cursor for the
            # next page (the last raw row's ts + id).
            result["next_cursor"] = (
                [rows[-1]["ts"], rows[-1]["id"]]
                if len(rows) == size and rows else None)
        return result

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _age_seconds(ts: str | None) -> int | None:
        if not ts:
            return None
        try:
            dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
        except (TypeError, ValueError):
            return None

    def source_health(self, limit: int = 200, stale_after: int = 900,
                      tenant: str | None = None,
                      lookback_seconds: int | None = None) -> list[dict]:
        """Last-seen and volume per (source, host), ordered by recency.

        ``stale`` is informational: low-volume collectors (FIM/inventory) can
        legitimately exceed the threshold, while heartbeat sources should not.
        """
        limit = max(1, min(int(limit), 1000))
        where, params = ("", []) if not tenant else ("WHERE tenant=?", [tenant])
        if lookback_seconds:
            # Anchor to the newest row, not wall-clock time, so an offline
            # export or a test fixture is judged on its own timeline.
            with self._lock:
                latest = self._conn.execute(
                    "SELECT MAX(ts) FROM events").fetchone()[0]
            cutoff = None
            if latest:
                try:
                    dt = datetime.fromisoformat(
                        str(latest).replace("Z", "+00:00"))
                    cutoff = (dt - timedelta(seconds=max(1, int(lookback_seconds)))
                              ).astimezone(timezone.utc).strftime(
                                  "%Y-%m-%dT%H:%M:%SZ")
                except ValueError:
                    cutoff = None
            if cutoff:
                where += (" AND " if where else "WHERE ") + "ts >= ?"
                params.append(cutoff)
        with self._lock:
            rows = self._conn.execute(
                "SELECT source, host, "
                "COALESCE(json_extract(payload,'$.sensor_id'),'') AS sensor_id, "
                "COUNT(*) AS n, MAX(ts) AS last "
                f"FROM events {where} GROUP BY source, host, sensor_id "
                "ORDER BY last DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        out = []
        for r in rows:
            age = self._age_seconds(r["last"])
            threshold = max(int(stale_after), _SOURCE_STALE_AFTER.get(r["source"], 0))
            out.append({
                "source": r["source"],
                "host": r["host"],
                "sensor_id": r["sensor_id"] or None,
                "count": r["n"],
                "last": r["last"],
                "age_seconds": age,
                "stale": age is not None and age > threshold,
            })
        return out

    # ---- supply-chain reports ----
    @staticmethod
    def _report_counts(report: dict) -> dict:
        c = {"findings": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
             "dependencies": len(report.get("dependencies") or [])}
        for f in (report.get("findings") or []):
            c["findings"] += 1
            sev = str(f.get("severity") or "").upper()
            if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                c[sev.lower()] += 1
        return c

    def save_report(self, report: dict, name: str | None = None,
                    tenant: str = "default") -> int:
        c = self._report_counts(report)
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO reports
                   (name, repo, ts, findings, critical, high, medium, low, info,
                    dependencies, payload, tenant)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (name or report.get("name") or (report.get("repo") or "report"),
                 report.get("repo"), report.get("timestamp"), c["findings"], c["critical"],
                 c["high"], c["medium"], c["low"], c["info"], c["dependencies"],
                 json.dumps(report), tenant or "default"),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_reports(self, limit: int = 100,
                     tenant: str | None = None) -> list[dict]:
        extra, params = ("", []) if not tenant else (" WHERE tenant=?", [tenant])
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, name, repo, ts, findings, critical, high, medium,
                          low, info, dependencies, tenant, created
                   FROM reports"""
                + extra + " ORDER BY id DESC LIMIT ?",
                [*params, int(limit)],
            ).fetchall()
        return [dict(r) for r in rows]

    def get_report(self, report_id: int,
                   tenant: str | None = None) -> dict | None:
        extra, params = ("", []) if not tenant else (" AND tenant=?", [tenant])
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM reports WHERE id=?" + extra,
                [int(report_id), *params],
            ).fetchone()
        if not row:
            return None
        out = dict(row)
        try:
            out["report"] = json.loads(out.pop("payload"))
        except json.JSONDecodeError:
            out["report"] = None
        return out

    @staticmethod
    def _dep_map(report: dict) -> dict:
        out = {}
        for d in (report or {}).get("dependencies") or []:
            name = d.get("name") or d.get("package")
            if not name:
                continue
            key = d.get("purl") or name
            if isinstance(key, str) and key.startswith("pkg:"):
                key = key.split("@", 1)[0]  # ignore version in the identity
            out[key] = {"name": name, "version": d.get("version"),
                        "severity": d.get("severity"), "purl": d.get("purl"),
                        "license": d.get("license")}
        if out:
            return out
        for f in (report or {}).get("findings") or []:
            if not isinstance(f, dict):
                continue
            name = f.get("package")
            if not name and str(f.get("category", "")).startswith("depend"):
                name = f.get("title")
            if not name:
                continue
            key = f.get("purl") or name
            if isinstance(key, str) and key.startswith("pkg:"):
                key = key.split("@", 1)[0]
            cur = out.setdefault(key, {"name": name, "version": f.get("version"),
                                       "severity": None, "purl": f.get("purl"),
                                       "license": None})
            sev = f.get("severity")
            rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            if sev and (not cur["severity"] or rank.get(sev, 9) < rank.get(cur["severity"], 9)):
                cur["severity"] = sev
        return out

    @staticmethod
    def _ver_tuple(v) -> tuple:
        import re as _re
        if not v:
            return ()
        return tuple(int(x) if x.isdigit() else x.lower()
                     for x in _re.split(r"[.\-+_]", str(v)))

    def report_diff(self, base_id: int, target_id: int,
                    tenant: str | None = None) -> dict | None:
        base = self.get_report(base_id, tenant)
        target = self.get_report(target_id, tenant)
        if not base or not target:
            return None
        b = self._dep_map(base.get("report") or {})
        t = self._dep_map(target.get("report") or {})
        added = [t[k] for k in t if k not in b]
        removed = [b[k] for k in b if k not in t]
        changed = []
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        for k in b:
            if k not in t:
                continue
            bv, tv = b[k].get("version"), t[k].get("version")
            bs, ts = b[k].get("severity"), t[k].get("severity")
            if bv == tv and bs == ts:
                continue
            direction = "same"
            if bv != tv:
                try:
                    direction = "upgrade" if self._ver_tuple(tv) > self._ver_tuple(bv) else "downgrade"
                except TypeError:
                    direction = "changed"
            changed.append({
                "name": t[k]["name"], "purl": t[k].get("purl"),
                "from_version": bv, "to_version": tv,
                "from_severity": bs, "to_severity": ts,
                "direction": direction,
                "severity_change": (rank.get(ts, 9) - rank.get(bs, 9)) if bs and ts else 0,
            })
        return {
            "base": {"id": base_id, "name": base.get("name"), "repo": base.get("repo")},
            "target": {"id": target_id, "name": target.get("name"), "repo": target.get("repo")},
            "added": added, "removed": removed, "changed": changed,
            "counts": {"added": len(added), "removed": len(removed),
                       "changed": len(changed), "base": len(b), "target": len(t)},
        }

    def delete_report(self, report_id: int, tenant: str | None = None) -> bool:
        extra, params = ("", []) if not tenant else (" AND tenant=?", [tenant])
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM reports WHERE id=?" + extra,
                [int(report_id), *params])
            self._conn.commit()
            return cur.rowcount > 0

    # ---- alarms ----
    def alert_summary(self, limit: int = 5000, tenant: str | None = None,
                      since=None, until=None) -> dict:
        limit = max(1, min(int(limit), 20000))
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        extra = f" AND {tenant_sql}" if tenant_sql else ""
        window, window_e, window_params = "", "", []
        if since:
            window += " AND ts>=?"; window_e += " AND e.ts>=?"
            window_params.append(since)
        if until:
            window += " AND ts<=?"; window_e += " AND e.ts<=?"
            window_params.append(until)
        params = [*tenant_params, *window_params]
        with self._lock:
            # No window: serve the exact total from the daily_stats rollup
            # (instant) instead of a full COUNT over the alert index.
            if not window:
                total_count = int(self._conn.execute(
                    "SELECT COALESCE(SUM(n),0) FROM daily_stats "
                    "WHERE event_type='alert'"
                    + (f" AND {tenant_sql}" if tenant_sql else ""),
                    tenant_params,
                ).fetchone()[0])
            else:
                total_count = self._conn.execute(
                    "SELECT COUNT(*) FROM events WHERE event_type='alert'"
                    + extra + window, params
                ).fetchone()[0]
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert'"
                + extra + window + " ORDER BY ts DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        sigs: dict[str, int] = {}
        hosts: dict[str, int] = {}
        for r in rows:
            try:
                ev = json.loads(r["payload"])
            except json.JSONDecodeError:
                continue
            a = (ev.get("data") or {}).get("alert") or {}
            sev[self._sev(a)] = sev.get(self._sev(a), 0) + 1
            sig = a.get("signature") or "alert"
            sigs[sig] = sigs.get(sig, 0) + 1
            host = ev.get("host") or "?"
            hosts[host] = hosts.get(host, 0) + 1
        with self._lock:
            # Count state over the same alert set as the page. Untracked
            # alerts are open, and state rows outside the window are ignored.
            ackrows = self._conn.execute(
                "SELECT COALESCE(s.status, 'open') AS status, COUNT(*) AS n "
                "FROM events e LEFT JOIN alert_state s ON s.eid=e.id "
                "WHERE e.event_type='alert'"
                + (f" AND e.{tenant_sql}" if tenant_sql else "")
                + window_e + " GROUP BY 1",
                params,
            ).fetchall()
        ack = {"open": 0, "ack": 0, "closed": 0}
        for r in ackrows:
            if r["status"] in ack:
                ack[r["status"]] = r["n"]
        return {
            "total": total_count,
            "sampled": len(rows),
            "sample_limit": limit,
            "severity": sev,
            "ack": ack,
            "signatures": [{"signature": k, "count": v}
                           for k, v in sorted(sigs.items(), key=lambda x: -x[1])[:50]],
            "hosts": [{"host": k, "count": v}
                      for k, v in sorted(hosts.items(), key=lambda x: -x[1])[:20]],
        }

    def alert_events(self, limit: int = 50000,
                     tenant: str | None = None) -> list[dict]:
        """Return recent alert payloads (used by the MITRE ATT&CK view)."""
        limit = max(1, min(int(limit), 200000))
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        extra = f" AND {tenant_sql}" if tenant_sql else ""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert'"
                + extra + " ORDER BY ts DESC LIMIT ?",
                [*tenant_params, limit],
            ).fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r["payload"]))
            except json.JSONDecodeError:
                continue
        return out

    def alert_meta_events(self, limit: int = 50000,
                          tenant: str | None = None) -> list[dict]:
        """Alert projection for cases, dashboards, and ATT&CK aggregation.

        SQLite stores alert payloads inline rather than in a separate
        projection table, so reuse the bounded alert query.
        """
        return self.alert_events(limit=limit, tenant=tenant)

    # ---- case / incident grouping (group related alerts) ----
    @staticmethod
    def case_key(title: str, host: str, bucket: int | None = None,
                 tenant: str | None = None) -> str:
        import hashlib
        raw = f"{title}|{host}"
        if bucket is not None:
            raw += f"|{bucket}"
        if tenant and tenant != "default":
            raw += f"|{tenant}"
        # Stable display key, not a security primitive.
        return hashlib.sha1(
            raw.encode(), usedforsecurity=False
        ).hexdigest()[:16]

    # ---- persistent ingest quality ----
    def meta_get(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def meta_set(self, key: str, value) -> None:
        with self._lock:
            self._meta_set(key, value)
            self._conn.commit()

    def _meta_get(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def _meta_set(self, key: str, value) -> None:
        self._conn.execute(
            "INSERT INTO meta (key, value) VALUES (?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def bump_ingest(self, accepted: int = 0, rejected: int = 0, generated: int = 0,
                    last_reject: str | None = None, last_reject_at: str | None = None) -> None:
        with self._lock:
            for key, inc in (("ingest.accepted", accepted),
                             ("ingest.rejected", rejected),
                             ("ingest.alerts_generated", generated)):
                cur = int(self._meta_get(key) or 0)
                self._meta_set(key, cur + int(inc))
            if last_reject is not None:
                self._meta_set("ingest.last_reject", last_reject)
            if last_reject_at is not None:
                self._meta_set("ingest.last_reject_at", last_reject_at)
            self._conn.commit()

    def ingest_stats(self) -> dict:
        with self._lock:
            return {
                "accepted": int(self._meta_get("ingest.accepted") or 0),
                "rejected": int(self._meta_get("ingest.rejected") or 0),
                "alerts_generated": int(self._meta_get("ingest.alerts_generated") or 0),
                "last_reject": self._meta_get("ingest.last_reject"),
                "last_reject_at": self._meta_get("ingest.last_reject_at"),
            }

    def record_reject(self, rec: dict) -> None:
        self.record_rejects([rec])

    def record_rejects(self, recs: list[dict]) -> None:
        if not recs:
            return
        with self._lock:
            self._conn.executemany(
                "INSERT INTO ingest_rejects "
                "(ts, event_type, source, host, error, tenant) "
                "VALUES (?,?,?,?,?,?)",
                [(r.get("time"), r.get("event_type"), r.get("source"),
                  r.get("host"), r.get("error", ""),
                  str(r.get("tenant") or "default")[:64]) for r in recs],
            )
            # Trim once per batch, not once per row: a poison batch of many
            # rejects must not produce one commit + one DELETE-subquery scan
            # per rejected event.
            self._conn.execute(
                "DELETE FROM ingest_rejects WHERE id NOT IN "
                "(SELECT id FROM ingest_rejects ORDER BY id DESC LIMIT 500)"
            )
            self._conn.commit()

    def recent_rejects(self, limit: int = 100,
                       tenant: str | None = None) -> list[dict]:
        where, params = ("", []) if not tenant else ("WHERE tenant=?", [tenant])
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts AS time, event_type, source, host, error, tenant "
                f"FROM ingest_rejects {where} ORDER BY id DESC LIMIT ?",
                [*params, int(limit)],
            ).fetchall()
        return [dict(r) for r in rows]

    # ---- first-class cases -------------------------------------------------
    CASE_STATUSES = {"open", "acknowledged", "investigating", "resolved",
                     "closed"}
    CASE_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

    @staticmethod
    def _case_scope(tenant: str | None) -> str:
        return str(tenant or "default")[:64] or "default"

    def create_case(self, title: str, *, tenant: str | None = None,
                    summary: str | None = None, severity: str | None = None,
                    category: str | None = None, assignee: str | None = None,
                    alert_ids: list | None = None,
                    observables: list | None = None,
                    sla_due_at: str | None = None,
                    idempotency_key: str | None = None,
                    actor: str = "system") -> dict:
        title = str(title or "").strip()[:500]
        if not title:
            raise ValueError("case title is required")
        if alert_ids is not None and not isinstance(alert_ids, list):
            raise ValueError("alert_ids must be an array")
        if observables is not None and not isinstance(observables, list):
            raise ValueError("observables must be an array")
        tenant = self._case_scope(tenant)
        if severity is not None:
            severity = str(severity).strip().upper() or None
            if severity and severity not in self.CASE_SEVERITIES:
                raise ValueError(
                    "severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO")
        if category is not None:
            category = str(category).strip()[:80] or None
        if assignee is not None:
            assignee = str(assignee).strip()[:200] or None
        if summary is not None:
            summary = str(summary).strip()[:10_000] or None
        if sla_due_at is not None:
            sla_due_at = str(sla_due_at).strip() or None
            if sla_due_at:
                try:
                    datetime.fromisoformat(
                        sla_due_at.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ValueError(
                        "sla_due_at must be an ISO date/datetime") from exc
        idempotency_key = (str(idempotency_key).strip()[:200]
                           if idempotency_key else None) or None
        if idempotency_key:
            with self._lock:
                row = self._conn.execute(
                    "SELECT id FROM cases WHERE tenant=? AND idempotency_key=?",
                    (tenant, idempotency_key)).fetchone()
            if row:
                return self.get_case(row["id"], tenant=tenant) or {}

        case_id = str(uuid.uuid4())
        with self._lock:
            self._conn.execute(
                """INSERT INTO cases
                     (id, tenant, title, summary, status, severity, category,
                      assignee, created_by, sla_due_at, idempotency_key)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (case_id, tenant, title, summary, "open", severity, category,
                 assignee, str(actor)[:200], sla_due_at, idempotency_key))
            self._insert_case_alerts(case_id, tenant, alert_ids or [], actor)
            self._insert_case_observables(
                case_id, tenant, observables or [], actor)
            self._record_case_activity(
                case_id, actor, "case.create",
                {"title": title, "severity": severity,
                 "category": category,
                 "alert_ids": len(alert_ids or []),
                 "observables": len(observables or [])})
            self._conn.commit()
        return self.get_case(case_id, tenant=tenant) or {}

    def _insert_case_alerts(self, case_id: str, tenant: str,
                            alert_ids: list, actor: str) -> None:
        seen = set()
        for item in alert_ids:
            if isinstance(item, dict):
                alert_id = str(item.get("id") or item.get("alert_id") or "")
                role = str(item.get("role") or "primary")
            else:
                alert_id = str(item or "")
                role = "primary"
            alert_id = alert_id.strip()[:200]
            if not alert_id or alert_id in seen:
                continue
            seen.add(alert_id)
            if role not in ("primary", "related"):
                role = "primary"
            self._conn.execute(
                "INSERT OR IGNORE INTO case_alerts "
                "(case_id, tenant, alert_id, role, added_by) "
                "VALUES (?,?,?,?,?)",
                (case_id, tenant, alert_id, role, str(actor)[:200]))

    def _insert_case_observables(self, case_id: str, tenant: str,
                                 observables: list, actor: str) -> None:
        for item in observables:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type") or item.get("kind") or "").strip()[:64]
            value = str(item.get("value") or "").strip()[:500]
            if not kind or not value:
                continue
            confidence = item.get("confidence")
            try:
                confidence = int(confidence) if confidence is not None else None
            except (TypeError, ValueError):
                confidence = None
            self._conn.execute(
                "INSERT OR IGNORE INTO case_observables "
                "(case_id, tenant, type, value, source, confidence, "
                "first_seen, last_seen, added_by) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (case_id, tenant, kind, value,
                 str(item.get("source") or "")[:200] or None,
                 confidence,
                 str(item.get("first_seen") or "")[:64] or None,
                 str(item.get("last_seen") or "")[:64] or None,
                 str(actor)[:200]))

    def get_case(self, case_id: str, *, tenant: str | None = None) -> dict | None:
        tenant = self._case_scope(tenant)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM cases WHERE id=? AND tenant=?",
                (str(case_id), tenant)).fetchone()
            if not row:
                return None
            item = dict(row)
            item["alerts"] = [dict(r) for r in self._conn.execute(
                "SELECT alert_id, role, added_by, added_at FROM case_alerts "
                "WHERE case_id=? AND tenant=? ORDER BY added_at, alert_id",
                (str(case_id), tenant)).fetchall()]
            item["observables"] = [dict(r) for r in self._conn.execute(
                "SELECT id, type, value, source, confidence, first_seen, "
                "last_seen, added_by, added_at FROM case_observables "
                "WHERE case_id=? AND tenant=? ORDER BY id",
                (str(case_id), tenant)).fetchall()]
            activity = []
            for r in self._conn.execute(
                    "SELECT id, case_id, ts, actor, action, detail "
                    "FROM case_activity WHERE case_id=? ORDER BY id ASC LIMIT 500",
                    (str(case_id),)).fetchall():
                entry = dict(r)
                try:
                    entry["detail"] = json.loads(entry.get("detail") or "{}")
                except (TypeError, ValueError):
                    entry["detail"] = {}
                activity.append(entry)
            item["activity"] = activity
            item["alert_count"] = len(item["alerts"])
            item["observable_count"] = len(item["observables"])
        return item

    def list_cases(self, *, tenant: str | None = None, status: str | None = None,
                   limit: int = 200) -> list[dict]:
        tenant = self._case_scope(tenant)
        limit = max(1, min(int(limit), 1000))
        where = ["tenant=?"]
        params: list = [tenant]
        if status:
            if status not in self.CASE_STATUSES:
                raise ValueError("invalid case status")
            where.append("status=?")
            params.append(status)
        sql = ("SELECT c.*, "
               "(SELECT COUNT(*) FROM case_alerts a WHERE a.case_id=c.id) "
               "AS alert_count, "
               "(SELECT COUNT(*) FROM case_observables o WHERE o.case_id=c.id) "
               "AS observable_count FROM cases c WHERE "
               + " AND ".join(where)
               + " ORDER BY c.updated_at DESC, c.id DESC LIMIT ?")
        with self._lock:
            rows = self._conn.execute(sql, [*params, limit]).fetchall()
        return [dict(r) for r in rows]

    def update_case(self, case_id: str, *, tenant: str | None = None,
                    status: str | None = None, assignee: str | None = None,
                    severity: str | None = None, category: str | None = None,
                    summary: str | None = None, title: str | None = None,
                    sla_due_at: str | None = None,
                    actor: str = "system") -> dict | None:
        tenant = self._case_scope(tenant)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM cases WHERE id=? AND tenant=?",
                (str(case_id), tenant)).fetchone()
            if not row:
                return None
            old = dict(row)
            cur = dict(old)
            if status is not None:
                status = str(status).strip().lower()
                if status not in self.CASE_STATUSES:
                    raise ValueError("invalid case status")
                cur["status"] = status
            if assignee is not None:
                cur["assignee"] = str(assignee).strip()[:200] or None
            if severity is not None:
                severity = str(severity).strip().upper() or None
                if severity and severity not in self.CASE_SEVERITIES:
                    raise ValueError(
                        "severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO")
                cur["severity"] = severity
            if category is not None:
                cur["category"] = str(category).strip()[:80] or None
            if summary is not None:
                cur["summary"] = str(summary).strip()[:10_000] or None
            if title is not None:
                title = str(title).strip()[:500]
                if not title:
                    raise ValueError("case title must not be empty")
                cur["title"] = title
            if sla_due_at is not None:
                sla_due_at = str(sla_due_at).strip() or None
                if sla_due_at:
                    try:
                        datetime.fromisoformat(
                            sla_due_at.replace("Z", "+00:00"))
                    except ValueError as exc:
                        raise ValueError(
                            "sla_due_at must be an ISO date/datetime") from exc
                cur["sla_due_at"] = sla_due_at
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if cur["status"] == "acknowledged" and not cur.get("acknowledged_at"):
                cur["acknowledged_at"] = now
            if cur["status"] == "investigating":
                if not cur.get("acknowledged_at"):
                    cur["acknowledged_at"] = now
                if not cur.get("investigating_at"):
                    cur["investigating_at"] = now
            if cur["status"] == "resolved" and not cur.get("resolved_at"):
                cur["resolved_at"] = now
            if cur["status"] == "closed":
                if not cur.get("resolved_at"):
                    cur["resolved_at"] = now
                if not cur.get("closed_at"):
                    cur["closed_at"] = now
            if cur["status"] == "open" and old["status"] in (
                    "resolved", "closed"):
                cur["resolved_at"] = None
                cur["closed_at"] = None
            self._conn.execute(
                """UPDATE cases SET title=?, summary=?, status=?, severity=?,
                     category=?, assignee=?, sla_due_at=?, updated_at=?,
                     acknowledged_at=?, investigating_at=?, resolved_at=?,
                     closed_at=? WHERE id=? AND tenant=?""",
                (cur["title"], cur["summary"], cur["status"], cur["severity"],
                 cur["category"], cur["assignee"], cur["sla_due_at"], now,
                 cur["acknowledged_at"], cur["investigating_at"],
                 cur["resolved_at"], cur["closed_at"], str(case_id), tenant))
            changes = {
                key: {"from": old.get(key), "to": cur.get(key)}
                for key in ("title", "summary", "status", "severity",
                            "category", "assignee", "sla_due_at")
                if old.get(key) != cur.get(key)
            }
            if changes:
                self._record_case_activity(
                    case_id, actor, "case.update", {"changes": changes})
            self._conn.commit()
        return self.get_case(case_id, tenant=tenant)

    def add_case_observable(self, case_id: str, *, tenant: str | None = None,
                            kind: str, value: str, source: str | None = None,
                            confidence: int | None = None,
                            first_seen: str | None = None,
                            last_seen: str | None = None,
                            actor: str = "system") -> dict | None:
        tenant = self._case_scope(tenant)
        kind = str(kind or "").strip()[:64]
        value = str(value or "").strip()[:500]
        if not kind or not value:
            raise ValueError("observable type and value are required")
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM cases WHERE id=? AND tenant=?",
                (str(case_id), tenant)).fetchone()
            if not row:
                return None
            self._insert_case_observables(
                case_id, tenant,
                [{"type": kind, "value": value, "source": source,
                  "confidence": confidence, "first_seen": first_seen,
                  "last_seen": last_seen}], actor)
            self._record_case_activity(
                case_id, actor, "case.observable",
                {"type": kind, "value": value})
            self._conn.commit()
        return self.get_case(case_id, tenant=tenant)

    def backfill_legacy_cases(self, actor: str = "migration") -> int:
        """Create stable cases for old case_state groups.

        The old state key included the time bucket. This groups by title, host,
        and tenant instead, so bucket rolls do not create duplicate cases.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT title, host, tenant, status, severity, category, "
                "assignee, note, due, updated FROM case_state "
                "WHERE title IS NOT NULL AND title != '' "
                "ORDER BY updated ASC").fetchall()
            groups: dict[tuple[str, str, str], dict] = {}
            for row in rows:
                tenant = self._case_scope(row["tenant"])
                title = str(row["title"]).strip()[:500]
                host = str(row["host"] or "").strip()[:200]
                if not title:
                    continue
                groups[(title, host, tenant)] = dict(row)
            created = 0
            for (title, host, tenant), row in groups.items():
                legacy_key = hashlib.sha1(
                    f"{title}|{host}|{tenant}".encode(),
                    usedforsecurity=False).hexdigest()[:16]
                if self._conn.execute(
                        "SELECT 1 FROM cases WHERE tenant=? AND legacy_key=?",
                        (tenant, legacy_key)).fetchone():
                    continue
                case_id = str(uuid.uuid4())
                status = str(row.get("status") or "open").lower()
                status = {"ack": "acknowledged", "closed": "closed"}.get(
                    status, "open")
                now = datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
                self._conn.execute(
                    """INSERT INTO cases
                         (id, tenant, title, summary, status, severity,
                          category, assignee, created_by, created_at,
                          updated_at, acknowledged_at, resolved_at, closed_at,
                          sla_due_at, legacy_key)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (case_id, tenant, title, row.get("note"), status,
                     row.get("severity"), row.get("category"),
                     row.get("assignee"), actor, now, now,
                     now if status in ("acknowledged", "investigating",
                                       "resolved", "closed") else None,
                     now if status in ("resolved", "closed") else None,
                     now if status == "closed" else None,
                     row.get("due"), legacy_key))
                self._record_case_activity(
                    case_id, actor, "case.backfill",
                    {"legacy_key": legacy_key, "host": host})
                created += 1
            if created:
                self._conn.commit()
        return created

    # ---- content registry -------------------------------------------------
    @staticmethod
    def _content_pack_fields(manifest: dict) -> tuple[str, str, str, str]:
        if not isinstance(manifest, dict):
            raise ValueError("content manifest must be an object")
        pack_id = str(manifest.get("pack_id") or "").strip()
        name = str(manifest.get("name") or "").strip()
        version = str(manifest.get("version") or "").strip()
        digest = str(manifest.get("pack_sha256") or "").strip()
        if not pack_id or not name or not version or not digest:
            raise ValueError(
                "content manifest requires pack_id, name, version, and "
                "pack_sha256")
        return pack_id, name, version, digest

    @staticmethod
    def _semver_tuple(version: str) -> tuple[int, int, int]:
        parts = str(version or "").split(".")
        try:
            return tuple(int(part) for part in parts[:3])  # type: ignore[return-value]
        except (TypeError, ValueError):
            return (0, 0, 0)

    @staticmethod
    def _content_diff(old: dict | None, manifest: dict) -> dict:
        """Rule/correlation changes between the active pack and a target."""
        def normalize(items, key):
            out = {}
            for item in items or []:
                if isinstance(item, dict):
                    ident = str(item.get(key) or "")
                    if ident:
                        out[ident] = str(
                            item.get("sha256") or item.get("revision") or "")
            return out

        old_rules = normalize((old or {}).get("rules"), "rule_id")
        new_rules = normalize(manifest.get("rules"), "id")
        old_corr = normalize((old or {}).get("correlations"), "correlation_id")
        new_corr = normalize(manifest.get("correlations"), "id")

        def delta(before: dict, after: dict) -> dict:
            return {
                "added": sorted(set(after) - set(before)),
                "removed": sorted(set(before) - set(after)),
                "changed": sorted(
                    key for key in set(before) & set(after)
                    if before[key] != after[key]),
            }

        return {"rules": delta(old_rules, new_rules),
                "correlations": delta(old_corr, new_corr)}

    @staticmethod
    def _content_deprecation_check(active: dict | None, manifest: dict,
                                   diff: dict) -> None:
        declared = {
            str(item.get("id"))
            for item in (manifest.get("deprecated") or [])
            if isinstance(item, dict) and item.get("id")
        }
        removed = set(diff["rules"]["removed"]) | set(
            diff["correlations"]["removed"])
        missing = sorted(removed - declared)
        if missing:
            raise ValueError(
                "removed content must be declared in deprecated: "
                + ", ".join(missing))
        current_deprecated = {
            str(item.get("id"))
            for item in (manifest.get("rules") or [])
            if isinstance(item, dict)
            and str(item.get("status") or "").lower() == "deprecated"
        }
        missing_current = sorted(current_deprecated - declared)
        if missing_current:
            raise ValueError(
                "deprecated rules need a deprecated ledger entry: "
                + ", ".join(missing_current))

    def install_content_pack(self, manifest: dict, *, actor: str = "system",
                             source: str | None = None,
                             allow_downgrade: bool = False,
                             replace: bool = False) -> dict:
        """Install or activate a verified pack. Idempotent for same digest."""
        pack_id, name, version, digest = self._content_pack_fields(manifest)
        rules = manifest.get("rules") if isinstance(
            manifest.get("rules"), list) else []
        correlations = manifest.get("correlations") if isinstance(
            manifest.get("correlations"), list) else []
        body = json.dumps(manifest, sort_keys=True)
        with self._lock:
            active_row = self._conn.execute(
                "SELECT * FROM content_packs WHERE name=? AND active=1",
                (name,)).fetchone()
            active = self._content_pack_detail(active_row) if active_row else None
            if (active and active["version"] != version
                    and not allow_downgrade
                    and self._semver_tuple(version)
                    < self._semver_tuple(active["version"])):
                raise ValueError(
                    "refusing to downgrade a content pack; use content "
                    "rollback to activate an installed older version")
            diff = self._content_diff(active, manifest)
            self._content_deprecation_check(active, manifest, diff)
            existing = self._conn.execute(
                "SELECT * FROM content_packs WHERE pack_id=? AND version=?",
                (pack_id, version)).fetchone()
            if existing:
                if str(existing["pack_sha256"]) != digest:
                    if not replace:
                        raise ValueError(
                            "content pack version already exists with a "
                            "different digest; use --replace to install the "
                            "corrected pack")
                    with self._conn:
                        self._conn.execute(
                            "UPDATE content_packs SET active=0 WHERE name=?",
                            (name,))
                        self._conn.execute(
                            "UPDATE content_packs SET name=?, pack_sha256=?, "
                            "manifest=?, active=1, installed_at=datetime('now'), "
                            "installed_by=?, source=? "
                            "WHERE pack_id=? AND version=?",
                            (name, digest, body, str(actor), source,
                             pack_id, version))
                        self._conn.execute(
                            "DELETE FROM content_rules "
                            "WHERE pack_id=? AND version=?", (pack_id, version))
                        self._conn.execute(
                            "DELETE FROM content_correlations "
                            "WHERE pack_id=? AND version=?", (pack_id, version))
                        for item in rules:
                            if not isinstance(item, dict):
                                continue
                            self._conn.execute(
                                "INSERT OR REPLACE INTO content_rules "
                                "(pack_id, version, rule_id, name, title, "
                                "source, owner, status, revision, file, fixture) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                (pack_id, version, str(item.get("id") or ""),
                                 item.get("name"), item.get("title"),
                                 item.get("source"), item.get("owner"),
                                 item.get("status"), item.get("sha256"),
                                 item.get("file"), item.get("fixture")))
                        for item in correlations:
                            if not isinstance(item, dict):
                                continue
                            self._conn.execute(
                                "INSERT OR REPLACE INTO content_correlations "
                                "(pack_id, version, correlation_id, name, title, "
                                "type, owner, revision, file, fixture) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (pack_id, version, str(item.get("id") or ""),
                                 item.get("name"), item.get("title"),
                                 item.get("type"), item.get("owner"),
                                 item.get("sha256"), item.get("file"),
                                 item.get("fixture")))
                        self._conn.execute(
                            "INSERT INTO content_installs "
                            "(pack_id, version, pack_sha256, installed_by, "
                            "source, action) VALUES (?,?,?,?,?,?)",
                            (pack_id, version, digest, str(actor), source,
                             "replace"))
                    replaced = self._conn.execute(
                        "SELECT * FROM content_packs "
                        "WHERE pack_id=? AND version=?",
                        (pack_id, version)).fetchone()
                    detail = self._content_pack_detail(replaced)
                    detail["upgrade"] = diff
                    return detail
                if existing["active"]:
                    detail = self._content_pack_detail(existing)
                    detail["upgrade"] = diff
                    return detail
                with self._conn:
                    self._conn.execute(
                        "UPDATE content_packs SET active=0 WHERE name=?", (name,))
                    self._conn.execute(
                        "UPDATE content_packs SET active=1 "
                        "WHERE pack_id=? AND version=?", (pack_id, version))
                    self._conn.execute(
                        "INSERT INTO content_installs "
                        "(pack_id, version, pack_sha256, installed_by, source, "
                        "action) VALUES (?,?,?,?,?,?)",
                        (pack_id, version, digest, str(actor), source,
                         "activate"))
                reactivated = self._conn.execute(
                    "SELECT * FROM content_packs "
                    "WHERE pack_id=? AND version=?",
                    (pack_id, version)).fetchone()
                detail = self._content_pack_detail(reactivated)
                detail["upgrade"] = diff
                return detail

            with self._conn:
                self._conn.execute(
                    "UPDATE content_packs SET active=0 WHERE name=?", (name,))
                self._conn.execute(
                    "INSERT INTO content_packs "
                    "(pack_id, name, version, pack_sha256, manifest, active, "
                    "installed_by, source) VALUES (?,?,?,?,?,1,?,?)",
                    (pack_id, name, version, digest, body, str(actor), source))
                self._conn.execute(
                    "DELETE FROM content_rules WHERE pack_id=? AND version=?",
                    (pack_id, version))
                self._conn.execute(
                    "DELETE FROM content_correlations "
                    "WHERE pack_id=? AND version=?", (pack_id, version))
                for item in rules:
                    if not isinstance(item, dict):
                        continue
                    self._conn.execute(
                        "INSERT OR REPLACE INTO content_rules "
                        "(pack_id, version, rule_id, name, title, source, "
                        "owner, status, revision, file, fixture) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (pack_id, version, str(item.get("id") or ""),
                         item.get("name"), item.get("title"),
                         item.get("source"), item.get("owner"),
                         item.get("status"), item.get("sha256"),
                         item.get("file"), item.get("fixture")))
                for item in correlations:
                    if not isinstance(item, dict):
                        continue
                    self._conn.execute(
                        "INSERT OR REPLACE INTO content_correlations "
                        "(pack_id, version, correlation_id, name, title, type, "
                        "owner, revision, file, fixture) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (pack_id, version, str(item.get("id") or ""),
                         item.get("name"), item.get("title"), item.get("type"),
                         item.get("owner"), item.get("sha256"),
                         item.get("file"), item.get("fixture")))
                self._conn.execute(
                    "INSERT INTO content_installs "
                    "(pack_id, version, pack_sha256, installed_by, source, "
                    "action) VALUES (?,?,?,?,?,?)",
                    (pack_id, version, digest, str(actor), source, "install"))
        detail = self.get_content_pack(pack_id, version) or {}
        detail["upgrade"] = diff
        return detail

    def activate_content_pack(self, name: str, version: str, *,
                              actor: str = "system",
                              action: str = "rollback") -> dict:
        """Activate an already installed pack version without re-verifying."""
        name = str(name or "").strip()
        version = str(version or "").strip()
        if not name or not version:
            raise ValueError("pack name and version are required")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM content_packs WHERE name=? AND version=?",
                (name, version)).fetchone()
            if not row:
                raise ValueError("content pack version is not installed")
            active_row = self._conn.execute(
                "SELECT * FROM content_packs WHERE name=? AND active=1",
                (name,)).fetchone()
            active = self._content_pack_detail(active_row) if active_row else None
            if active and active["pack_id"] == row["pack_id"] \
                    and active["version"] == row["version"]:
                detail = self._content_pack_detail(row)
                detail["upgrade"] = self._content_diff(active, detail["manifest"])
                return detail
            diff = self._content_diff(active, json.loads(row["manifest"] or "{}"))
            with self._conn:
                self._conn.execute(
                    "UPDATE content_packs SET active=0 WHERE name=?", (name,))
                self._conn.execute(
                    "UPDATE content_packs SET active=1 "
                    "WHERE pack_id=? AND version=?",
                    (row["pack_id"], row["version"]))
                self._conn.execute(
                    "INSERT INTO content_installs "
                    "(pack_id, version, pack_sha256, installed_by, source, "
                    "action) VALUES (?,?,?,?,?,?)",
                    (row["pack_id"], row["version"], row["pack_sha256"],
                     str(actor), row["source"], str(action)[:32]))
            result = self._conn.execute(
                "SELECT * FROM content_packs WHERE pack_id=? AND version=?",
                (row["pack_id"], row["version"])).fetchone()
            detail = self._content_pack_detail(result)
            detail["upgrade"] = diff
            return detail

    def get_content_pack(self, pack_id: str, version: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM content_packs WHERE pack_id=? AND version=?",
                (str(pack_id), str(version))).fetchone()
            if not row:
                return None
            return self._content_pack_detail(row)

    def _content_pack_detail(self, row) -> dict:
        item = dict(row)
        try:
            item["manifest"] = json.loads(item.pop("manifest") or "{}")
        except (TypeError, ValueError):
            item["manifest"] = {}
        item["active"] = bool(item.get("active"))
        item["rules"] = [dict(r) for r in self._conn.execute(
            "SELECT rule_id, name, title, source, owner, status, revision, "
            "file, fixture FROM content_rules WHERE pack_id=? AND version=? "
            "ORDER BY rule_id", (item["pack_id"], item["version"])).fetchall()]
        item["correlations"] = [dict(r) for r in self._conn.execute(
            "SELECT correlation_id, name, title, type, owner, revision, file, "
            "fixture FROM content_correlations WHERE pack_id=? AND version=? "
            "ORDER BY correlation_id",
            (item["pack_id"], item["version"])).fetchall()]
        item["deprecated"] = item["manifest"].get("deprecated", [])
        return item

    def content_registry(self, limit: int = 50) -> dict:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            active_row = self._conn.execute(
                "SELECT * FROM content_packs WHERE active=1 "
                "ORDER BY id DESC LIMIT 1").fetchone()
            packs = [dict(r) for r in self._conn.execute(
                "SELECT id, pack_id, name, version, pack_sha256, active, "
                "installed_at, installed_by, source FROM content_packs "
                "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
            installs = [dict(r) for r in self._conn.execute(
                "SELECT id, pack_id, version, pack_sha256, installed_at, "
                "installed_by, source, action FROM content_installs "
                "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
            active = self._content_pack_detail(active_row) if active_row else None
        for item in packs:
            item["active"] = bool(item.get("active"))
        return {"active": active, "packs": packs, "installs": installs}

    # ---- audit trail ----
    def audit(self, actor: str, action: str, target: str | None = None,
              detail=None, tenant: str = "default") -> None:
        if isinstance(detail, (dict, list)):
            detail = json.dumps(detail, sort_keys=True)
        elif detail is not None:
            detail = str(detail)
        actor_s = str(actor)
        action_s = str(action)
        detail_s = detail[:2000] if detail else None
        tenant_s = str(tenant or "default")[:64]
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM audit_log WHERE tenant=? "
                "ORDER BY id DESC LIMIT 1", (tenant_s,)).fetchone()
            prev_hash = (row["entry_hash"] if row and row["entry_hash"]
                         else GENESIS)
            entry_hash = audit_hash(
                prev_hash, ts, actor_s, action_s, target, detail_s, tenant_s)
            self._conn.execute(
                "INSERT INTO audit_log "
                "(ts, actor, action, target, detail, tenant, prev_hash, entry_hash) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (ts, actor_s, action_s, target, detail_s, tenant_s,
                 prev_hash, entry_hash),
            )
            self._conn.execute(
                "DELETE FROM audit_log WHERE id NOT IN "
                "(SELECT id FROM audit_log ORDER BY id DESC LIMIT 10000)"
            )
            self._conn.commit()

    def verify_audit_chain(self) -> dict:
        """Check the tamper-evident hash chain of retained audit rows.

        Rows written before the chain existed have no ``entry_hash`` and are
        skipped. The retention cap can remove the oldest link, so the first
        hashed row is accepted as a chain start.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, actor, action, target, detail, tenant, "
                "prev_hash, entry_hash FROM audit_log ORDER BY id ASC"
            ).fetchall()
        # Chains are per tenant: under RLS a connection cannot see another
        # tenant's rows, so a global chain could never be verified.
        prev_by_tenant: dict[str, str] = {}
        hashed_tenants: set[str] = set()
        checked = 0
        for row in rows:
            if not row["entry_hash"]:
                # A NULL-hash row after that tenant's chain started (e.g. a
                # migration that dropped hashes) is a gap, not a clean
                # pre-chain head.
                if row["tenant"] in hashed_tenants:
                    return {"ok": False, "checked": checked, "bad_id": row["id"],
                            "tenant": row["tenant"],
                            "reason": "unhashed row breaks the chain"}
                continue
            hashed_tenants.add(row["tenant"])
            tenant = row["tenant"]
            prev = prev_by_tenant.get(tenant)
            expected = audit_hash(
                row["prev_hash"] or "", row["ts"], row["actor"], row["action"],
                row["target"], row["detail"], tenant)
            if prev is not None and row["prev_hash"] != prev:
                return {"ok": False, "checked": checked, "bad_id": row["id"],
                        "tenant": tenant, "reason": "prev_hash mismatch"}
            if row["entry_hash"] != expected:
                return {"ok": False, "checked": checked, "bad_id": row["id"],
                        "tenant": tenant, "reason": "entry_hash mismatch"}
            prev_by_tenant[tenant] = row["entry_hash"]
            checked += 1
        return {"ok": True, "checked": checked, "head": prev_by_tenant}

    def list_audit(self, limit: int = 500,
                   tenant: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit), 5000))
        where, params = ("", []) if not tenant else ("WHERE tenant=?", [tenant])
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, actor, action, target, detail, tenant "
                f"FROM audit_log {where} ORDER BY id DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        return [dict(r) for r in rows]

    def alert_review_candidates(self, min_count: int = 3, limit: int = 10,
                                tenant: str | None = None) -> list[dict]:
        """Signatures repeatedly closed as a false positive.

        Suggestions for an exception review only - nothing is suppressed
        automatically from a close.
        """
        clauses = ["e.event_type='alert'", "s.reason='false_positive'"]
        params: list = []
        if tenant:
            clauses.append("e.tenant=?")
            params.append(tenant)
        with self._lock:
            rows = self._conn.execute(
                "SELECT json_extract(e.payload, '$.data.alert.signature') AS signature,"
                " COUNT(*) AS n, MAX(e.ts) AS last"
                " FROM events e JOIN alert_state s ON s.eid=e.id"
                " WHERE " + " AND ".join(clauses)
                + " GROUP BY signature HAVING n >= ? AND signature IS NOT NULL"
                " ORDER BY n DESC LIMIT ?",
                params + [int(min_count), int(limit)]).fetchall()
        return [{"signature": r["signature"], "count": int(r["n"]),
                 "last": r["last"]} for r in rows]

    def set_alert_state(self, eid: int, status: str | None = None,
                        assignee: str | None = None, note: str | None = None,
                        reason: str | None = None,
                        tenant: str | None = None) -> dict:
        if status is not None and status not in ("open", "ack", "closed"):
            raise ValueError("status must be open, ack or closed")
        with self._lock:
            if tenant is not None:
                exists = self._conn.execute(
                    "SELECT 1 FROM events WHERE id=? AND event_type='alert' "
                    "AND tenant=?", (int(eid), tenant)).fetchone()
                if not exists:
                    raise ValueError("alert not found")
            row = self._conn.execute(
                "SELECT status, assignee, note, reason FROM alert_state WHERE eid=?", (int(eid),)
            ).fetchone()
            cur = {
                "status": row["status"] if row else "open",
                "assignee": row["assignee"] if row else None,
                "note": row["note"] if row else None,
                "reason": row["reason"] if row else None,
            }
            if status is not None: cur["status"] = status
            if assignee is not None: cur["assignee"] = str(assignee)[:200]
            if note is not None: cur["note"] = str(note)[:10_000]
            if reason is not None: cur["reason"] = str(reason).strip()[:200] or None
            # A reason describes a close; reopening must not keep a stale one.
            if status is not None and status != "closed": cur["reason"] = None
            self._conn.execute(
                """INSERT INTO alert_state (eid, status, assignee, note, reason, updated)
                   VALUES (?,?,?,?,?,datetime('now'))
                   ON CONFLICT(eid) DO UPDATE SET
                     status=excluded.status, assignee=excluded.assignee,
                     note=excluded.note, reason=excluded.reason,
                     updated=datetime('now')""",
                (int(eid), cur["status"], cur["assignee"], cur["note"],
                 cur["reason"]),
            )
            self._conn.commit()
        return {"eid": int(eid), **cur}

    def set_alert_states(self, eids: list, status: str = "ack",
                         assignee: str | None = None,
                         note: str | None = None,
                         reason: str | None = None,
                         tenant: str | None = None) -> dict:
        """Set state on a bounded set of alert event ids.

        Used by grouped edge-alert actions. Ids are checked against the
        caller's tenant before any state is written, so a batched action can
        never acknowledge another tenant's alerts.
        """
        if status not in ("open", "ack", "closed"):
            raise ValueError("status must be open, ack or closed")
        if not isinstance(eids, (list, tuple, set)):
            raise ValueError("ids must be an array")
        ids: list[int] = []
        for item in eids:
            try:
                eid = int(item)
            except (TypeError, ValueError):
                continue
            if eid > 0 and eid not in ids:
                ids.append(eid)
        if not ids:
            raise ValueError("ids must contain alert event ids")
        if len(ids) > 500:
            raise ValueError("at most 500 alert ids are allowed")
        with self._lock:
            marks = ",".join("?" * len(ids))
            if tenant:
                rows = self._conn.execute(
                    "SELECT id FROM events WHERE event_type='alert' "
                    f"AND tenant=? AND id IN ({marks})",
                    [tenant, *ids]).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id FROM events WHERE event_type='alert' "
                    f"AND id IN ({marks})", ids).fetchall()
            found = {int(r[0]) for r in rows}
            allowed = [eid for eid in ids if eid in found]
            for eid in allowed:
                row = self._conn.execute(
                    "SELECT status, assignee, note, reason FROM alert_state WHERE eid=?",
                    (eid,)).fetchone()
                cur = {
                    "status": row["status"] if row else "open",
                    "assignee": row["assignee"] if row else None,
                    "note": row["note"] if row else None,
                    "reason": row["reason"] if row else None,
                }
                cur["status"] = status
                if assignee is not None:
                    cur["assignee"] = str(assignee)[:200]
                if note is not None:
                    cur["note"] = str(note)[:10_000]
                if reason is not None:
                    cur["reason"] = str(reason).strip()[:200] or None
                if status != "closed":
                    cur["reason"] = None
                self._conn.execute(
                    """INSERT INTO alert_state (eid, status, assignee, note, reason, updated)
                       VALUES (?,?,?,?,?,datetime('now'))
                       ON CONFLICT(eid) DO UPDATE SET
                         status=excluded.status, assignee=excluded.assignee,
                         note=excluded.note, reason=excluded.reason,
                         updated=datetime('now')""",
                    (eid, cur["status"], cur["assignee"], cur["note"],
                     cur["reason"]),
                )
            self._conn.commit()
        return {"status": status, "updated": len(allowed),
                "requested": len(ids), "eids": allowed}

    def set_case_state(self, case_id: str, status: str | None = None,
                       assignee: str | None = None, note: str | None = None,
                       due: str | None = None, title: str | None = None,
                       host: str | None = None,
                       tenant: str | None = None,
                       severity: str | None = None,
                       category: str | None = None,
                       actor: str | None = None) -> dict:
        if status is not None and status not in ("open", "ack", "closed"):
            raise ValueError("status must be open, ack or closed")
        if severity is not None:
            severity = str(severity).strip().upper() or None
            if severity and severity not in (
                    "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                raise ValueError(
                    "severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO")
        if category is not None:
            category = str(category).strip()[:80] or None
        if due is not None:
            due = str(due).strip() or None
            if due:
                try:
                    datetime.fromisoformat(due.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ValueError("due must be an ISO date/datetime") from exc
        with self._lock:
            row = self._conn.execute(
                "SELECT status, assignee, note, due, title, host, tenant, "
                "severity, category FROM case_state WHERE id=?", (case_id,)
            ).fetchone()
            created = row is None
            old = {
                "status": row["status"] if row else "open",
                "assignee": row["assignee"] if row else None,
                "note": row["note"] if row else None,
                "due": row["due"] if row else None,
                "title": row["title"] if row else None,
                "host": row["host"] if row else None,
                "tenant": row["tenant"] if row else (tenant or "default"),
                "severity": row["severity"] if row else None,
                "category": row["category"] if row else None,
            }
            cur = dict(old)
            if status is not None: cur["status"] = status
            if assignee is not None: cur["assignee"] = str(assignee)[:200]
            if note is not None: cur["note"] = str(note)[:10_000]
            if due is not None: cur["due"] = due
            if title is not None: cur["title"] = str(title)[:500]
            if host is not None: cur["host"] = str(host)[:200]
            if tenant is not None: cur["tenant"] = str(tenant)[:64] or "default"
            if severity is not None: cur["severity"] = severity
            if category is not None: cur["category"] = category
            self._conn.execute(
                """INSERT INTO case_state
                     (id, status, assignee, note, due, title, host, tenant,
                      severity, category, updated)
                   VALUES (?,?,?,?,?,?,?,?,?,?,datetime('now'))
                   ON CONFLICT(id) DO UPDATE SET
                     status=excluded.status, assignee=excluded.assignee,
                     note=excluded.note, due=excluded.due,
                     title=excluded.title, host=excluded.host,
                     tenant=excluded.tenant, severity=excluded.severity,
                     category=excluded.category, updated=datetime('now')""",
                (case_id, cur["status"], cur["assignee"], cur["note"],
                 cur["due"], cur["title"], cur["host"], cur["tenant"],
                 cur["severity"], cur["category"]),
            )
            if actor:
                fields = ("status", "assignee", "due", "title", "host",
                          "severity", "category")
                changes = {
                    key: {"from": old.get(key), "to": cur.get(key)}
                    for key in fields if old.get(key) != cur.get(key)
                }
                action = "case.create" if created else "case.update"
                detail = {
                    "status": cur["status"], "severity": cur["severity"],
                    "category": cur["category"],
                } if created else {"changes": changes}
                if created or changes:
                    self._record_case_activity(
                        case_id, actor, action, detail)
            self._conn.commit()
        return {"id": case_id, **cur}

    def _record_case_activity(self, case_id: str, actor: str,
                              action: str, detail: dict | None = None) -> None:
        self._conn.execute(
            "INSERT INTO case_activity(case_id,actor,action,detail) "
            "VALUES (?,?,?,?)",
            (str(case_id)[:64], str(actor)[:200], str(action)[:80],
             json.dumps(detail or {}, sort_keys=True)))

    def get_case_state(self, case_id: str,
                       tenant: str | None = None) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT status, assignee, note, due, title, host, tenant, "
                "severity, category, updated FROM case_state WHERE id=?",
                (case_id,),
            ).fetchone()
        return {
            "id": case_id,
            "status": row["status"] if row else "open",
            "assignee": row["assignee"] if row else None,
            "note": row["note"] if row else None,
            "due": row["due"] if row else None,
            "title": row["title"] if row else None,
            "host": row["host"] if row else None,
            "severity": row["severity"] if row else None,
            "category": row["category"] if row else None,
            "tenant": row["tenant"] if row else None,
            "updated": row["updated"] if row else None,
        }

    def case_activity(self, case_id: str, limit: int = 500,
                      tenant: str | None = None) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,case_id,ts,actor,action,detail FROM case_activity "
                "WHERE case_id=? ORDER BY id ASC LIMIT ?",
                (str(case_id)[:64], max(1, min(int(limit), 1000))),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["detail"] = json.loads(item.get("detail") or "{}")
            except (TypeError, ValueError):
                item["detail"] = {}
            out.append(item)
        return out

    def add_case_comment(self, case_id: str, actor: str, body: str,
                         tenant: str | None = None) -> dict:
        body = str(body or "").strip()
        if not body:
            raise ValueError("comment body must not be empty")
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO case_comments (case_id, actor, body) VALUES (?,?,?)",
                (str(case_id)[:64], str(actor)[:200], body[:10_000]),
            )
            self._record_case_activity(
                case_id, actor, "comment", {"comment_id": cur.lastrowid})
            self._conn.commit()
            row = self._conn.execute(
                "SELECT id, case_id, ts, actor, body FROM case_comments WHERE id=?",
                (cur.lastrowid,),
            ).fetchone()
        return dict(row)

    def case_comments(self, case_id: str, limit: int = 200,
                      tenant: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, case_id, ts, actor, body FROM case_comments "
                "WHERE case_id=? ORDER BY id ASC LIMIT ?",
                (str(case_id)[:64], limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_case_evidence(self, case_id: str, actor: str, kind: str,
                          value: str, note: str | None = None,
                          tenant: str | None = None) -> dict:
        kind = str(kind or "").strip().lower()
        if kind not in ("link", "hash", "path", "text"):
            raise ValueError("evidence kind must be link, hash, path or text")
        value = str(value or "").strip()
        if not value:
            raise ValueError("evidence value must not be empty")
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO case_evidence (case_id, actor, kind, value, note) "
                "VALUES (?,?,?,?,?)",
                (str(case_id)[:64], str(actor)[:200], kind,
                 value[:2000], (str(note)[:5000] if note else None)),
            )
            self._record_case_activity(
                case_id, actor, "evidence",
                {"evidence_id": cur.lastrowid, "kind": kind})
            self._conn.commit()
            row = self._conn.execute(
                "SELECT id, case_id, ts, actor, kind, value, note "
                "FROM case_evidence WHERE id=?",
                (cur.lastrowid,),
            ).fetchone()
        return dict(row)

    def case_evidence(self, case_id: str, limit: int = 200,
                      tenant: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, case_id, ts, actor, kind, value, note "
                "FROM case_evidence WHERE case_id=? ORDER BY id ASC LIMIT ?",
                (str(case_id)[:64], limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_case_attachment(self, case_id: str, actor: str, filename: str,
                            data: bytes, note: str | None = None,
                            tenant: str | None = None) -> dict:
        case_id = str(case_id or "").strip()[:64]
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", case_id):
            raise ValueError("invalid case id")
        filename = str(filename or "").strip()
        filename = "".join(
            ch for ch in Path(filename).name
            if ch >= " " and ch != "\x7f"
        )[:200].strip()
        if filename in ("", ".", ".."):
            filename = "attachment"
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("attachment data must be bytes")
        data = bytes(data)
        if not data:
            raise ValueError("attachment must not be empty")
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise ValueError(f"attachment exceeds {MAX_ATTACHMENT_BYTES} bytes")
        digest = hashlib.sha256(data).hexdigest()
        stored = data
        if self.envelope is not None:
            enc_tenant = tenant or self._case_tenant(case_id)
            stored = self.envelope.encrypt_bytes(
                data, enc_tenant, purpose=b"attachment")
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO case_attachments "
                "(case_id, actor, filename, sha256, size, note, data) "
                "VALUES (?,?,?,?,?,?,?)",
                (case_id, str(actor)[:200], filename, digest, len(data),
                 (str(note)[:5000] if note else None), stored),
            )
            self._record_case_activity(
                case_id, actor, "attachment",
                {"attachment_id": cur.lastrowid, "filename": filename,
                 "sha256": digest, "size": len(data)})
            self._conn.commit()
            row = self._conn.execute(
                "SELECT id, case_id, ts, actor, filename, sha256, size, note "
                "FROM case_attachments WHERE id=?", (cur.lastrowid,),
            ).fetchone()
        return dict(row)

    def case_attachments(self, case_id: str, limit: int = 200,
                         tenant: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, case_id, ts, actor, filename, sha256, size, note "
                "FROM case_attachments WHERE case_id=? ORDER BY id ASC LIMIT ?",
                (str(case_id)[:64], limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def _case_tenant(self, case_id: str) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT tenant FROM case_state WHERE id=?",
                (str(case_id)[:64],),
            ).fetchone()
        return (str(row["tenant"]) if row and row["tenant"] else "default")

    def get_case_attachment(self, case_id: str, attachment_id: int,
                            tenant: str | None = None) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, case_id, ts, actor, filename, sha256, size, note, data "
                "FROM case_attachments WHERE id=? AND case_id=?",
                (int(attachment_id), str(case_id)[:64]),
            ).fetchone()
        if not row:
            return None
        out = dict(row)
        data = out.get("data")
        if self.envelope is not None and isinstance(data, bytes) and data[:4] == b"OCL1":
            out["data"] = self.envelope.decrypt_bytes(
                data, tenant or self._case_tenant(case_id),
                purpose=b"attachment")
        return out

    def merge_cases(self, target: str, source: str,
                    tenant: str | None = None,
                    actor: str | None = None) -> dict:
        """Move comments/evidence from source into target and close source."""
        target = str(target or "").strip()[:64]
        source = str(source or "").strip()[:64]
        if not target or not source:
            raise ValueError("target and source case ids are required")
        if target == source:
            raise ValueError("cannot merge a case into itself")
        for value in (target, source):
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
                raise ValueError("invalid case id")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            trow = self._conn.execute(
                "SELECT status, assignee, note, due, title, host, tenant, "
                "severity, category FROM case_state WHERE id=?", (target,),
            ).fetchone()
            srow = self._conn.execute(
                "SELECT status, assignee, note, due, title, host, tenant, "
                "severity, category FROM case_state WHERE id=?", (source,),
            ).fetchone()
            t = dict(trow) if trow else {}
            s = dict(srow) if srow else {}
            title = t.get("title") or s.get("title")
            host = t.get("host") or s.get("host")
            assignee = t.get("assignee") or s.get("assignee")
            due = t.get("due") or s.get("due")
            severity = t.get("severity") or s.get("severity")
            category = t.get("category") or s.get("category")
            status = t.get("status") or "open"
            tenant = t.get("tenant") or s.get("tenant") or "default"
            note = t.get("note") or ""
            if s.get("note"):
                extra = f"Merged from {source}: {s['note']}"
                note = f"{note}\n\n{extra}".strip() if note else extra
            note = note[:10_000] or None
            self._conn.execute(
                """INSERT INTO case_state
                     (id, status, assignee, note, due, title, host, tenant,
                      severity, category, updated)
                   VALUES (?,?,?,?,?,?,?,?,?,?,datetime('now'))
                   ON CONFLICT(id) DO UPDATE SET
                     status=excluded.status, assignee=excluded.assignee,
                     note=excluded.note, due=excluded.due,
                     title=excluded.title, host=excluded.host,
                     tenant=excluded.tenant, severity=excluded.severity,
                     category=excluded.category, updated=datetime('now')""",
                (target, status, assignee, note, due, title, host, tenant,
                 severity, category),
            )
            source_note = (s.get("note") or "").strip()
            marker = f"Merged into {target} on {now}."
            source_note = f"{source_note}\n\n{marker}".strip() if source_note else marker
            self._conn.execute(
                """INSERT INTO case_state
                     (id, status, assignee, note, due, title, host, tenant,
                      severity, category, updated)
                   VALUES (?, 'closed', ?, ?, NULL, ?, ?, ?, ?, ?, datetime('now'))
                   ON CONFLICT(id) DO UPDATE SET
                     status='closed', note=excluded.note, due=NULL,
                     tenant=excluded.tenant, severity=excluded.severity,
                     category=excluded.category, updated=datetime('now')""",
                (source, s.get("assignee"), source_note[:10_000],
                 s.get("title"), s.get("host"), tenant,
                 s.get("severity"), s.get("category")),
            )
            comments = self._conn.execute(
                "UPDATE case_comments SET case_id=? WHERE case_id=?",
                (target, source),
            ).rowcount
            evidence = self._conn.execute(
                "UPDATE case_evidence SET case_id=? WHERE case_id=?",
                (target, source),
            ).rowcount
            attachments = self._conn.execute(
                "UPDATE case_attachments SET case_id=? WHERE case_id=?",
                (target, source),
            ).rowcount
            if actor:
                self._record_case_activity(
                    target, actor, "case.merge",
                    {"source": source, "comments": comments,
                     "evidence": evidence, "attachments": attachments})
                self._record_case_activity(
                    source, actor, "case.merged", {"target": target})
            self._conn.commit()
        merged = self.get_case_state(target)
        return {
            "target": target,
            "source": source,
            "comments": max(0, int(comments)),
            "evidence": max(0, int(evidence)),
            "attachments": max(0, int(attachments)),
            "case": merged,
        }

    @staticmethod
    def _event_entities(ev: dict) -> set[tuple[str, str]]:
        data = ev.get("data") or {}
        out: set[tuple[str, str]] = set()

        def add(value, kind: str) -> None:
            if isinstance(value, str) and value.strip():
                out.add((kind, value.strip()[:200]))

        # Producers such as Wyrmwood put normalized identity fields in the
        # envelope's top-level ``entities`` object.  Older events only had
        # them under ``data``; support both so case correlation does not
        # silently miss wireless/VPN/honeypot entities.
        entities = ev.get("entities")
        if isinstance(entities, dict):
            for field, kind in (
                    ("src_ip", "ip"), ("dest_ip", "ip"), ("peer", "peer"),
                    ("user", "user"), ("mac", "mac"), ("bssid", "mac"),
                    ("session_id", "session")):
                add(entities.get(field), kind)

        mapping = (
            ("src_ip", "ip"), ("dest_ip", "ip"), ("src_user", "user"),
            ("user", "user"), ("mac", "mac"), ("bssid", "mac"),
            ("session_id", "session"), ("hostname", "hostname"),
            ("remote_gateway", "ip"), ("peer", "ip"),
        )
        for field, kind in mapping:
            add(data.get(field), kind)
        wifi = data.get("wifi")
        if isinstance(wifi, dict):
            for field in ("src_mac", "dest_mac", "bssid"):
                add(wifi.get(field), "mac")
        honeypot = data.get("honeypot")
        if isinstance(honeypot, dict):
            add(honeypot.get("peer_ip"), "ip")
        vpn = data.get("vpn")
        if isinstance(vpn, dict):
            for field, kind in (("remote_gateway", "ip"), ("peer", "vpn_peer"),
                                ("connection", "vpn"),
                                ("session_id", "session")):
                add(vpn.get(field), kind)
        host = ev.get("host")
        add(host, "host")
        return out

    def case_related(self, case_id: str, window_seconds: int = 86400,
                     limit: int = 50, max_alerts: int = 20_000,
                     tenant: str | None = None) -> dict | None:
        """Find other cases sharing entities with this case (bounded scan)."""
        case_id = str(case_id or "").strip()[:64]
        limit = max(1, min(int(limit), 100))
        window_seconds = max(0, int(window_seconds))
        state = self.get_case_state(case_id)
        if tenant and state.get("tenant") and state["tenant"] != tenant:
            return None
        title = state.get("title")
        host = state.get("host")
        if not host:
            since = (datetime.now(timezone.utc)
                     - timedelta(days=max(1, self.retention_days))).strftime(
                         "%Y-%m-%dT%H:%M:%SZ")
            for group in self.cases(limit=500,
                                    window_seconds=window_seconds,
                                    tenant=tenant, since=since):
                if group.get("id") == case_id:
                    title = group.get("title")
                    host = group.get("host")
                    break
        if not host:
            return None

        grouped: dict[str, dict] = {}
        for ev in self.alert_events(limit=max_alerts, tenant=tenant):
            data = ev.get("data") or {}
            alert = data.get("alert") or {}
            sig = alert.get("signature") or "alert"
            ev_host = ev.get("host") or "?"
            ev_tenant = str(ev.get("tenant") or "default")
            bucket = self._case_bucket(ev.get("timestamp"), window_seconds)
            cid = self.case_key(sig, ev_host, bucket, ev_tenant)
            entry = grouped.setdefault(cid, {
                "id": cid, "title": sig, "host": ev_host, "count": 0,
                "entities": {},
            })
            entry["count"] += 1
            for entity in self._event_entities(ev):
                entry["entities"][entity] = entry["entities"].get(entity, 0) + 1

        current = grouped.get(case_id)
        if current is None:
            # The case may be older than the bounded scan; retain at least the
            # persisted host so related same-host cases still surface.
            entities = {("host", host): 1}
        else:
            entities = current["entities"]
            if not title:
                title = current["title"]
            if not host:
                host = current["host"]

        related = []
        for cid, entry in grouped.items():
            if cid == case_id:
                continue
            shared = [
                {"type": kind, "value": value,
                 "count": min(entities[(kind, value)], entry["entities"][(kind, value)])}
                for (kind, value) in entities
                if (kind, value) in entry["entities"]
            ]
            if not shared:
                continue
            related.append({
                "id": cid, "title": entry["title"], "host": entry["host"],
                "count": entry["count"], "shared": shared,
            })
        related.sort(key=lambda r: (-len(r["shared"]), -r["count"], r["title"]))
        return {
            "case_id": case_id,
            "title": title or "case",
            "host": host,
            "entities": [
                {"type": kind, "value": value, "count": count}
                for (kind, value), count in sorted(
                    entities.items(), key=lambda item: (-item[1], item[0]))
            ],
            "related": related[:limit],
        }

    def case_timeline(self, case_id: str, limit: int = 200,
                      window_seconds: int = 86400,
                      tenant: str | None = None) -> dict | None:
        """Return recent host events related to a case (an entity timeline).

        The case title/host is persisted when an analyst saves the case.  For
        untouched cases, resolve the group from the current case list so the
        endpoint still works.
        """
        case_id = str(case_id or "").strip()[:64]
        limit = max(1, min(int(limit), 500))
        state = self.get_case_state(case_id)
        if tenant and state.get("tenant") and state["tenant"] != tenant:
            return None
        title = state.get("title")
        host = state.get("host")
        if not host:
            since = (datetime.now(timezone.utc)
                     - timedelta(days=max(1, self.retention_days))).strftime(
                         "%Y-%m-%dT%H:%M:%SZ")
            for group in self.cases(limit=500,
                                    window_seconds=window_seconds,
                                    tenant=tenant, since=since):
                if group.get("id") == case_id:
                    title = group.get("title")
                    host = group.get("host")
                    break
        if not host:
            return None
        events = self.query(host=host, limit=limit, tenant=tenant)
        events.reverse()
        return {
            "case_id": case_id,
            "title": title or "case",
            "host": host,
            "events": events,
        }

    def overdue_cases(self, now: str | None = None,
                      limit: int = 500, tenant: str | None = None) -> list[dict]:
        now = now or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        limit = max(1, min(int(limit), 5000))
        extra, params = "", []
        if tenant:
            extra = " AND tenant=?"
            params.append(tenant)
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, status, assignee, note, due, title, host, tenant "
                "FROM case_state WHERE due IS NOT NULL AND due != '' "
                "AND due < ? AND status != 'closed'" + extra +
                " ORDER BY due ASC LIMIT ?",
                [now, *params, limit],
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _sev(a: dict) -> str:
        labels = ((a.get("metadata") or {}).get("signature_severity") or [])
        if labels:
            m = {"critical": "CRITICAL", "high": "HIGH", "major": "HIGH", "medium": "MEDIUM",
                 "minor": "MEDIUM", "low": "LOW", "info": "INFO", "informational": "INFO"}
            return m.get(str(labels[0]).lower(), "MEDIUM")
        return {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "INFO"}.get(a.get("severity"), "MEDIUM")

    @staticmethod
    def _tenant_clause(tenant: str | None) -> tuple[str, list[Any]]:
        if not tenant:
            return "", []
        return ("tenant = ?", [tenant])

    @staticmethod
    def _case_bucket(ts: str | None, window_seconds: int) -> int:
        if not ts or window_seconds <= 0:
            return 0
        try:
            dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp() // window_seconds)
        except (TypeError, ValueError):
            return 0

    def case_group_exists(self, case_id: str, *,
                          tenant: str | None = None,
                          window_seconds: int = 0,
                          max_alerts: int = 2000) -> bool:
        """Bounded, early-exit membership check for a legacy grouped case id.

        ``cases()`` decodes up to 50k alert payloads to build the whole group
        map. The tenancy guard only needs to know whether ``case_id`` is one of
        this tenant's dynamically-grouped cases, so scan a bounded window and
        stop at the first match.
        """
        tenant = self._case_scope(tenant)
        max_alerts = max(1, min(int(max_alerts), 20000))
        window_seconds = max(0, int(window_seconds))
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        extra = f" AND {tenant_sql}" if tenant_sql else ""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert'"
                + extra + " ORDER BY ts DESC LIMIT ?",
                [*tenant_params, max_alerts],
            ).fetchall()
        for r in rows:
            try:
                ev = json.loads(r["payload"])
            except json.JSONDecodeError:
                continue
            d = ev.get("data") or {}
            a = d.get("alert") or {}
            sig = a.get("signature") or "alert"
            host = ev.get("host", "?")
            ev_tenant = str(ev.get("tenant") or "default")
            bucket = self._case_bucket(ev.get("timestamp"), window_seconds)
            if self.case_key(sig, host, bucket, ev_tenant) == str(case_id):
                return True
        return False

    def cases(self, limit: int = 200, members_cap: int = 60,
              max_alerts: int = 50000, window_seconds: int = 86400,
              tenant: str | None = None, since: str | None = None) -> list[dict]:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        max_alerts = max(1, min(int(max_alerts), 200000))
        window_seconds = max(0, int(window_seconds))
        tenant_sql, tenant_params = self._tenant_clause(tenant)
        extra = f" AND {tenant_sql}" if tenant_sql else ""
        # Optional lower time bound: the dynamic grouping only needs recent
        # alerts, so a bounded window keeps the payload scan off the deep past.
        since_sql = " AND ts>=?" if since else ""
        since_params = [since] if since else []
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert'"
                + extra + since_sql + " ORDER BY ts DESC LIMIT ?",
                [*tenant_params, *since_params, max_alerts],
            ).fetchall()
        # Restore ascending order for first/last calculations within the
        # bounded recent window.
        rows = list(reversed(rows))
        groups: dict[tuple, dict] = {}
        for r in rows:
            try:
                ev = json.loads(r["payload"])
            except json.JSONDecodeError:
                continue
            d = ev.get("data") or {}
            a = d.get("alert") or {}
            sig = a.get("signature") or "alert"
            host = ev.get("host", "?")
            ev_tenant = str(ev.get("tenant") or "default")
            bucket = self._case_bucket(ev.get("timestamp"), window_seconds)
            key = (sig, host, bucket, ev_tenant)
            g = groups.get(key)
            if g is None:
                g = groups[key] = {"title": sig, "host": host, "bucket": bucket,
                                   "tenant": ev_tenant, "count": 0,
                                   "first": ev.get("timestamp"), "last": ev.get("timestamp"),
                                   "severity": "INFO", "members": []}
            g["count"] += 1
            g["last"] = ev.get("timestamp") or g["last"]
            sev = self._sev(a)
            if order[sev] < order[g["severity"]]:
                g["severity"] = sev
            if len(g["members"]) < members_cap:
                g["members"].append({
                    "timestamp": ev.get("timestamp"),
                    "signature": sig,
                    "src": "%s:%s" % (d.get("src_ip", "?"), d.get("src_port", "")),
                    "dst": "%s:%s" % (d.get("dest_ip", "?"), d.get("dest_port", "")),
                    "proto": d.get("proto"),
                    "rule": ((a.get("metadata") or {}).get("sigma_rule") or [None])[0],
                })
        with self._lock:
            states = {r["id"]: r for r in self._conn.execute(
                "SELECT id, status, assignee, note, due, tenant, severity, "
                "category, updated FROM case_state"
            ).fetchall()}
        for g in groups.values():
            g["id"] = self.case_key(g["title"], g["host"], g["bucket"],
                                    g["tenant"])
            srow = states.get(g["id"])
            g["status"] = srow["status"] if srow else "open"
            g["assignee"] = srow["assignee"] if srow else None
            g["note"] = srow["note"] if srow else None
            g["due"] = srow["due"] if srow else None
            g["alert_severity"] = g["severity"]
            if srow and srow["severity"] in order:
                g["severity"] = srow["severity"]
            g["case_severity"] = srow["severity"] if srow else None
            g["category"] = srow["category"] if srow else None
            g["tenant"] = (srow["tenant"] if srow and srow["tenant"]
                           else tenant or "default")
            g["updated"] = srow["updated"] if srow else None
        return sorted(groups.values(), key=lambda g: (order[g["severity"]], -g["count"]))[:limit]

    # ---- field discovery (Kibana data-view fields) ----
    def discover_fields(self, limit: int = 400) -> list[dict]:
        # Sample *across* event types. A plain ``LIMIT`` over insertion order
        # can return hundreds of FIM rows and hide every Suricata/network field.
        with self._lock:
            types = [r[0] for r in self._conn.execute(
                "SELECT DISTINCT event_type FROM events"
            ).fetchall()]
            rows = []
            if types:
                per_type = max(1, int(limit) // len(types))
                for et in types:
                    rows.extend(self._conn.execute(
                        "SELECT payload FROM events WHERE event_type=? "
                        "ORDER BY ts DESC LIMIT ?",
                        (et, per_type),
                    ).fetchall())
            else:
                rows = self._conn.execute(
                    "SELECT payload FROM events ORDER BY ts DESC LIMIT ?", (limit,)
                ).fetchall()
        fields: dict[str, set] = {}

        def walk(prefix, obj):
            if not isinstance(obj, dict):
                return
            for k, v in obj.items():
                p = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict):
                    walk(p, v)
                elif isinstance(v, list):
                    fields.setdefault(p, set()).add("array")
                else:
                    tn = "null" if v is None else type(v).__name__
                    fields.setdefault(p, set()).add(tn)

        for r in rows:
            try:
                walk("", json.loads(r["payload"]))
            except json.JSONDecodeError:
                continue
        out = []
        for name in sorted(fields):
            types = sorted(t for t in fields[name] if t != "null") or ["null"]
            out.append({"name": name, "types": types})
        return out

    # ---- saved objects (dashboards/searches; Kibana-style) ----
    def save_object(self, type_: str, name: str, payload: dict,
                    tenant: str = "default") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO saved_objects (type, name, payload, tenant) "
                "VALUES (?,?,?,?)",
                (type_, name, json.dumps(payload), tenant or "default"),
            )
            self._conn.commit()
            return cur.lastrowid

    def list_objects(self, type_: str | None = None,
                     tenant: str | None = None) -> list[dict]:
        clauses, params = [], []
        if type_:
            clauses.append("type=?")
            params.append(type_)
        if tenant:
            clauses.append("tenant=?")
            params.append(tenant)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, type, name, tenant, created, updated FROM "
                f"saved_objects {where} ORDER BY id DESC", params
            ).fetchall()
        return [dict(r) for r in rows]

    def get_object(self, oid: int, tenant: str | None = None) -> dict | None:
        extra, params = ("", []) if not tenant else (" AND tenant=?", [tenant])
        with self._lock:
            r = self._conn.execute(
                "SELECT id, type, name, payload, tenant, created, updated "
                "FROM saved_objects WHERE id=?" + extra,
                [oid, *params],
            ).fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["payload"] = json.loads(d["payload"])
        except json.JSONDecodeError:
            d["payload"] = {}
        return d

    def update_object(self, oid: int, payload: dict | None = None,
                      name: str | None = None,
                      tenant: str | None = None) -> bool:
        sets, params = [], []
        if payload is not None:
            sets.append("payload=?"); params.append(json.dumps(payload))
        if name is not None:
            sets.append("name=?"); params.append(name)
        if not sets:
            return False
        sets.append("updated=datetime('now')")
        extra, xparams = ("", []) if not tenant else (" AND tenant=?", [tenant])
        params.append(oid)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE saved_objects SET {', '.join(sets)} WHERE id=?" + extra,
                [*params, *xparams])
            self._conn.commit()
            return cur.rowcount > 0

    def delete_object(self, oid: int, tenant: str | None = None) -> bool:
        extra, params = ("", []) if not tenant else (" AND tenant=?", [tenant])
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM saved_objects WHERE id=?" + extra,
                [oid, *params])
            self._conn.commit()
            return cur.rowcount > 0

    # ---- saved searches ----
    def save_search(self, name: str, query: str,
                    tenant: str = "default") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO saved_searches (name, query, tenant) "
                "VALUES (?,?,?)", (name, query, tenant or "default")
            )
            self._conn.commit()
            return cur.lastrowid

    def list_saved_searches(self, tenant: str | None = None) -> list[dict[str, Any]]:
        extra, params = ("", []) if not tenant else (" WHERE tenant=?", [tenant])
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, query, tenant, created FROM saved_searches"
                + extra + " ORDER BY id DESC", params
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_saved_search(self, search_id: int,
                            tenant: str | None = None) -> bool:
        extra, params = ("", []) if not tenant else (" AND tenant=?", [tenant])
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM saved_searches WHERE id=?" + extra,
                [search_id, *params])
            self._conn.commit()
            return cur.rowcount > 0

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
