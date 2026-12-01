"""SQLite storage backend for Ocelli.

Single-file, WAL-mode, offline. Events are stored as JSON in a TEXT column and
indexed by event_type, source, host, and timestamp for fast dashboard queries.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator


class Storage:
    """A thin SQLite wrapper for Ocelli events.

    Thread-safe: the server serves requests from a thread pool, so a single
    connection is guarded by a lock (SQLite connections are not usable across
    threads by default).
    """

    def __init__(self, path: str | Path, retention_days: int = 90):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init()

    def _init(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                source     TEXT NOT NULL,
                host       TEXT NOT NULL,
                ts         TEXT NOT NULL,
                payload    TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_host ON events(host)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS saved_searches (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                query      TEXT NOT NULL,
                created    TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        self._conn.commit()
        # SSE subscribers (queues); not persisted.
        self._subscribers: list = []

    def insert(self, event: dict[str, Any]) -> int:
        """Store a normalized event, notify SSE subscribers, return row id."""
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (event_type, source, host, ts, payload)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event.get("event_type", "unknown"),
                    event.get("source", "unknown"),
                    event.get("host", "unknown"),
                    event.get("timestamp", ""),
                    json.dumps(event),
                ),
            )
            self._conn.commit()
            rowid = cur.lastrowid
        self._notify(event)
        return rowid

    def _notify(self, event: dict[str, Any]) -> None:
        import queue
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

    def subscribe(self):
        import queue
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
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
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
        if q:
            # free-text search across the full JSON payload
            clauses.append("LOWER(payload) LIKE ?")
            params.append(f"%{q.lower()}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload FROM events {where} ORDER BY ts DESC LIMIT ?",
                params,
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type"
            ).fetchall()
        return {r["event_type"]: r["n"] for r in rows}

    def prune(self) -> int:
        """Drop events older than the retention window. Returns rows removed."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.retention_days)).isoformat()
        with self._lock:
            cur = self._conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self._conn.commit()
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- saved searches ----
    def save_search(self, name: str, query: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO saved_searches (name, query) VALUES (?, ?)", (name, query)
            )
            self._conn.commit()
            return cur.lastrowid

    def list_saved_searches(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, query, created FROM saved_searches ORDER BY id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_saved_search(self, search_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM saved_searches WHERE id = ?", (search_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
