"""SQLite storage backend for Ocelli.

Single-file, WAL-mode, offline. Events are stored as JSON in a TEXT column and
indexed by event_type, source, host, and timestamp for fast dashboard queries.
"""
from __future__ import annotations

import json
import re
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
            CREATE TABLE IF NOT EXISTS saved_objects (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                type       TEXT NOT NULL,
                name       TEXT NOT NULL,
                payload    TEXT NOT NULL,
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
                updated  TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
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
                error      TEXT NOT NULL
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
                updated  TEXT NOT NULL DEFAULT (datetime('now'))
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
                created  TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        try:
            self._conn.execute("ALTER TABLE reports ADD COLUMN dependencies INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError:
            pass  # already present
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

    # ---- Elasticsearch-style search + aggregations (over SQLite) ----
    def _field_sql(self, field: str) -> str:
        if field in ("event_type", "source", "host", "ts"):
            return field
        return "json_extract(payload, '$.%s')" % field

    def search(self, *, q=None, event_type=None, event_types=None, source=None, host=None,
               since=None, until=None, size=50, offset=0, sort="ts",
               order="desc", aggs=None, interval=60, filters=None):
        clauses, params = [], []
        if event_types:
            clauses.append("event_type IN (%s)" % ",".join("?" * len(event_types)))
            params.extend(event_types)
        elif event_type:
            clauses.append("event_type=?"); params.append(event_type)
        if source: clauses.append("source=?"); params.append(source)
        if host: clauses.append("host=?"); params.append(host)
        if since: clauses.append("ts>=?"); params.append(since)
        if until: clauses.append("ts<=?"); params.append(until)
        if q: clauses.append("LOWER(payload) LIKE ?"); params.append("%" + q.lower() + "%")
        for f in (filters or []):
            if not isinstance(f, dict):
                continue
            field = str(f.get("field") or "")
            op = str(f.get("op") or "contains").lower()
            # Allow only dot-path identifiers; this is what prevents SQL injection
            # through the JSON path (values are always bound parameters).
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", field):
                continue
            col = self._field_sql(field)
            val = f.get("value")
            if op == "exists":
                clauses.append(f"{col} IS NOT NULL" if f.get("value", True) else f"{col} IS NULL")
            elif op in ("eq", "equals", "="):
                clauses.append(f"{col} = ?"); params.append(val)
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
        sort_col = sort if sort in ("ts", "event_type", "source", "host") else "ts"
        out_aggs = {}
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM events {where()}", params).fetchone()[0]
            rows = self._conn.execute(
                f"SELECT id, payload FROM events {where()} ORDER BY {sort_col} {order_sql} LIMIT ? OFFSET ?",
                params + [int(size), int(offset)],
            ).fetchall()
            for a in (aggs or []):
                name, typ, field = a.get("name"), a.get("type"), a.get("field")
                try:
                    if typ == "date_histogram":
                        iv = int(a.get("interval", interval) or 60)
                        split = a.get("split")
                        if split:
                            fs = self._field_sql(split)
                            rowsb = self._conn.execute(
                                f"SELECT (CAST(strftime('%s', ts) AS INTEGER)/?)*? AS b, {fs} AS k, COUNT(*) n "
                                f"FROM events {where()} GROUP BY b, k ORDER BY b",
                                [iv, iv] + params,
                            ).fetchall()
                            agg_map = {}
                            for b, k, n in rowsb:
                                e = agg_map.setdefault(b, {"key": b, "count": 0, "series": {}})
                                e["count"] += n
                                e["series"][k if k is not None else "—"] = n
                            out_aggs[name] = {"buckets": [
                                {"key": datetime.fromtimestamp(b, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 "count": e["count"], "series": e["series"]}
                                for b, e in sorted(agg_map.items())]}
                        else:
                            rowsb = self._conn.execute(
                                f"SELECT (CAST(strftime('%s', ts) AS INTEGER)/?)*? AS b, COUNT(*) n FROM events {where()} GROUP BY b ORDER BY b",
                                [iv, iv] + params,
                            ).fetchall()
                            out_aggs[name] = {"buckets": [
                                {"key": datetime.fromtimestamp(b, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "count": n}
                                for b, n in rowsb]}
                    elif typ == "terms":
                        fs = self._field_sql(field); lim = int(a.get("size", 10))
                        rowsb = self._conn.execute(
                            f"SELECT {fs} AS k, COUNT(*) n FROM events {where(fs + ' IS NOT NULL')} GROUP BY k ORDER BY n DESC LIMIT ?",
                            params + [lim],
                        ).fetchall()
                        out_aggs[name] = {"buckets": [{"key": k, "count": n} for k, n in rowsb]}
                    elif typ == "cardinality":
                        fs = self._field_sql(field)
                        v = self._conn.execute(f"SELECT COUNT(DISTINCT {fs}) FROM events {where()}", params).fetchone()[0]
                        out_aggs[name] = {"value": v}
                except Exception as exc:  # noqa: BLE001
                    out_aggs[name] = {"error": str(exc)}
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
                    f"SELECT eid, status, assignee, note FROM alert_state WHERE eid IN ({marks})",
                    eids,
                ).fetchall()}
                for h in hits:
                    if h.get("event_type") != "alert":
                        continue
                    st = states.get(h["_eid"])
                    h["ack_status"] = st["status"] if st else "open"
                    h["ack_assignee"] = st["assignee"] if st else None
                    h["ack_note"] = st["note"] if st else None
        return {"total": total, "hits": hits, "aggregations": out_aggs}

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def source_health(self, limit: int = 200) -> list[dict]:
        """Last-seen and volume per (source, host), ordered by recency."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT source, host, COUNT(*) AS n, MAX(ts) AS last "
                "FROM events GROUP BY source, host ORDER BY last DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [{"source": r["source"], "host": r["host"], "count": r["n"],
                 "last": r["last"]} for r in rows]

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

    def save_report(self, report: dict, name: str | None = None) -> int:
        c = self._report_counts(report)
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO reports (name, repo, ts, findings, critical, high, medium, low, info, dependencies, payload)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (name or report.get("name") or (report.get("repo") or "report"),
                 report.get("repo"), report.get("timestamp"), c["findings"], c["critical"],
                 c["high"], c["medium"], c["low"], c["info"], c["dependencies"], json.dumps(report)),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_reports(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, name, repo, ts, findings, critical, high, medium, low, info, dependencies, created
                   FROM reports ORDER BY id DESC LIMIT ?""", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_report(self, report_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM reports WHERE id=?", (int(report_id),)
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

    def report_diff(self, base_id: int, target_id: int) -> dict | None:
        base = self.get_report(base_id)
        target = self.get_report(target_id)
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

    def delete_report(self, report_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM reports WHERE id=?", (int(report_id),))
            self._conn.commit()
            return cur.rowcount > 0

    # ---- alarms ----
    def alert_summary(self, limit: int = 5000) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert' ORDER BY ts DESC LIMIT ?",
                (int(limit),),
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
            ackrows = self._conn.execute(
                "SELECT status, COUNT(*) AS n FROM alert_state GROUP BY status"
            ).fetchall()
        ack = {"open": 0, "ack": 0, "closed": 0}
        for r in ackrows:
            ack[r["status"]] = r["n"]
        return {
            "total": len(rows),
            "severity": sev,
            "ack": ack,
            "signatures": [{"signature": k, "count": v}
                           for k, v in sorted(sigs.items(), key=lambda x: -x[1])[:50]],
            "hosts": [{"host": k, "count": v}
                      for k, v in sorted(hosts.items(), key=lambda x: -x[1])[:20]],
        }

    def alert_events(self, limit: int = 200000) -> list[dict]:
        """Return recent alert payloads (used by the MITRE ATT&CK view)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert' ORDER BY ts DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r["payload"]))
            except json.JSONDecodeError:
                continue
        return out

    # ---- case / incident grouping (group related alerts) ----
    @staticmethod
    def case_key(title: str, host: str) -> str:
        import hashlib
        return hashlib.sha1(f"{title}|{host}".encode()).hexdigest()[:16]

    # ---- persistent ingest quality ----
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
        with self._lock:
            self._conn.execute(
                "INSERT INTO ingest_rejects (ts, event_type, source, host, error) VALUES (?,?,?,?,?)",
                (rec.get("time"), rec.get("event_type"), rec.get("source"),
                 rec.get("host"), rec.get("error", "")),
            )
            self._conn.execute(
                "DELETE FROM ingest_rejects WHERE id NOT IN "
                "(SELECT id FROM ingest_rejects ORDER BY id DESC LIMIT 500)"
            )
            self._conn.commit()

    def recent_rejects(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts AS time, event_type, source, host, error "
                "FROM ingest_rejects ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]

    def set_alert_state(self, eid: int, status: str | None = None,
                        assignee: str | None = None, note: str | None = None) -> dict:
        if status is not None and status not in ("open", "ack", "closed"):
            raise ValueError("status must be open, ack or closed")
        with self._lock:
            row = self._conn.execute(
                "SELECT status, assignee, note FROM alert_state WHERE eid=?", (int(eid),)
            ).fetchone()
            cur = {
                "status": row["status"] if row else "open",
                "assignee": row["assignee"] if row else None,
                "note": row["note"] if row else None,
            }
            if status is not None: cur["status"] = status
            if assignee is not None: cur["assignee"] = assignee
            if note is not None: cur["note"] = note
            self._conn.execute(
                """INSERT INTO alert_state (eid, status, assignee, note, updated)
                   VALUES (?,?,?,?,datetime('now'))
                   ON CONFLICT(eid) DO UPDATE SET
                     status=excluded.status, assignee=excluded.assignee,
                     note=excluded.note, updated=datetime('now')""",
                (int(eid), cur["status"], cur["assignee"], cur["note"]),
            )
            self._conn.commit()
        return {"eid": int(eid), **cur}

    def set_case_state(self, case_id: str, status: str | None = None,
                       assignee: str | None = None, note: str | None = None) -> dict:
        if status is not None and status not in ("open", "ack", "closed"):
            raise ValueError("status must be open, ack or closed")
        with self._lock:
            row = self._conn.execute(
                "SELECT status, assignee, note FROM case_state WHERE id=?", (case_id,)
            ).fetchone()
            cur = {
                "status": row["status"] if row else "open",
                "assignee": row["assignee"] if row else None,
                "note": row["note"] if row else None,
            }
            if status is not None: cur["status"] = status
            if assignee is not None: cur["assignee"] = assignee
            if note is not None: cur["note"] = note
            self._conn.execute(
                """INSERT INTO case_state (id, status, assignee, note, updated)
                   VALUES (?,?,?,?,datetime('now'))
                   ON CONFLICT(id) DO UPDATE SET
                     status=excluded.status, assignee=excluded.assignee,
                     note=excluded.note, updated=datetime('now')""",
                (case_id, cur["status"], cur["assignee"], cur["note"]),
            )
            self._conn.commit()
        return {"id": case_id, **cur}

    @staticmethod
    def _sev(a: dict) -> str:
        labels = ((a.get("metadata") or {}).get("signature_severity") or [])
        if labels:
            m = {"critical": "CRITICAL", "high": "HIGH", "major": "HIGH", "medium": "MEDIUM",
                 "minor": "MEDIUM", "low": "LOW", "info": "INFO", "informational": "INFO"}
            return m.get(str(labels[0]).lower(), "MEDIUM")
        return {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "INFO"}.get(a.get("severity"), "MEDIUM")

    def cases(self, limit: int = 200, members_cap: int = 60) -> list[dict]:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM events WHERE event_type='alert' ORDER BY ts"
            ).fetchall()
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
            key = (sig, host)
            g = groups.get(key)
            if g is None:
                g = groups[key] = {"title": sig, "host": host, "count": 0,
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
                "SELECT id, status, assignee, note, updated FROM case_state"
            ).fetchall()}
        for g in groups.values():
            g["id"] = self.case_key(g["title"], g["host"])
            srow = states.get(g["id"])
            g["status"] = srow["status"] if srow else "open"
            g["assignee"] = srow["assignee"] if srow else None
            g["note"] = srow["note"] if srow else None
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
    def save_object(self, type_: str, name: str, payload: dict) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO saved_objects (type, name, payload) VALUES (?,?,?)",
                (type_, name, json.dumps(payload)),
            )
            self._conn.commit()
            return cur.lastrowid

    def list_objects(self, type_: str | None = None) -> list[dict]:
        with self._lock:
            if type_:
                rows = self._conn.execute(
                    "SELECT id, type, name, created, updated FROM saved_objects WHERE type=? ORDER BY id DESC", (type_,)
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id, type, name, created, updated FROM saved_objects ORDER BY id DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def get_object(self, oid: int) -> dict | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT id, type, name, payload, created, updated FROM saved_objects WHERE id=?", (oid,)
            ).fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["payload"] = json.loads(d["payload"])
        except json.JSONDecodeError:
            d["payload"] = {}
        return d

    def update_object(self, oid: int, payload: dict | None = None, name: str | None = None) -> bool:
        sets, params = [], []
        if payload is not None:
            sets.append("payload=?"); params.append(json.dumps(payload))
        if name is not None:
            sets.append("name=?"); params.append(name)
        if not sets:
            return False
        sets.append("updated=datetime('now')")
        params.append(oid)
        with self._lock:
            cur = self._conn.execute(f"UPDATE saved_objects SET {', '.join(sets)} WHERE id=?", params)
            self._conn.commit()
            return cur.rowcount > 0

    def delete_object(self, oid: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM saved_objects WHERE id=?", (oid,))
            self._conn.commit()
            return cur.rowcount > 0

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
