"""PostgreSQL runtime storage for Oculi.

This is the enterprise backend. Event payloads are envelope-encrypted and
searched through the clear ``payload_meta`` allowlist; arbitrary encrypted
fields are intentionally not searchable. Case/report/object metadata lives in
the same tenant-scoped Postgres database, so there is no SQLite sidecar.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from queue import Empty, LifoQueue
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .storage import (
    Storage, MAX_ATTACHMENT_BYTES, _SOURCE_STALE_AFTER,
)
from . import sanitize
from .auditlog import GENESIS, audit_hash
from .envelope import EnvelopeCipher, EnvelopeError


def _dump(value, **kwargs):
    return json.dumps(sanitize.sanitize_json(value), **kwargs)


def pg_restore_version(binary: str) -> int | None:
    try:
        result = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=5)
        match = re.search(r"(\d+)\.", result.stdout)
        return int(match.group(1)) if match else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def find_pg_restore(server_major: int | None = None) -> str:
    """Return a pg_restore binary compatible with the server major version.

    A newer client can emit settings the older server rejects, so matching the
    major version is safer than always using whatever is first in PATH.
    """
    configured = str(os.environ.get("OCULI_PG_RESTORE") or "").strip()
    if configured:
        configured = shutil.which(configured) or configured
    candidates = [configured] if configured else []
    candidates.append(shutil.which("pg_restore") or "")
    if server_major:
        candidates.extend([
            shutil.which(f"pg_restore-{server_major}") or "",
            f"/usr/lib/postgresql/{server_major}/bin/pg_restore",
            f"/usr/pgsql-{server_major}/bin/pg_restore",
        ])
    seen = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
            continue
        if server_major is None:
            return candidate
        if pg_restore_version(candidate) == int(server_major):
            return candidate
    if server_major:
        raise RuntimeError(
            f"no pg_restore for PostgreSQL {server_major} found. "
            "Install the matching client or set OCULI_PG_RESTORE to a "
            "matching binary.")
    return configured or "pg_restore"


def postgres_server_major(dsn: str) -> int:
    import psycopg
    with psycopg.connect(dsn, connect_timeout=10) as conn:
        row = conn.execute("SHOW server_version_num").fetchone()
    return int(row[0]) // 10000


def pg_connection_env(dsn: str) -> tuple[dict[str, str], str]:
    """Build libpq env vars without putting the password in argv."""
    text = str(dsn or "").strip()
    if "://" not in text:
        # libpq keyword/value form: host=... dbname=... password=...
        import shlex
        params = {}
        for token in shlex.split(text):
            key, _, value = token.partition("=")
            if key:
                params[key.strip()] = value
        env = os.environ.copy()
        for key, variable in (("password", "PGPASSWORD"), ("host", "PGHOST"),
                              ("port", "PGPORT"), ("user", "PGUSER")):
            if params.get(key):
                env[variable] = params[key]
        database = (params.get("dbname") or params.get("user")
                    or env.get("PGUSER") or "postgres")
        env["PGDATABASE"] = database
        return env, database
    parts = urlsplit(text)
    env = os.environ.copy()
    if parts.password:
        env["PGPASSWORD"] = unquote(parts.password)
    if parts.hostname:
        env["PGHOST"] = parts.hostname
    if parts.port:
        env["PGPORT"] = str(parts.port)
    if parts.username:
        env["PGUSER"] = unquote(parts.username)
    database = (unquote(parts.path.lstrip("/"))
                or (unquote(parts.username) if parts.username else "")
                or "postgres")
    env["PGDATABASE"] = database
    for key in ("sslmode", "connect_timeout"):
        values = [item for item in parts.query.split("&")
                  if item.startswith(key + "=")]
        if values:
            value = values[0].split("=", 1)[1]
            env["PG" + key.upper()] = unquote(value)
    return env, database

# Metadata field paths exposed to the SIEM search UI.  Keep this explicit:
# anything not in this map is not searchable in encrypted Postgres mode.
_FIELD_META: dict[str, str] = {
    "id": "event_id",
    "event_id": "event_id",
    "event_type": "event_type",
    "source": "source",
    "host": "host",
    "sensor_id": "sensor_id",
    "timestamp": "ts",
    "ts": "ts",
    "data.src_ip": "src_ip",
    "data.dest_ip": "dst_ip",
    "data.dst_ip": "dst_ip",
    "data.src_port": "src_port",
    "data.dest_port": "dst_port",
    "data.dst_port": "dst_port",
    "data.proto": "proto",
    "data.app": "app",
    "data.message": "message",
    "data.user": "user",
    "data.process": "process",
    "data.parent_process": "parent_process",
    "data.file_hash": "file_hash",
    "data.hash": "hash",
    "data.file.path": "file_path",
    "data.path": "file_path",
    "data.rule": "rule",
    "data.action": "action",
    "data.status": "status",
    "data.country": "country",
    "data.country_dst": "country_dst",
    "data.geoip.src_ip.iso": "geoip_src_iso",
    "data.geoip.src_ip.country": "geoip_src_country",
    "data.geoip.dest_ip.iso": "geoip_dst_iso",
    "data.geoip.dest_ip.country": "geoip_dst_country",
    "data.community_id": "community_id",
    "data.dns.query": "dns_query",
    "data.http.host": "http_host",
    "data.http.url": "http_url",
    "data.http.method": "http_method",
    "data.tls.sni": "tls_sni",
    "data.ja3": "ja3",
    "data.alert.signature": "signature",
    "data.alert.signature_id": "signature_id",
    "data.alert.category": "category",
    "data.alert.severity": "alert_severity",
    "data.alert.severity_label": "severity_label",
    "data.vpn.event": "vpn_event",
    "data.vpn.peer": "vpn_peer",
    "data.vpn.remote_gateway": "remote_gateway",
    "data.honeypot.outcome": "honeypot_outcome",
    "data.honeypot.peer_ip": "peer_ip",
    "data.rf.event": "rf_event",
    "data.wifi.bssid": "wifi_bssid",
    "data.wifi.vendor": "wifi_vendor",
    "data.wifi.src_mac": "wifi_src_mac",
    "data.wifi.dest_mac": "wifi_dest_mac",
    "data.device.mac": "device_mac",
    "data.device.kind": "device_kind",
    "data.device.vendor": "device_vendor",
    "data.device.ssid": "device_ssid",
    "data.device.stable": "device_stable",
}
_TOP_COLUMNS = {"event_type", "source", "host", "event_id", "ts", "timestamp"}
_META_INVERSE = {
    meta: field for field, meta in _FIELD_META.items()
    if field.startswith("data.") or field in ("event_type", "source", "host",
                                              "timestamp", "event_id", "id")
}


def _dt(value: Any, default_now: bool = True) -> datetime.datetime:
    if isinstance(value, datetime.datetime):
        dt = value
    elif value in (None, ""):
        return datetime.datetime.now(datetime.timezone.utc)
    else:
        try:
            dt = datetime.datetime.fromisoformat(
                str(value).replace("Z", "+00:00"))
        except ValueError:
            if default_now:
                return datetime.datetime.now(datetime.timezone.utc)
            raise
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value.astimezone(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    return str(value)


def _row(row, *keys):
    return {key: row.get(key) for key in keys} if row else {}


def _serialize(row: dict) -> dict:
    out = dict(row)
    for key in ("ts", "created", "updated", "due", "last"):
        value = out.get(key)
        if isinstance(value, datetime.datetime):
            out[key] = _iso(value)
        elif isinstance(value, datetime.date):
            out[key] = value.isoformat()
    return out


class PostgresStorage(Storage):
    """A tenant-scoped Postgres implementation of the Oculi storage API."""

    def __init__(self, dsn: str, retention_days: int = 90,
                 vacuum_interval_days: int = 30, envelope=None,
                 tenant: str = "default", backup_dsn: str | None = None):
        try:
            import psycopg  # type: ignore
            from psycopg.rows import dict_row  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(
                "PostgreSQL support requires psycopg: pip install 'oculi[postgres]'"
            ) from exc
        if envelope is None:
            raise ValueError(
                "PostgreSQL backend requires storage.encryption.enabled")
        self.dsn = str(dsn)
        self.backup_dsn = str(backup_dsn) if backup_dsn else str(dsn)
        self.retention_days = int(retention_days)
        self.vacuum_interval_days = 0
        self.envelope = envelope
        self.default_tenant = str(tenant or "default")[:64]
        self._lock = threading.RLock()
        self._subscribers: list = []
        self._psycopg = psycopg
        self._row_factory = dict_row
        self._pool: LifoQueue = LifoQueue(maxsize=8)
        self._pool_size = 8
        self._pool_count = 0
        self._connections: set = set()
        self._connections_lock = threading.Lock()
        self.path = Path("postgres")
        self._partitions: set[str] = set()
        self._cache_lock = threading.Lock()
        self._counts_cache: dict[str, tuple[float, dict]] = {}
        self._health_cache: dict[tuple[str, int], tuple[float, list]] = {}
        self._cache_ttl = 15.0

    # ---- connection helpers ------------------------------------------------
    def _tenant(self, tenant: str | None) -> str:
        return str(tenant or self.default_tenant or "default")[:64]

    def _make_connection(self):
        conn = self._psycopg.connect(
            self.dsn, row_factory=self._row_factory)
        conn.autocommit = False
        # Do not let a client disconnect or a slow dashboard query hold a
        # transaction forever and block ingest.  The initial backfill/rollup
        # can override this locally when an operator explicitly requests it.
        conn.execute("SET idle_in_transaction_session_timeout = '60s'")
        # Keep interactive queries below the browser's 25s request timeout so
        # a cancellable JSON error reaches the client instead of a dead socket.
        conn.execute("SET statement_timeout = '20s'")
        conn.commit()
        with self._connections_lock:
            self._connections.add(conn)
        return conn

    def _acquire(self):
        """Check out a bounded pooled connection.

        The old single-connection implementation held a process-wide lock, so
        one slow dashboard aggregation blocked event ingest.  A bounded pool
        isolates readers from writers without leaking one connection per
        thread-per-request handler.
        """
        try:
            return self._pool.get_nowait()
        except Empty:
            pass
        with self._connections_lock:
            create = self._pool_count < self._pool_size
            if create:
                self._pool_count += 1
        if create:
            try:
                return self._make_connection()
            except Exception:
                with self._connections_lock:
                    self._pool_count -= 1
                raise
        try:
            return self._pool.get(timeout=30)
        except Empty as exc:
            # A nested checkout would otherwise wait forever and wedge the
            # server; fail loudly instead.
            raise RuntimeError(
                "PostgreSQL connection pool exhausted (possible nested checkout)"
            ) from exc

    def _release(self, conn) -> None:
        if getattr(conn, "closed", False):
            self._discard(conn)
            return
        try:
            conn.rollback()
        except Exception:
            self._discard(conn)
            return
        try:
            self._pool.put_nowait(conn)
        except Exception:
            self._discard(conn)

    def _discard(self, conn) -> None:
        try:
            conn.close()
        except Exception:
            pass
        with self._connections_lock:
            self._connections.discard(conn)
            self._pool_count = max(0, self._pool_count - 1)

    @contextmanager
    def _cur(self, tenant: str | None = None):
        conn = self._acquire()
        broken = False
        try:
            try:
                conn.rollback()
            except Exception:
                pass
            with conn.transaction():
                conn.execute(
                    "SELECT set_config('oculi.tenant_id', %s, true)",
                    (self._tenant(tenant),))
                with conn.cursor() as cur:
                    yield cur
        except self._psycopg.OperationalError:
            # A terminated server process must not poison the pool.
            broken = True
            raise
        finally:
            if broken:
                self._discard(conn)
            else:
                self._release(conn)

    def _ensure_tenant(self, cur, tenant: str) -> None:
        cur.execute(
            "INSERT INTO tenants(id, name) VALUES (%s, %s) "
            "ON CONFLICT (id) DO NOTHING", (tenant, tenant))

    def _ensure_partition(self, cur, ts: datetime.datetime) -> None:
        start = ts.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        if start.month == 12:
            end = start.replace(year=start.year + 1, month=1)
        else:
            end = start.replace(month=start.month + 1)
        name = "events_" + start.strftime("%Y_%m")
        if name in self._partitions:
            return
        cur.execute("SELECT to_regclass(%s) AS t", (name,))
        if cur.fetchone()["t"]:
            self._partitions.add(name)
            return
        cur.execute(
            f"CREATE TABLE IF NOT EXISTS {name} PARTITION OF events "
            f"FOR VALUES FROM ('{start.date().isoformat()}') "
            f"TO ('{end.date().isoformat()}')")
        self._partitions.add(name)

    def _decode(self, payload: bytes, tenant: str) -> dict[str, Any] | None:
        try:
            return self.envelope.decrypt_event(bytes(payload), tenant)
        except (EnvelopeError, TypeError, ValueError):
            return None

    # ---- events ------------------------------------------------------------
    def _prepare_event(self, event: dict[str, Any]):
        event = sanitize.sanitize_event(event)
        tenant = str(event.get("tenant") or self.default_tenant)[:64]
        # Key creation uses a second connection inside PostgresKeyStore. Do it
        # before the event transaction so its tenant/key INSERT is committed
        # and cannot deadlock against the event transaction's tenant row.
        payload, meta = self.envelope.encrypt_event(event, tenant)
        event_id = event.get("id")
        event_id = str(event_id)[:512] if event_id not in (None, "") else None
        ts = _dt(event.get("timestamp"))
        severity = meta.get("alert_severity", meta.get("severity"))
        try:
            severity = int(severity) if severity is not None else None
        except (TypeError, ValueError):
            severity = None
        meta.setdefault("tenant", tenant)
        return tenant, event, event_id, ts, severity, payload, meta

    def _insert_prepared(self, cur, prepared) -> int:
        (tenant, event, event_id, ts, severity, payload,
         meta) = prepared
        self._ensure_tenant(cur, tenant)
        self._ensure_partition(cur, ts)
        cur.execute(
            """INSERT INTO events
                 (tenant_id, event_id, event_type, source, host, ts, severity,
                  key_id, payload_enc, payload_meta)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
               ON CONFLICT DO NOTHING
               RETURNING id""",
            (tenant, event_id, str(event.get("event_type") or "unknown"),
             str(event.get("source") or "unknown"),
             str(event.get("host") or "unknown"), ts, severity,
             self.envelope.key_id_for(payload), payload,
             _dump(meta, sort_keys=True)),
        )
        row = cur.fetchone()
        rowid = int(row["id"]) if row else 0
        if rowid and str(event.get("event_type") or "") == "alert":
            self._index_alert(cur, tenant, rowid, ts, event, meta)
        return rowid

    def _alert_index_available(self) -> bool:
        checked = getattr(self, "_alert_index_checked", None)
        if checked is not None:
            return bool(getattr(self, "_alert_index_ok", False))
        try:
            with self._cur() as cur:
                cur.execute("SELECT to_regclass('alert_index') AS t")
                self._alert_index_ok = bool(cur.fetchone()["t"])
        except Exception:
            return False  # transient: probe again next time
        self._alert_index_checked = True
        return bool(self._alert_index_ok)

    @staticmethod
    def _int_or_none(value):
        try:
            return int(value) if value is not None and str(value) != "" else None
        except (TypeError, ValueError):
            return None

    def _index_alert(self, cur, tenant: str, eid: int, ts,
                     event: dict, meta: dict) -> None:
        if not self._alert_index_available():
            return
        try:
            cur.execute(
                """INSERT INTO alert_index
                     (tenant_id,eid,ts,signature,signature_id,category,
                      severity,severity_label,host,source,src_ip,dest_ip,
                      src_port,dest_port,proto,message,metadata)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                           %s,%s,%s::jsonb)
                   ON CONFLICT (tenant_id,eid) DO NOTHING""",
                (tenant, eid, ts, str(meta.get("signature") or "alert"),
                 self._int_or_none(meta.get("signature_id")),
                 str(meta.get("category") or "") or None,
                 self._int_or_none(meta.get("alert_severity")),
                 str(meta.get("severity_label") or "") or None,
                 str(meta.get("host") or event.get("host") or "unknown"),
                 str(meta.get("source") or event.get("source") or "unknown"),
                 str(meta.get("src_ip") or "") or None,
                 str(meta.get("dst_ip") or meta.get("dest_ip") or "") or None,
                 self._int_or_none(meta.get("src_port")),
                 self._int_or_none(meta.get("dst_port") or meta.get("dest_port")),
                 str(meta.get("proto") or "") or None,
                 str(meta.get("message") or "") or None,
                 json.dumps({}, sort_keys=True)))
        except Exception:
            # Keep ingesting; re-probe instead of disabling forever.
            self._alert_index_checked = False

    def insert(self, event: dict[str, Any]) -> int:
        prepared = self._prepare_event(event)
        with self._cur(prepared[0]) as cur:
            rowid = self._insert_prepared(cur, prepared)
        if rowid:
            self._notify(event)
        return rowid

    def insert_many(self, events: list[dict[str, Any]]) -> list[int]:
        prepared = [self._prepare_event(event) for event in events]
        rowids = [0] * len(events)
        groups: dict[str, list[tuple[int, tuple]]] = {}
        for i, item in enumerate(prepared):
            groups.setdefault(item[0], []).append((i, item))
        for tenant, items in groups.items():
            with self._cur(tenant) as cur:
                for i, item in items:
                    rowids[i] = self._insert_prepared(cur, item)
        for rowid, event in zip(rowids, events):
            if rowid:
                self._notify(event)
        return rowids

    def query(self, event_type: str | None = None,
              source: str | None = None, host: str | None = None,
              limit: int = 100, since: str | None = None,
              until: str | None = None, q: str | None = None,
              ack_status: str | None = None,
              tenant: str | None = None) -> list[dict[str, Any]]:
        clauses, params = [], []
        if event_type:
            clauses.append("event_type=%s"); params.append(event_type)
        if source:
            clauses.append("source=%s"); params.append(source)
        if host:
            clauses.append("host=%s"); params.append(host)
        if since:
            clauses.append("ts>=%s"); params.append(_dt(since))
        if until:
            clauses.append("ts<=%s"); params.append(_dt(until))
        if ack_status:
            status = str(ack_status).strip().lower()
            if status not in {"open", "ack", "closed"}:
                raise ValueError("ack_status must be open, ack or closed")
            tid = self._tenant(tenant)
            if status == "open":
                clauses.append(
                    "id NOT IN (SELECT eid FROM alert_state "
                    "WHERE tenant_id=%s AND status IN ('ack','closed'))")
                params.append(tid)
            else:
                clauses.append(
                    "id IN (SELECT eid FROM alert_state "
                    "WHERE tenant_id=%s AND status=%s)")
                params.extend([tid, status])
        if q:
            clauses.append("payload_meta::text ILIKE %s")
            params.append("%" + q.lower() + "%")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._cur(tenant) as cur:
            cur.execute(
                f"SELECT tenant_id, payload_enc FROM events{where} "
                "ORDER BY ts DESC LIMIT %s", [*params, max(1, int(limit))])
            rows = cur.fetchall()
        out = []
        for row in rows:
            ev = self._decode(row["payload_enc"], row["tenant_id"])
            if ev is not None:
                out.append(ev)
        return out

    def iter_events(self, limit: int = 20_000) -> list[dict[str, Any]]:
        return self._iter_events(None, None, None, max(1, min(int(limit), 200000)))

    def _iter_events(self, since, until, tenant, limit=None,
                     batch_size: int = 1000):
        clauses, params = [], []
        if since:
            clauses.append("ts>=%s"); params.append(_dt(since))
        if until:
            clauses.append("ts<=%s"); params.append(_dt(until))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = f" LIMIT {int(limit)}" if limit else ""
        with self._cur(tenant) as cur:
            cur.execute(
                f"SELECT tenant_id, payload_enc FROM events{where} "
                f"ORDER BY ts ASC{lim}", params)
            rows = cur.fetchall()
        out = []
        for row in rows:
            ev = self._decode(row["payload_enc"], row["tenant_id"])
            if ev is not None:
                out.append(ev)
        return out

    def iter_event_batches(self, since: str | None = None,
                           until: str | None = None,
                           tenant: str | None = None,
                           batch_size: int = 1000):
        """Yield decoded events in bounded keyset-paginated batches."""
        batch_size = max(1, min(int(batch_size), 10_000))
        last_id = 0
        while True:
            clauses = ["id > %s"]
            params: list[Any] = [last_id]
            if since:
                clauses.append("ts >= %s"); params.append(_dt(since))
            if until:
                clauses.append("ts <= %s"); params.append(_dt(until))
            params.append(batch_size)
            with self._cur(tenant) as cur:
                cur.execute(
                    "SELECT id, tenant_id, payload_enc FROM events WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY id ASC LIMIT %s", params)
                rows = cur.fetchall()
            if not rows:
                break
            for row in rows:
                last_id = int(row["id"])
                event = self._decode(row["payload_enc"], row["tenant_id"])
                if event is not None:
                    yield event

    def iter_events_filtered(self, since: str | None = None,
                             until: str | None = None,
                             batch_size: int = 1000,
                             tenant: str | None = None):
        yield from self.iter_event_batches(
            since=since, until=until, tenant=tenant, batch_size=batch_size)

    def count_tenant_events(self, tenant: str) -> int:
        with self._cur(tenant) as cur:
            cur.execute("SELECT count(*) AS n FROM events")
            return int(cur.fetchone()["n"])

    def counts(self, tenant: str | None = None) -> dict[str, int]:
        key = self._tenant(tenant)
        now = time.time()
        with self._cache_lock:
            cached = self._counts_cache.get(key)
            if cached and now - cached[0] < self._cache_ttl:
                return dict(cached[1])
        with self._cur(tenant) as cur:
            result = {}
            if self._rollup_available():
                cur.execute(
                    "SELECT event_type, sum(hits) AS n FROM dashboard_daily "
                    "GROUP BY event_type")
                result = {r["event_type"]: int(r["n"]) for r in cur.fetchall()}
            if not result:
                cur.execute(
                    "SELECT event_type, count(*) AS n FROM events "
                    "GROUP BY event_type")
                result = {r["event_type"]: int(r["n"]) for r in cur.fetchall()}
        with self._cache_lock:
            self._counts_cache[key] = (now, dict(result))
        return result

    def count_events_before(self, before: str) -> int:
        with self._cur() as cur:
            cur.execute("SELECT count(*) AS n FROM events WHERE ts < %s",
                        (_dt(before),))
            return int(cur.fetchone()["n"])

    def delete_events_before(self, before: str) -> int:
        cutoff = _dt(before)
        with self._cur() as cur:
            cur.execute("DELETE FROM events WHERE ts < %s", (cutoff,))
            deleted = int(cur.rowcount)
            if self._alert_index_available():
                cur.execute("DELETE FROM alert_index WHERE ts < %s", (cutoff,))
            return deleted

    def redact_metadata(self, days: int, *, dry_run: bool = True,
                        batch: int = 500, actor: str = "system",
                        tenant: str | None = None) -> dict:
        """Age out the clear metadata projection; the payload stays sealed.

        Only ``payload_meta`` can be rewritten without decrypting events. The
        encrypted payload still holds the original values for anyone with the
        tenant key, so this is a reduced-exposure measure, not full erasure.
        """
        from .privacy import redact_event_payload
        days = max(1, int(days))
        batch = max(1, min(int(batch), 5000))
        tenant_id = self._tenant(tenant)
        cutoff = datetime.datetime.now(
            datetime.timezone.utc) - datetime.timedelta(days=days)
        stats: dict = {"cutoff": cutoff.isoformat(), "dry_run": bool(dry_run),
                       "tenant": tenant_id, "scanned": 0, "changed_events": 0,
                       "fields": {}, "batches": 0}
        last_id = 0
        while True:
            with self._cur(tenant) as cur:
                cur.execute(
                    "SELECT id, ts, payload_meta FROM events "
                    "WHERE tenant_id=%s AND ts < %s AND id > %s "
                    "ORDER BY id LIMIT %s",
                    (tenant_id, cutoff, last_id, batch))
                rows = [dict(r) for r in cur.fetchall()]
            if not rows:
                break
            updates = []
            for row in rows:
                last_id = row["id"]
                stats["scanned"] += 1
                meta = row.get("payload_meta") or {}
                clean, fields = redact_event_payload(meta)
                if not fields:
                    continue
                stats["changed_events"] += 1
                for key, count in fields.items():
                    stats["fields"][key] = stats["fields"].get(key, 0) + count
                updates.append((json.dumps(clean, sort_keys=True),
                                tenant_id, row["id"], row["ts"]))
            stats["batches"] += 1
            if updates and not dry_run:
                with self._cur(tenant) as cur:
                    cur.executemany(
                        "UPDATE events SET payload_meta=%s::jsonb "
                        "WHERE tenant_id=%s AND id=%s AND ts=%s", updates)
                self.audit(actor, "privacy_redact",
                           target=f"tenant-{tenant_id}-through-id-{last_id}",
                           detail={"changed": len(updates), "tenant": tenant_id},
                           tenant=tenant_id)
        return stats

    def prune(self) -> int:
        cutoff = (datetime.datetime.now(datetime.timezone.utc)
                  - datetime.timedelta(days=self.retention_days))
        # Resolve availability before checking out a connection: the probe
        # itself needs one, and nesting checkouts can exhaust the pool.
        has_alert_index = self._alert_index_available()
        with self._cur() as cur:
            cur.execute("SELECT id FROM tenants ORDER BY id")
            tenants = [str(row["id"]) for row in cur.fetchall()]
        deleted = 0
        # Under RLS a tenant-less DELETE only reaches the default tenant, so
        # retention must run once per tenant or other tenants grow forever.
        for tenant in tenants or [self.default_tenant]:
            with self._cur(tenant) as cur:
                cur.execute("DELETE FROM events WHERE ts < %s", (cutoff,))
                deleted += int(cur.rowcount)
                if has_alert_index:
                    cur.execute("DELETE FROM alert_index WHERE ts < %s", (cutoff,))
                cur.execute("DELETE FROM dashboard_daily WHERE day < %s",
                            (cutoff.date(),))
                cur.execute("DELETE FROM dashboard_entities WHERE day < %s",
                            (cutoff.date(),))
        return deleted

    def backup(self, dest: str | Path) -> Path:
        target = Path(dest)
        target.parent.mkdir(parents=True, exist_ok=True)
        # Dump to a private temp file and replace the target only on success:
        # a failed dump must never destroy the previous good backup.
        tmp = target.with_name(target.name + ".tmp")
        # pg_dump creates its output with the process umask; pre-create it
        # owner-only so event data is never briefly group/world readable.
        tmp.touch(mode=0o600, exist_ok=True)
        tmp.chmod(0o600)
        env, database = pg_connection_env(self.backup_dsn)
        dump_bin = str(os.environ.get("OCULI_PG_DUMP") or "pg_dump")
        result = subprocess.run(
            [dump_bin, "--format=custom", "--no-owner", "--no-acl",
             "--file", str(tmp), database],
            capture_output=True, env=env)
        if result.returncode != 0:
            tmp.unlink(missing_ok=True)
            detail = result.stderr.decode("utf-8", "replace")[-500:].strip()
            raise RuntimeError(f"pg_dump failed: {detail or 'unknown error'}")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, target)
        return target

    @staticmethod
    def verify_backup(path: str | Path) -> None:
        p = Path(path)
        if not p.is_file() or p.stat().st_size == 0:
            raise ValueError(f"backup not found or empty: {p}")
        result = subprocess.run([find_pg_restore(), "--list", str(p)],
                                capture_output=True)
        if result.returncode != 0:
            raise ValueError("backup is not a valid PostgreSQL archive")

    # ---- search -----------------------------------------------------------
    _ROLLUP_KIND = {
        "data.src_ip": "src_ip",
        "data.dest_ip": "dst_ip",
        "data.geoip.src_ip.iso": "country",
        "data.geoip.dest_ip.iso": "country_dst",
        "host": "host",
    }

    def _rollup_available(self) -> bool:
        if getattr(self, "_rollup_checked", False):
            return bool(getattr(self, "_rollup_ok", False))
        try:
            with self._cur() as cur:
                cur.execute(
                    "SELECT to_regclass('dashboard_entities') AS e, "
                    "to_regclass('dashboard_daily') AS d")
                row = cur.fetchone()
                self._rollup_ok = bool(row["e"] and row["d"])
        except Exception:
            return False  # transient: probe again next time
        self._rollup_checked = True
        return bool(self._rollup_ok)

    def rollup_entities(self, full: bool = False, batch_size: int = 100000) -> dict:
        """Build/update the dashboard entity rollup from event metadata.

        The rollup stores one row per (tenant, day, kind, value, hits).  It is
        derived from non-secret payload_meta columns and never decrypts events.
        """
        if not self._rollup_available():
            raise RuntimeError(
                "dashboard_entities is missing; apply the PostgreSQL dashboard "
                "rollup migration first")
        last = 0
        if not full:
            try:
                last = int(self._meta_get("dashboard.entities_last_id") or 0)
            except (TypeError, ValueError):
                last = 0
        statements = [
            ("src_ip", "payload_meta->>'src_ip'"),
            ("dst_ip", "payload_meta->>'dst_ip'"),
            ("country", "COALESCE(payload_meta->>'geoip_src_iso', "
                        "payload_meta->>'country')"),
            ("country_dst", "COALESCE(payload_meta->>'geoip_dst_iso', "
                            "payload_meta->>'country_dst')"),
            ("host", "host"),
        ]
        with self._cur() as cur:
            cur.execute("SET LOCAL statement_timeout = 0")
            if full:
                cur.execute("DELETE FROM dashboard_entities")
                cur.execute("DELETE FROM dashboard_daily")
            # Bounded watermark, taken before aggregating: rows that arrive
            # during the run stay for the next one. It is stored in the same
            # transaction as the inserts, so a crash cannot double-count.
            cur.execute("SELECT COALESCE(max(id),0) AS n FROM events")
            ceiling = int(cur.fetchone()["n"])
            if ceiling <= last:
                return {"watermark": last, "rows": 0, "full": bool(full)}
            total = 0
            for kind, expr in statements:
                cur.execute(
                    "INSERT INTO dashboard_entities"
                    "(tenant_id,day,kind,value,hits) "
                    "SELECT tenant_id, ts::date, %s, " + expr + ", count(*) "
                    "FROM events WHERE id > %s AND id <= %s AND " + expr + " IS NOT NULL "
                    "GROUP BY tenant_id, ts::date, " + expr + " "
                    "ON CONFLICT (tenant_id,day,kind,value) DO UPDATE "
                    "SET hits = dashboard_entities.hits + EXCLUDED.hits",
                    (kind, last, ceiling))
                total += max(0, int(cur.rowcount))
            cur.execute(
                "INSERT INTO dashboard_daily"
                "(tenant_id,day,event_type,source,host,hits,last_ts) "
                "SELECT tenant_id, ts::date, event_type, source, host, count(*), max(ts) "
                "FROM events WHERE id > %s AND id <= %s "
                "GROUP BY tenant_id, ts::date, event_type, source, host "
                "ON CONFLICT (tenant_id,day,event_type,source,host) DO UPDATE "
                "SET hits = dashboard_daily.hits + EXCLUDED.hits, "
                "last_ts = GREATEST(dashboard_daily.last_ts, EXCLUDED.last_ts)",
                (last, ceiling))
            total += max(0, int(cur.rowcount))
            cur.execute(
                "INSERT INTO meta(tenant_id,key,value) VALUES (%s,%s,%s::jsonb) "
                "ON CONFLICT (tenant_id,key) DO UPDATE SET value=EXCLUDED.value",
                (self.default_tenant, "dashboard.entities_last_id", _dump(ceiling)))
        return {"watermark": ceiling, "rows": total, "full": bool(full)}

    def backfill_geoip(self, lookup, *, batch_size: int = 2000,
                       since=None, tenant: str | None = None,
                       progress=None) -> dict:
        """Add offline GeoIP country dimensions to existing event metadata.

        ``lookup`` receives a public IP address and returns a mapping with
        ``iso`` and ``country`` (or None). Only the clear ``payload_meta``
        column is read and rewritten, so encrypted payloads never need to be
        decrypted. The operation is resumable: it advances by event id and
        skips rows that already have a GeoIP dimension.
        """
        batch_size = max(100, min(int(batch_size), 20000))
        last_id = 0
        scanned = updated = matched = 0
        while True:
            with self._cur(tenant) as cur:
                cur.execute("SET LOCAL statement_timeout = 0")
                sql = (
                    "SELECT id, ts, payload_meta->>'src_ip' AS src_ip, "
                    "payload_meta->>'dst_ip' AS dst_ip "
                    "FROM events WHERE id > %s "
                    "AND (payload_meta ? 'src_ip' OR payload_meta ? 'dst_ip') "
                    "AND NOT (payload_meta ? 'geoip_src_iso' "
                    "OR payload_meta ? 'geoip_dst_iso') "
                )
                params: list[Any] = [last_id]
                if since:
                    sql += "AND ts >= %s "
                    params.append(_dt(since))
                sql += "ORDER BY id LIMIT %s"
                params.append(batch_size)
                cur.execute(sql, params)
                rows = cur.fetchall()
            if not rows:
                break
            patches = []
            for row in rows:
                patch: dict[str, str] = {}
                seen: dict[str, dict | None] = {}
                for side in ("src", "dst"):
                    ip = row.get(f"{side}_ip")
                    if not ip:
                        continue
                    try:
                        if not ipaddress.ip_address(str(ip)).is_global:
                            continue
                    except ValueError:
                        continue
                    if ip not in seen:
                        try:
                            seen[ip] = lookup(str(ip))
                        except Exception:
                            seen[ip] = None
                    info = seen[ip]
                    if not info:
                        continue
                    if info.get("iso"):
                        patch[f"geoip_{side}_iso"] = str(info["iso"])[:8]
                    if info.get("country"):
                        patch[f"geoip_{side}_country"] = str(
                            info["country"])[:128]
                if patch:
                    patches.append((int(row["id"]), row["ts"],
                                    json.dumps(patch, sort_keys=True)))
            if patches:
                with self._cur(tenant) as cur:
                    cur.execute("SET LOCAL statement_timeout = 0")
                    values = ",".join(
                        ["(%s,%s::timestamptz,%s::jsonb)"] * len(patches))
                    flat: list[Any] = []
                    for event_id, ts, patch in patches:
                        flat.extend([event_id, ts, patch])
                    cur.execute(
                        "UPDATE events AS e "
                        "SET payload_meta = e.payload_meta || v.patch "
                        "FROM (VALUES " + values + ") AS v(id,ts,patch) "
                        "WHERE e.id = v.id AND e.ts = v.ts", flat)
                    updated += max(0, int(cur.rowcount))
                    matched += len(patches)
            scanned += len(rows)
            last_id = int(rows[-1]["id"])
            if progress:
                progress({"scanned": scanned, "matched": matched,
                          "updated": updated, "last_id": last_id})
        return {"scanned": scanned, "matched": matched, "updated": updated,
                "last_id": last_id}

    @staticmethod
    def _field_sql(field: str) -> str:
        if field in ("event_type", "source", "host", "event_id"):
            return field
        if field in ("timestamp", "ts"):
            return "ts"
        meta = _FIELD_META.get(field)
        if not meta:
            tail = field.rsplit(".", 1)[-1].lower()
            if not re.fullmatch(r"[a-z0-9_]{1,64}", tail):
                raise ValueError(f"invalid field: {field!r}")
            meta = tail
        if not re.fullmatch(r"[a-z0-9_]{1,64}", meta):
            raise ValueError(f"invalid field: {field!r}")
        return f"payload_meta->>'{meta}'"

    def search(self, *, q=None, event_type=None, event_types=None,
               source=None, host=None, since=None, until=None, size=50,
               offset=0, sort="ts", order="desc", aggs=None, interval=60,
               filters=None, ack_status=None, assignee=None,
               unassigned=False, tenant=None, search_after=None, count=True):
        size = max(0, min(int(size), 1000))
        offset = max(0, min(int(offset), 10_000_000))
        interval = max(1, min(int(interval), 86_400))
        clauses, params = [], []
        if ack_status:
            status = str(ack_status).strip().lower()
            if status not in {"open", "ack", "closed"}:
                raise ValueError("ack_status must be open, ack or closed")
            tid = self._tenant(tenant)
            if status == "open":
                clauses.append(
                    "id NOT IN (SELECT eid FROM alert_state "
                    "WHERE tenant_id=%s AND status IN ('ack','closed'))")
                params.append(tid)
            else:
                clauses.append(
                    "id IN (SELECT eid FROM alert_state "
                    "WHERE tenant_id=%s AND status=%s)")
                params.extend([tid, status])
        if assignee:
            tid = self._tenant(tenant)
            clauses.append(
                "id IN (SELECT eid FROM alert_state "
                "WHERE tenant_id=%s AND assignee=%s)")
            params.extend([tid, str(assignee)])
        if unassigned:
            tid = self._tenant(tenant)
            clauses.append(
                "id NOT IN (SELECT eid FROM alert_state WHERE tenant_id=%s "
                "AND assignee IS NOT NULL AND assignee != '')")
            params.append(tid)
        if event_types:
            clauses.append("event_type = ANY(%s)")
            params.append(list(event_types))
        elif event_type:
            clauses.append("event_type=%s"); params.append(event_type)
        if source:
            clauses.append("source=%s"); params.append(source)
        if host:
            clauses.append("host=%s"); params.append(host)
        if since:
            clauses.append("ts>=%s"); params.append(_dt(since))
        if until:
            clauses.append("ts<=%s"); params.append(_dt(until))
        # Free-text uses the security-definer function because RLS makes
        # PostgreSQL refuse GIN/trigram index scans. The function enforces the
        # tenant from current_setting and returns at most 10,001 candidates.
        prefix = ""
        base_params: list = []
        if q:
            prefix = ("WITH events AS (SELECT * FROM oculi_search(%s, 10001)) ")
            base_params = ["%" + str(q).lower() + "%"]
        for f in (filters or []):
            if not isinstance(f, dict):
                continue
            field = str(f.get("field") or "")
            try:
                expr = self._field_sql(field)
            except ValueError:
                continue
            op = str(f.get("op") or "contains").lower()
            val = f.get("value")
            if field == "data.device.stable" and isinstance(val, bool):
                expr = f"({expr})::boolean"
            if op == "exists":
                clauses.append(f"{expr} IS NOT NULL" if f.get("value", True)
                               else f"{expr} IS NULL")
            elif op in ("eq", "equals", "="):
                clauses.append(f"{expr} = %s"); params.append(val)
            elif op in ("in", "any"):
                vals = val if isinstance(val, (list, tuple)) else [val]
                if vals:
                    clauses.append(f"{expr} = ANY(%s)")
                    params.append(list(vals))
                else:
                    clauses.append("false")
            elif op in ("ne", "!=", "not"):
                clauses.append(f"({expr} IS NULL OR {expr} != %s)")
                params.append(val)
            elif op in ("contains", "like"):
                clauses.append(f"LOWER(CAST({expr} AS TEXT)) LIKE %s")
                params.append("%" + str(val).lower() + "%")
            elif op in ("startswith", "prefix"):
                clauses.append(f"LOWER(CAST({expr} AS TEXT)) LIKE %s")
                params.append(str(val).lower() + "%")
            elif op in ("endswith", "suffix"):
                clauses.append(f"LOWER(CAST({expr} AS TEXT)) LIKE %s")
                params.append("%" + str(val).lower())
            elif op in ("gt", ">", "gte", ">=", "lt", "<", "lte", "<="):
                try:
                    num = float(val)
                except (TypeError, ValueError):
                    continue
                sqlop = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}.get(op, op)
                clauses.append(f"CAST({expr} AS DOUBLE PRECISION) {sqlop} %s")
                params.append(num)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        def run(cur, sql, values):
            cur.execute(prefix + sql, [*base_params, *values])
        order_sql = "ASC" if str(order).lower() == "asc" else "DESC"
        if str(sort) == "severity":
            # The alert projection carries severity; eid is the events id.
            order_by = ("COALESCE((SELECT severity FROM alert_index i "
                        "WHERE i.eid = events.id), 6) ASC, ts DESC")
        else:
            sort_col = sort if sort in ("ts", "event_type", "source", "host") else "ts"
            order_by = f"{sort_col} {order_sql}"
        # The daily rollup is exact at day granularity.  Use it for wide
        # dashboard ranges; keep raw scans for narrow queries where the ts
        # index still gives exact sub-day results.
        old_enough = (not since or str(since)[:10] <= time.strftime(
            "%Y-%m-%d", time.gmtime(time.time() - 2 * 86400)))
        use_daily = bool(not q and not filters and old_enough
                         and self._rollup_available())
        daily_clauses, daily_params = [], []
        if event_types:
            daily_clauses.append("event_type = ANY(%s)")
            daily_params.append(list(event_types))
        elif event_type:
            daily_clauses.append("event_type=%s"); daily_params.append(event_type)
        if source:
            daily_clauses.append("source=%s"); daily_params.append(source)
        if host:
            daily_clauses.append("host=%s"); daily_params.append(host)
        if since:
            daily_clauses.append("day >= %s::date")
            daily_params.append(str(since)[:10])
        if until:
            daily_clauses.append("day <= %s::date")
            daily_params.append(str(until)[:10])
        daily_where = (" WHERE " + " AND ".join(daily_clauses)) \
            if daily_clauses else ""
        out_aggs = {}
        count_capped = False
        with self._cur(tenant) as cur:
            total = None
            if count:
                if use_daily:
                    run(cur, 
                        "SELECT COALESCE(sum(hits),0) AS n FROM dashboard_daily"
                        + daily_where, daily_params)
                    total = int(cur.fetchone()["n"])
                    if total == 0:
                        total = None
                if total is None:
                    # Recent dashboard windows stay exact; wide ranges stop at
                    # 10,001 so a multi-million-row count cannot stall the page.
                    recent = False
                    if since:
                        try:
                            recent = _dt(since) >= (
                                datetime.datetime.now(datetime.timezone.utc)
                                - datetime.timedelta(hours=48))
                        except (TypeError, ValueError):
                            recent = False
                    if recent:
                        run(cur, f"SELECT count(*) AS n FROM events{where}",
                            params)
                        total = int(cur.fetchone()["n"])
                    else:
                        run(cur,
                            "SELECT count(*) AS n FROM ("
                            f"SELECT 1 FROM events{where} LIMIT 10001"
                            ") AS capped", params)
                        total = int(cur.fetchone()["n"])
                        count_capped = True
            run(cur, 
                f"SELECT id, tenant_id, payload_enc FROM events{where} "
                f"ORDER BY {order_by} LIMIT %s OFFSET %s",
                [*params, size, offset])
            rows = cur.fetchall()
            hits = []
            for row in rows:
                ev = self._decode(row["payload_enc"], row["tenant_id"])
                if ev is None:
                    continue
                ev["_eid"] = int(row["id"])
                hits.append(ev)
            for a in (aggs or []):
                name, typ = a.get("name"), a.get("type")
                # One slow or invalid aggregation must not poison the
                # transaction. Without a savepoint, the first timeout makes
                # every later aggregation fail with "transaction is aborted",
                # which silently hides panels such as the world map.
                cur.execute("SAVEPOINT agg")
                try:
                    if typ == "date_histogram":
                        if use_daily:
                            split = a.get("split")
                            if split:
                                run(cur,
                                    "SELECT (extract(epoch FROM day))::bigint AS b, "
                                    "event_type AS k, sum(hits) AS n "
                                    "FROM dashboard_daily" + daily_where +
                                    " GROUP BY day,event_type ORDER BY b",
                                    daily_params)
                                mapped = {}
                                for r in cur.fetchall():
                                    e = mapped.setdefault(int(r["b"]), {
                                        "key": int(r["b"]), "count": 0,
                                        "series": {}})
                                    e["count"] += int(r["n"])
                                    e["series"][str(r["k"]) if r["k"] is not None
                                                else "—"] = int(r["n"])
                                buckets = [
                                    {"key": datetime.datetime.fromtimestamp(
                                        b, datetime.timezone.utc).strftime(
                                            "%Y-%m-%dT%H:%M:%SZ"),
                                     "count": e["count"], "series": e["series"]}
                                    for b, e in sorted(mapped.items())]
                            else:
                                run(cur,
                                    "SELECT (extract(epoch FROM day))::bigint AS b, "
                                    "sum(hits) AS n FROM dashboard_daily" +
                                    daily_where + " GROUP BY day ORDER BY b",
                                    daily_params)
                                buckets = [
                                    {"key": datetime.datetime.fromtimestamp(
                                        int(r["b"]), datetime.timezone.utc).strftime(
                                            "%Y-%m-%dT%H:%M:%SZ"),
                                     "count": int(r["n"])}
                                    for r in cur.fetchall()]
                            if buckets:
                                out_aggs[name] = {"buckets": buckets,
                                                  "rollup": True}
                                continue
                        iv = max(1, int(a.get("interval", interval) or interval))
                        split = a.get("split")
                        if split:
                            expr = self._field_sql(split)
                            run(cur,
                                f"SELECT (floor(extract(epoch FROM ts)/%s)*%s)"
                                f"::bigint AS b, {expr} AS k, count(*) AS n "
                                f"FROM events{where} GROUP BY b,k ORDER BY b",
                                [iv, iv, *params])
                            mapped = {}
                            for r in cur.fetchall():
                                e = mapped.setdefault(int(r["b"]), {
                                    "key": int(r["b"]), "count": 0,
                                    "series": {}})
                                e["count"] += int(r["n"])
                                e["series"][str(r["k"]) if r["k"] is not None
                                            else "—"] = int(r["n"])
                            out_aggs[name] = {"buckets": [
                                {"key": datetime.datetime.fromtimestamp(
                                    b, datetime.timezone.utc).strftime(
                                        "%Y-%m-%dT%H:%M:%SZ"),
                                 "count": e["count"], "series": e["series"]}
                                for b, e in sorted(mapped.items())]}
                        else:
                            run(cur,
                                f"SELECT (floor(extract(epoch FROM ts)/%s)*%s)"
                                f"::bigint AS b, count(*) AS n FROM events{where} "
                                "GROUP BY b ORDER BY b", [iv, iv, *params])
                            out_aggs[name] = {"buckets": [
                                {"key": datetime.datetime.fromtimestamp(
                                    int(r["b"]), datetime.timezone.utc).strftime(
                                        "%Y-%m-%dT%H:%M:%SZ"),
                                 "count": int(r["n"])}
                                for r in cur.fetchall()]}
                    elif typ in ("sample_terms", "sample_cardinality"):
                        field = str(a.get("field") or "")
                        expr = self._field_sql(field)
                        sample = max(100, min(int(a.get("sample", 30000)), 200000))
                        sub = (f"SELECT {expr} AS k FROM events{where} "
                               "ORDER BY ts DESC LIMIT %s")
                        if typ == "sample_terms":
                            lim = max(1, min(int(a.get("size", 10)), 1000))
                            run(cur,
                                f"SELECT k, count(*) AS n FROM ({sub}) s "
                                "WHERE k IS NOT NULL GROUP BY k "
                                "ORDER BY n DESC LIMIT %s",
                                [*params, sample, lim])
                            out_aggs[name] = {
                                "buckets": [
                                    {"key": r["k"], "count": int(r["n"])}
                                    for r in cur.fetchall()],
                                "sampled": sample}
                        else:
                            run(cur,
                                f"SELECT count(DISTINCT k) AS n FROM ({sub}) s "
                                "WHERE k IS NOT NULL", [*params, sample])
                            out_aggs[name] = {
                                "value": int(cur.fetchone()["n"]),
                                "sampled": sample}
                    elif typ in ("terms", "cardinality"):
                        field = str(a.get("field") or "")
                        if use_daily and field in (
                                "event_type", "source", "host"):
                            if typ == "cardinality":
                                run(cur,
                                    f"SELECT count(DISTINCT {field}) AS n "
                                    "FROM dashboard_daily" + daily_where,
                                    daily_params)
                                out_aggs[name] = {
                                    "value": int(cur.fetchone()["n"]),
                                    "rollup": True}
                                continue
                            lim = max(1, min(int(a.get("size", 10)), 1000))
                            run(cur,
                                f"SELECT {field} AS k, sum(hits) AS n "
                                "FROM dashboard_daily" + daily_where +
                                f" GROUP BY {field} HAVING {field} IS NOT NULL "
                                "ORDER BY n DESC LIMIT %s",
                                [*daily_params, lim])
                            buckets = [
                                {"key": r["k"], "count": int(r["n"])}
                                for r in cur.fetchall()]
                            if buckets:
                                out_aggs[name] = {"buckets": buckets,
                                                  "rollup": True}
                                continue
                        kind = self._ROLLUP_KIND.get(field)
                        rollup_ok = bool(kind) and not q and not filters \
                            and (not since or str(since)[:10] <=
                                 time.strftime("%Y-%m-%d", time.gmtime(
                                     time.time() - 86400)))
                        if rollup_ok and self._rollup_available():
                            day_sql, day_params = [], []
                            if since:
                                day_sql.append("day >= %s::date")
                                day_params.append(str(since)[:10])
                            if until:
                                day_sql.append("day <= %s::date")
                                day_params.append(str(until)[:10])
                            if event_type or event_types:
                                # The entity rollup is intentionally not
                                # event-type scoped; fall back for typed views.
                                rollup_ok = False
                            if rollup_ok:
                                where_day = (" AND " + " AND ".join(day_sql)) \
                                    if day_sql else ""
                                if typ == "cardinality":
                                    run(cur,
                                        "SELECT count(DISTINCT value) AS n "
                                        "FROM dashboard_entities WHERE kind=%s"
                                        + where_day, [kind, *day_params])
                                    value = int(cur.fetchone()["n"])
                                    if value > 0:
                                        out_aggs[name] = {
                                            "value": value, "rollup": True}
                                        continue
                                else:
                                    lim = max(1, min(int(a.get("size", 10)), 1000))
                                    run(cur,
                                        "SELECT value AS k, sum(hits) AS n "
                                        "FROM dashboard_entities WHERE kind=%s"
                                        + where_day +
                                        " GROUP BY value ORDER BY n DESC LIMIT %s",
                                        [kind, *day_params, lim])
                                    buckets = [
                                        {"key": r["k"], "count": int(r["n"])}
                                        for r in cur.fetchall()]
                                    if buckets:
                                        out_aggs[name] = {
                                            "buckets": buckets, "rollup": True}
                                        continue
                        expr = self._field_sql(field)
                        lim = max(1, min(int(a.get("size", 10)), 1000))
                        if typ == "terms":
                            extra_where = (where + " AND " if where else " WHERE ")
                            run(cur,
                                f"SELECT {expr} AS k, count(*) AS n FROM events"
                                f"{extra_where}{expr} IS NOT NULL "
                                "GROUP BY k ORDER BY n DESC LIMIT %s",
                                [*params, lim])
                            out_aggs[name] = {"buckets": [
                                {"key": r["k"], "count": int(r["n"])}
                                for r in cur.fetchall()]}
                        else:
                            run(cur,
                                f"SELECT count(DISTINCT {expr}) AS n FROM events{where}",
                                params)
                            out_aggs[name] = {"value": int(cur.fetchone()["n"])}
                except Exception as exc:  # noqa: BLE001
                    cur.execute("ROLLBACK TO SAVEPOINT agg")
                    cur.execute("RELEASE SAVEPOINT agg")
                    out_aggs[name] = {"error": str(exc)}
                else:
                    cur.execute("RELEASE SAVEPOINT agg")
            eids = [h["_eid"] for h in hits if h.get("event_type") == "alert"]
            if eids:
                run(cur, 
                    "SELECT eid, status, assignee, note, reason FROM alert_state "
                    "WHERE eid = ANY(%s)", (eids,))
                states = {int(r["eid"]): r for r in cur.fetchall()}
                links: dict[str, list[dict]] = {}
                cur.execute("SAVEPOINT case_links")
                try:
                    cur.execute(
                        "SELECT ca.alert_id, ca.role, c.id AS case_id, "
                        "c.title, c.status, c.severity FROM case_alerts ca "
                        "JOIN cases c ON c.id=ca.case_id "
                        "AND c.tenant_id=ca.tenant_id "
                        "WHERE ca.alert_id = ANY(%s)",
                        ([str(eid) for eid in eids],))
                    for row in cur.fetchall():
                        links.setdefault(str(row["alert_id"]), []).append({
                            "id": row["case_id"],
                            "title": row["title"],
                            "status": row["status"],
                            "severity": row["severity"],
                            "role": row["role"],
                        })
                except Exception:
                    # A legacy schema without case tables must not break
                    # alert search. Roll back only this projection.
                    cur.execute("ROLLBACK TO SAVEPOINT case_links")
                    links = {}
                finally:
                    cur.execute("RELEASE SAVEPOINT case_links")
                for h in hits:
                    if h.get("event_type") != "alert":
                        continue
                    st = states.get(h["_eid"])
                    h["ack_status"] = st["status"] if st else "open"
                    h["ack_assignee"] = st["assignee"] if st else None
                    h["ack_note"] = st["note"] if st else None
                    h["ack_reason"] = st["reason"] if st else None
                    h["case_links"] = links.get(str(h["_eid"]), [])
        return {"total": total,
                "total_capped": count_capped and total > 10000,
                "hits": hits, "aggregations": out_aggs}

    def close(self) -> None:
        with self._connections_lock:
            connections = list(self._connections)
            self._connections.clear()
            self._pool_count = 0
        while True:
            try:
                connections.append(self._pool.get_nowait())
            except Empty:
                break
        seen = set()
        for conn in connections:
            if id(conn) in seen:
                continue
            seen.add(id(conn))
            try:
                conn.close()
            except Exception:
                pass

    # ---- health / audit / rejects / meta -----------------------------------
    def source_health(self, limit: int = 200, stale_after: int = 900,
                      tenant: str | None = None,
                      lookback_seconds: int | None = None) -> list[dict]:
        key = (self._tenant(tenant), max(1, min(int(limit), 1000)))
        now_ts = time.time()
        with self._cache_lock:
            cached = self._health_cache.get(key)
            if cached and now_ts - cached[0] < self._cache_ttl:
                return [dict(row) for row in cached[1]]
        with self._cur(tenant) as cur:
            if self._rollup_available():
                # The daily rollup has no sensor_id column.  Pull the latest
                # raw sensor_id for each source/host via the existing
                # (source, host, ts) index, while keeping counts from the
                # rollup.  A NULL sensor_id here was making a live Wi-Fi
                # sensor look anonymous in the health panel.
                rollup_window, rollup_params = "", []
                if lookback_seconds:
                    rollup_window = (
                        " WHERE day >= COALESCE((SELECT max(day) FROM dashboard_daily),"
                        " 'epoch'::date) - make_interval(secs => %s)")
                    rollup_params.append(int(lookback_seconds))
                cur.execute(
                    "SELECT d.source, d.host, "
                    "COALESCE(e.sensor_id,'') AS sensor_id, "
                    "d.n, d.last "
                    "FROM ("
                    "  SELECT source, host, sum(hits) AS n, "
                    "         COALESCE(max(last_ts), max(day)::timestamptz) AS last "
                    "  FROM dashboard_daily" + rollup_window + " GROUP BY source,host "
                    "  ORDER BY last DESC LIMIT %s"
                    ") d "
                    "LEFT JOIN LATERAL ("
                    "  SELECT e.payload_meta->>'sensor_id' AS sensor_id "
                    "  FROM events e "
                    "  WHERE e.source=d.source AND e.host=d.host "
                    "  ORDER BY e.ts DESC LIMIT 1"
                    ") e ON true "
                    "ORDER BY d.last DESC",
                    (*rollup_params, max(1, min(int(limit), 1000))))
            else:
                raw_window, raw_params = "", []
                if lookback_seconds:
                    raw_window = (
                        " WHERE ts >= COALESCE((SELECT max(ts) FROM events),"
                        " '-infinity') - make_interval(secs => %s)")
                    raw_params.append(int(lookback_seconds))
                cur.execute(
                    "SELECT source, host, "
                    "COALESCE(payload_meta->>'sensor_id','') AS sensor_id, "
                    "count(*) AS n, max(ts) AS last "
                    "FROM events" + raw_window + " GROUP BY source,host,sensor_id "
                    "ORDER BY last DESC LIMIT %s",
                    (*raw_params, max(1, min(int(limit), 1000))))
            rows = cur.fetchall()
        now = datetime.datetime.now(datetime.timezone.utc)
        out = []
        for r in rows:
            last = r["last"]
            age = int((now - last.astimezone(datetime.timezone.utc)).total_seconds())
            threshold = max(int(stale_after),
                            _SOURCE_STALE_AFTER.get(r["source"], 0))
            # A source that has not reported for a week is historical, not a
            # sensor that just missed its heartbeat. Keep both facts distinct
            # so dashboards do not scream "stale" at old test/retired labels.
            inactive = age > max(7 * 86400, threshold * 4)
            out.append({"source": r["source"], "host": r["host"],
                        "sensor_id": r["sensor_id"] or None,
                        "count": int(r["n"]), "last": _iso(last),
                        "age_seconds": age, "inactive": inactive,
                        "stale": (not inactive) and age > threshold})
        with self._cache_lock:
            self._health_cache[key] = (now_ts, [dict(row) for row in out])
        return out

    # Serialize chain writers across connections/processes.
    _AUDIT_CHAIN_LOCK = 0x0C3111A0

    def audit(self, actor: str, action: str, target: str | None = None,
              detail=None, tenant: str | None = None) -> None:
        tenant_id = self._tenant(tenant)
        actor_s = str(actor)[:200]
        action_s = str(action)[:100]
        target_s = str(target)[:500] if target else None
        if isinstance(detail, (dict, list)):
            detail_obj = detail
        elif detail is None:
            detail_obj = {}
        else:
            detail_obj = str(detail)
        detail_s = json.dumps(detail_obj, sort_keys=True)
        ts = datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant_id)
            cur.execute("SELECT pg_advisory_xact_lock(%s)",
                        (self._AUDIT_CHAIN_LOCK,))
            cur.execute(
                "SELECT entry_hash FROM audit_log WHERE tenant_id=%s "
                "ORDER BY id DESC LIMIT 1", (tenant_id,))
            last = cur.fetchone()
            prev_hash = (dict(last).get("entry_hash") if last else None) or GENESIS
            entry_hash = audit_hash(prev_hash, ts, actor_s, action_s,
                                    target_s, detail_s, tenant_id)
            cur.execute(
                "INSERT INTO audit_log(tenant_id,ts,actor,action,target,detail,"
                "prev_hash,entry_hash) VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s,%s)",
                (tenant_id, ts, actor_s, action_s, target_s, detail_s,
                 prev_hash, entry_hash))

    def verify_audit_chain(self, tenant: str | None = None,
                           limit: int = 10000) -> dict:
        """Check the hash chain of audit rows visible to this tenant."""
        limit = max(1, min(int(limit), 100000))
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,ts,actor,action,target,detail,tenant_id,"
                "prev_hash,entry_hash FROM audit_log ORDER BY id ASC LIMIT %s",
                (limit,))
            rows = [dict(r) for r in cur.fetchall()]
        # Per-tenant chains: RLS means a connection only sees its tenant.
        prev_by_tenant: dict[str, str] = {}
        hashed_tenants: set[str] = set()
        checked = 0
        for row in rows:
            if not row.get("entry_hash"):
                # A NULL-hash row after that tenant's chain started (e.g. a
                # migration that dropped hashes) is a gap, not a clean
                # pre-chain head.
                if row["tenant_id"] in hashed_tenants:
                    return {"ok": False, "checked": checked, "bad_id": row["id"],
                            "tenant": row["tenant_id"],
                            "reason": "unhashed row breaks the chain"}
                continue
            hashed_tenants.add(row["tenant_id"])
            tenant = row["tenant_id"]
            prev = prev_by_tenant.get(tenant)
            ts = _iso(row["ts"])
            if ts and "T" in ts:
                ts = ts.replace("T", " ")[:19]
            detail = row.get("detail")
            if detail is not None:
                detail = json.dumps(detail, sort_keys=True)
            expected = audit_hash(
                row.get("prev_hash") or "", ts, row["actor"], row["action"],
                row["target"], detail, tenant)
            if prev is not None and row.get("prev_hash") != prev:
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
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,ts,actor,action,target,detail,tenant_id AS tenant "
                "FROM audit_log ORDER BY id DESC LIMIT %s",
                (max(1, min(int(limit), 5000)),))
            out = []
            for r in cur.fetchall():
                d = dict(r)
                d["ts"] = _iso(d["ts"])
                out.append(d)
            return out

    def record_reject(self, rec: dict) -> None:
        tenant = str(rec.get("tenant") or self.default_tenant)[:64]
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO ingest_rejects"
                "(tenant_id,ts,event_type,source,host,error) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (tenant, _dt(rec.get("time")), rec.get("event_type"),
                 rec.get("source"), rec.get("host"), str(rec.get("error") or "")))

    def recent_rejects(self, limit: int = 100,
                       tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT ts,event_type,source,host,error FROM ingest_rejects "
                "ORDER BY id DESC LIMIT %s",
                (max(1, min(int(limit), 1000)),))
            return [{"time": _iso(r["ts"]), "event_type": r["event_type"],
                     "source": r["source"], "host": r["host"],
                     "error": r["error"]} for r in cur.fetchall()]

    def meta_get(self, key: str) -> str | None:
        return self._meta_get(key)

    def meta_set(self, key: str, value) -> None:
        self._meta_set(key, value)

    def _meta_get(self, key: str) -> str | None:
        with self._cur() as cur:
            cur.execute("SELECT value FROM meta WHERE key=%s", (key,))
            row = cur.fetchone()
        if not row:
            return None
        value = row["value"]
        return value if isinstance(value, str) else _dump(value)

    def _meta_set(self, key: str, value) -> None:
        with self._cur() as cur:
            self._ensure_tenant(cur, self.default_tenant)
            cur.execute(
                "INSERT INTO meta(tenant_id,key,value) VALUES (%s,%s,%s::jsonb) "
                "ON CONFLICT (tenant_id,key) DO UPDATE SET value=EXCLUDED.value",
                (self.default_tenant, key, _dump(value)))

    # ---- first-class cases -------------------------------------------------
    def _case_detail_pg(self, cur, case_id: str, tenant: str):
        cur.execute(
            "SELECT * FROM cases WHERE tenant_id=%s AND id=%s",
            (tenant, str(case_id)))
        row = cur.fetchone()
        if not row:
            return None
        item = dict(row)
        item["tenant"] = item.get("tenant_id")
        for key in ("created_at", "updated_at", "acknowledged_at",
                    "investigating_at", "resolved_at", "closed_at",
                    "sla_due_at"):
            item[key] = _iso(item.get(key))
        cur.execute(
            "SELECT alert_id, role, added_by, added_at FROM case_alerts "
            "WHERE tenant_id=%s AND case_id=%s ORDER BY added_at, alert_id",
            (tenant, str(case_id)))
        alerts = [dict(r) for r in cur.fetchall()]
        for alert in alerts:
            alert["added_at"] = _iso(alert.get("added_at"))
        cur.execute(
            "SELECT id, type, value, source, confidence, first_seen, "
            "last_seen, added_by, added_at FROM case_observables "
            "WHERE tenant_id=%s AND case_id=%s ORDER BY id",
            (tenant, str(case_id)))
        observables = [dict(r) for r in cur.fetchall()]
        for observable in observables:
            observable["first_seen"] = _iso(observable.get("first_seen"))
            observable["last_seen"] = _iso(observable.get("last_seen"))
            observable["added_at"] = _iso(observable.get("added_at"))
        cur.execute(
            "SELECT id, case_id, ts, actor, action, detail FROM case_activity "
            "WHERE tenant_id=%s AND case_id=%s ORDER BY id ASC LIMIT 500",
            (tenant, str(case_id)))
        activity = [dict(r) for r in cur.fetchall()]
        for entry in activity:
            entry["ts"] = _iso(entry.get("ts"))
            if isinstance(entry.get("detail"), str):
                try:
                    entry["detail"] = json.loads(entry["detail"])
                except ValueError:
                    entry["detail"] = {}
        item["alerts"] = alerts
        item["observables"] = observables
        item["activity"] = activity
        item["alert_count"] = len(alerts)
        item["observable_count"] = len(observables)
        return item

    def _insert_case_alerts_pg(self, cur, case_id: str, tenant: str,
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
            cur.execute(
                "INSERT INTO case_alerts "
                "(tenant_id, case_id, alert_id, role, added_by) "
                "VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (tenant, case_id, alert_id, role, str(actor)[:200]))

    def _insert_case_observables_pg(self, cur, case_id: str, tenant: str,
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
            cur.execute(
                "INSERT INTO case_observables "
                "(tenant_id, case_id, type, value, source, confidence, "
                "first_seen, last_seen, added_by) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT DO NOTHING",
                (tenant, case_id, kind, value,
                 str(item.get("source") or "")[:200] or None, confidence,
                 item.get("first_seen"), item.get("last_seen"),
                 str(actor)[:200]))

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
        category = (str(category).strip()[:80] or None
                    if category is not None else None)
        assignee = (str(assignee).strip()[:200] or None
                    if assignee is not None else None)
        summary = (str(summary).strip()[:10_000] or None
                   if summary is not None else None)
        if sla_due_at is not None:
            sla_due_at = str(sla_due_at).strip() or None
            if sla_due_at:
                try:
                    datetime.datetime.fromisoformat(
                        sla_due_at.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ValueError(
                        "sla_due_at must be an ISO date/datetime") from exc
        idempotency_key = (str(idempotency_key).strip()[:200]
                           if idempotency_key else None) or None
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            if idempotency_key:
                cur.execute(
                    "SELECT id FROM cases WHERE tenant_id=%s AND idempotency_key=%s",
                    (tenant, idempotency_key))
                existing = cur.fetchone()
                if existing:
                    return self._case_detail_pg(cur, existing["id"], tenant) or {}
            case_id = str(uuid.uuid4())
            cur.execute(
                """INSERT INTO cases
                     (tenant_id, id, title, summary, status, severity, category,
                      assignee, created_by, sla_due_at, idempotency_key)
                   VALUES (%s,%s,%s,%s,'open',%s,%s,%s,%s,%s,%s)""",
                (tenant, case_id, title, summary, severity, category,
                 assignee, str(actor)[:200], sla_due_at, idempotency_key))
            self._insert_case_alerts_pg(
                cur, case_id, tenant, alert_ids or [], actor)
            self._insert_case_observables_pg(
                cur, case_id, tenant, observables or [], actor)
            cur.execute(
                "INSERT INTO case_activity "
                "(tenant_id, case_id, actor, action, detail) "
                "VALUES (%s,%s,%s,%s,%s::jsonb)",
                (tenant, case_id, str(actor)[:200], "case.create",
                 _dump({"title": title, "severity": severity,
                        "category": category,
                        "alert_ids": len(alert_ids or []),
                        "observables": len(observables or [])})))
            return self._case_detail_pg(cur, case_id, tenant) or {}

    def get_case(self, case_id: str, *, tenant: str | None = None) -> dict | None:
        tenant = self._case_scope(tenant)
        with self._cur(tenant) as cur:
            return self._case_detail_pg(cur, case_id, tenant)

    def list_cases(self, *, tenant: str | None = None, status: str | None = None,
                   limit: int = 200) -> list[dict]:
        tenant = self._case_scope(tenant)
        limit = max(1, min(int(limit), 1000))
        where = ["tenant_id=%s"]
        params: list = [tenant]
        if status:
            if status not in self.CASE_STATUSES:
                raise ValueError("invalid case status")
            where.append("status=%s")
            params.append(status)
        sql = ("SELECT c.*, "
               "(SELECT COUNT(*) FROM case_alerts a "
               " WHERE a.tenant_id=c.tenant_id AND a.case_id=c.id) "
               "AS alert_count, "
               "(SELECT COUNT(*) FROM case_observables o "
               " WHERE o.tenant_id=c.tenant_id AND o.case_id=c.id) "
               "AS observable_count FROM cases c WHERE "
               + " AND ".join(where)
               + " ORDER BY c.updated_at DESC, c.id DESC LIMIT %s")
        with self._cur(tenant) as cur:
            cur.execute(sql, [*params, limit])
            rows = [dict(r) for r in cur.fetchall()]
        for item in rows:
            item["tenant"] = item.get("tenant_id")
            for key in ("created_at", "updated_at", "acknowledged_at",
                        "investigating_at", "resolved_at", "closed_at",
                        "sla_due_at"):
                item[key] = _iso(item.get(key))
        return rows

    def update_case(self, case_id: str, *, tenant: str | None = None,
                    status: str | None = None, assignee: str | None = None,
                    severity: str | None = None, category: str | None = None,
                    summary: str | None = None, title: str | None = None,
                    sla_due_at: str | None = None,
                    actor: str = "system") -> dict | None:
        tenant = self._case_scope(tenant)
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT * FROM cases WHERE tenant_id=%s AND id=%s FOR UPDATE",
                (tenant, str(case_id)))
            row = cur.fetchone()
            if not row:
                return None
            old = dict(row)
            cur_data = dict(old)
            if status is not None:
                status = str(status).strip().lower()
                if status not in self.CASE_STATUSES:
                    raise ValueError("invalid case status")
                cur_data["status"] = status
            if assignee is not None:
                cur_data["assignee"] = str(assignee).strip()[:200] or None
            if severity is not None:
                severity = str(severity).strip().upper() or None
                if severity and severity not in self.CASE_SEVERITIES:
                    raise ValueError(
                        "severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO")
                cur_data["severity"] = severity
            if category is not None:
                cur_data["category"] = str(category).strip()[:80] or None
            if summary is not None:
                cur_data["summary"] = str(summary).strip()[:10_000] or None
            if title is not None:
                title = str(title).strip()[:500]
                if not title:
                    raise ValueError("case title must not be empty")
                cur_data["title"] = title
            if sla_due_at is not None:
                sla_due_at = str(sla_due_at).strip() or None
                if sla_due_at:
                    try:
                        datetime.datetime.fromisoformat(
                            sla_due_at.replace("Z", "+00:00"))
                    except ValueError as exc:
                        raise ValueError(
                            "sla_due_at must be an ISO date/datetime") from exc
                cur_data["sla_due_at"] = sla_due_at
            now = datetime.datetime.now(datetime.timezone.utc)
            status_now = cur_data["status"]
            if status_now == "acknowledged" and not cur_data.get("acknowledged_at"):
                cur_data["acknowledged_at"] = now
            if status_now == "investigating":
                if not cur_data.get("acknowledged_at"):
                    cur_data["acknowledged_at"] = now
                if not cur_data.get("investigating_at"):
                    cur_data["investigating_at"] = now
            if status_now == "resolved" and not cur_data.get("resolved_at"):
                cur_data["resolved_at"] = now
            if status_now == "closed":
                if not cur_data.get("resolved_at"):
                    cur_data["resolved_at"] = now
                if not cur_data.get("closed_at"):
                    cur_data["closed_at"] = now
            if status_now == "open" and old["status"] in ("resolved", "closed"):
                cur_data["resolved_at"] = None
                cur_data["closed_at"] = None
            cur.execute(
                """UPDATE cases SET title=%s, summary=%s, status=%s,
                     severity=%s, category=%s, assignee=%s, sla_due_at=%s,
                     updated_at=%s, acknowledged_at=%s, investigating_at=%s,
                     resolved_at=%s, closed_at=%s
                   WHERE tenant_id=%s AND id=%s""",
                (cur_data["title"], cur_data["summary"], cur_data["status"],
                 cur_data["severity"], cur_data["category"],
                 cur_data["assignee"], cur_data["sla_due_at"], now,
                 cur_data["acknowledged_at"], cur_data["investigating_at"],
                 cur_data["resolved_at"], cur_data["closed_at"], tenant,
                 str(case_id)))
            changes = {
                key: {"from": _iso(old.get(key)), "to": _iso(cur_data.get(key))}
                for key in ("title", "summary", "status", "severity",
                            "category", "assignee", "sla_due_at")
                if _iso(old.get(key)) != _iso(cur_data.get(key))
            }
            if changes:
                cur.execute(
                    "INSERT INTO case_activity "
                    "(tenant_id, case_id, actor, action, detail) "
                    "VALUES (%s,%s,%s,%s,%s::jsonb)",
                    (tenant, str(case_id), str(actor)[:200], "case.update",
                     _dump({"changes": changes})))
            return self._case_detail_pg(cur, case_id, tenant)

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
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id FROM cases WHERE tenant_id=%s AND id=%s",
                (tenant, str(case_id)))
            if not cur.fetchone():
                return None
            self._insert_case_observables_pg(
                cur, case_id, tenant,
                [{"type": kind, "value": value, "source": source,
                  "confidence": confidence, "first_seen": first_seen,
                  "last_seen": last_seen}], actor)
            cur.execute(
                "INSERT INTO case_activity "
                "(tenant_id, case_id, actor, action, detail) "
                "VALUES (%s,%s,%s,%s,%s::jsonb)",
                (tenant, str(case_id), str(actor)[:200], "case.observable",
                 _dump({"type": kind, "value": value})))
            return self._case_detail_pg(cur, case_id, tenant)

    def backfill_legacy_cases(self, actor: str = "migration") -> int:
        with self._cur() as cur:
            cur.execute(
                "SELECT title, host, tenant_id, status, severity, category, "
                "assignee, note, due, updated FROM case_state "
                "WHERE title IS NOT NULL AND title != '' "
                "ORDER BY updated ASC")
            rows = cur.fetchall()
            groups: dict[tuple[str, str, str], dict] = {}
            for row in rows:
                tenant = str(row["tenant_id"] or "default")[:64]
                title = str(row["title"] or "").strip()[:500]
                host = str(row["host"] or "").strip()[:200]
                if not title:
                    continue
                self._ensure_tenant(cur, tenant)
                groups[(title, host, tenant)] = dict(row)
            created = 0
            for (title, host, tenant), row in groups.items():
                legacy_key = hashlib.sha1(
                    f"{title}|{host}|{tenant}".encode(),
                    usedforsecurity=False).hexdigest()[:16]
                cur.execute(
                    "SELECT 1 FROM cases WHERE tenant_id=%s AND legacy_key=%s",
                    (tenant, legacy_key))
                if cur.fetchone():
                    continue
                case_id = str(uuid.uuid4())
                status = str(row.get("status") or "open").lower()
                status = {"ack": "acknowledged", "closed": "closed"}.get(
                    status, "open")
                now = datetime.datetime.now(datetime.timezone.utc)
                cur.execute(
                    """INSERT INTO cases
                         (tenant_id, id, title, summary, status, severity,
                          category, assignee, created_by, acknowledged_at,
                          resolved_at, closed_at, sla_due_at, legacy_key)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (tenant, case_id, title, row.get("note"), status,
                     row.get("severity"), row.get("category"),
                     row.get("assignee"), actor,
                     now if status in ("acknowledged", "investigating",
                                       "resolved", "closed") else None,
                     now if status in ("resolved", "closed") else None,
                     now if status == "closed" else None,
                     row.get("due"), legacy_key))
                cur.execute(
                    "INSERT INTO case_activity "
                    "(tenant_id, case_id, actor, action, detail) "
                    "VALUES (%s,%s,%s,%s,%s::jsonb)",
                    (tenant, case_id, actor, "case.backfill",
                     _dump({"legacy_key": legacy_key, "host": host})))
                created += 1
            return created

    # ---- content registry -------------------------------------------------
    def _content_pack_detail_pg(self, cur, pack_id: str, version: str):
        cur.execute(
            "SELECT * FROM content_packs WHERE pack_id=%s AND version=%s",
            (str(pack_id), str(version)))
        row = cur.fetchone()
        if not row:
            return None
        item = dict(row)
        manifest = item.pop("manifest", {})
        if isinstance(manifest, str):
            try:
                manifest = json.loads(manifest)
            except ValueError:
                manifest = {}
        item["manifest"] = manifest if isinstance(manifest, dict) else {}
        item["active"] = bool(item.get("active"))
        item["installed_at"] = _iso(item.get("installed_at"))
        cur.execute(
            "SELECT rule_id, name, title, source, owner, status, revision, "
            "file, fixture FROM content_rules "
            "WHERE pack_id=%s AND version=%s ORDER BY rule_id",
            (str(pack_id), str(version)))
        item["rules"] = [dict(r) for r in cur.fetchall()]
        cur.execute(
            "SELECT correlation_id, name, title, type, owner, revision, file, "
            "fixture FROM content_correlations "
            "WHERE pack_id=%s AND version=%s ORDER BY correlation_id",
            (str(pack_id), str(version)))
        item["correlations"] = [dict(r) for r in cur.fetchall()]
        item["deprecated"] = item["manifest"].get("deprecated", [])
        return item

    def install_content_pack(self, manifest: dict, *, actor: str = "system",
                             source: str | None = None,
                             allow_downgrade: bool = False,
                             replace: bool = False) -> dict:
        pack_id, name, version, digest = self._content_pack_fields(manifest)
        rules = manifest.get("rules") if isinstance(
            manifest.get("rules"), list) else []
        correlations = manifest.get("correlations") if isinstance(
            manifest.get("correlations"), list) else []
        with self._cur() as cur:
            cur.execute(
                "SELECT pack_id, version FROM content_packs "
                "WHERE name=%s AND active=true", (name,))
            active_row = cur.fetchone()
            active = (
                self._content_pack_detail_pg(
                    cur, active_row["pack_id"], active_row["version"])
                if active_row else None)
            if (active and active["version"] != version
                    and not allow_downgrade
                    and self._semver_tuple(version)
                    < self._semver_tuple(active["version"])):
                raise ValueError(
                    "refusing to downgrade a content pack; use content "
                    "rollback to activate an installed older version")
            diff = self._content_diff(active, manifest)
            self._content_deprecation_check(active, manifest, diff)
            cur.execute(
                "SELECT pack_sha256, active FROM content_packs "
                "WHERE pack_id=%s AND version=%s FOR UPDATE",
                (pack_id, version))
            existing = cur.fetchone()
            if existing:
                if str(existing["pack_sha256"]) != digest:
                    if not replace:
                        raise ValueError(
                            "content pack version already exists with a "
                            "different digest; use --replace to install the "
                            "corrected pack")
                    cur.execute(
                        "UPDATE content_packs SET active=false WHERE name=%s",
                        (name,))
                    cur.execute(
                        "UPDATE content_packs SET name=%s, pack_sha256=%s, "
                        "manifest=%s::jsonb, active=true, installed_at=now(), "
                        "installed_by=%s, source=%s "
                        "WHERE pack_id=%s AND version=%s",
                        (name, digest, _dump(manifest), str(actor), source,
                         pack_id, version))
                    cur.execute(
                        "DELETE FROM content_rules "
                        "WHERE pack_id=%s AND version=%s", (pack_id, version))
                    cur.execute(
                        "DELETE FROM content_correlations "
                        "WHERE pack_id=%s AND version=%s", (pack_id, version))
                    for item in rules:
                        if not isinstance(item, dict):
                            continue
                        cur.execute(
                            "INSERT INTO content_rules "
                            "(pack_id, version, rule_id, name, title, source, "
                            "owner, status, revision, file, fixture) "
                            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (pack_id, version, str(item.get("id") or ""),
                             item.get("name"), item.get("title"),
                             item.get("source"), item.get("owner"),
                             item.get("status"), item.get("sha256"),
                             item.get("file"), item.get("fixture")))
                    for item in correlations:
                        if not isinstance(item, dict):
                            continue
                        cur.execute(
                            "INSERT INTO content_correlations "
                            "(pack_id, version, correlation_id, name, title, "
                            "type, owner, revision, file, fixture) "
                            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (pack_id, version, str(item.get("id") or ""),
                             item.get("name"), item.get("title"),
                             item.get("type"), item.get("owner"),
                             item.get("sha256"), item.get("file"),
                             item.get("fixture")))
                    cur.execute(
                        "INSERT INTO content_installs "
                        "(pack_id, version, pack_sha256, installed_by, source, "
                        "action) VALUES (%s,%s,%s,%s,%s,%s)",
                        (pack_id, version, digest, str(actor), source,
                         "replace"))
                    detail = self._content_pack_detail_pg(
                        cur, pack_id, version) or {}
                    detail["upgrade"] = diff
                    return detail
                if not existing["active"]:
                    cur.execute(
                        "UPDATE content_packs SET active=false WHERE name=%s",
                        (name,))
                    cur.execute(
                        "UPDATE content_packs SET active=true "
                        "WHERE pack_id=%s AND version=%s", (pack_id, version))
                    cur.execute(
                        "INSERT INTO content_installs "
                        "(pack_id, version, pack_sha256, installed_by, source, "
                        "action) VALUES (%s,%s,%s,%s,%s,%s)",
                        (pack_id, version, digest, str(actor), source,
                         "activate"))
                detail = self._content_pack_detail_pg(
                    cur, pack_id, version) or {}
                detail["upgrade"] = diff
                return detail

            cur.execute(
                "UPDATE content_packs SET active=false WHERE name=%s", (name,))
            cur.execute(
                "INSERT INTO content_packs "
                "(pack_id, name, version, pack_sha256, manifest, active, "
                "installed_by, source) "
                "VALUES (%s,%s,%s,%s,%s::jsonb,true,%s,%s)",
                (pack_id, name, version, digest, _dump(manifest),
                 str(actor), source))
            cur.execute(
                "DELETE FROM content_rules WHERE pack_id=%s AND version=%s",
                (pack_id, version))
            cur.execute(
                "DELETE FROM content_correlations "
                "WHERE pack_id=%s AND version=%s", (pack_id, version))
            for item in rules:
                if not isinstance(item, dict):
                    continue
                cur.execute(
                    "INSERT INTO content_rules "
                    "(pack_id, version, rule_id, name, title, source, owner, "
                    "status, revision, file, fixture) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (pack_id, version, str(item.get("id") or ""),
                     item.get("name"), item.get("title"), item.get("source"),
                     item.get("owner"), item.get("status"),
                     item.get("sha256"), item.get("file"),
                     item.get("fixture")))
            for item in correlations:
                if not isinstance(item, dict):
                    continue
                cur.execute(
                    "INSERT INTO content_correlations "
                    "(pack_id, version, correlation_id, name, title, type, "
                    "owner, revision, file, fixture) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (pack_id, version, str(item.get("id") or ""),
                     item.get("name"), item.get("title"), item.get("type"),
                     item.get("owner"), item.get("sha256"),
                     item.get("file"), item.get("fixture")))
            cur.execute(
                "INSERT INTO content_installs "
                "(pack_id, version, pack_sha256, installed_by, source, action) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (pack_id, version, digest, str(actor), source, "install"))
            detail = self._content_pack_detail_pg(
                cur, pack_id, version) or {}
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
        with self._cur() as cur:
            cur.execute(
                "SELECT pack_id, manifest, pack_sha256, source FROM "
                "content_packs WHERE name=%s AND version=%s",
                (name, version))
            row = cur.fetchone()
            if not row:
                raise ValueError("content pack version is not installed")
            cur.execute(
                "SELECT pack_id, version FROM content_packs "
                "WHERE name=%s AND active=true", (name,))
            active_row = cur.fetchone()
            active = (
                self._content_pack_detail_pg(
                    cur, active_row["pack_id"], active_row["version"])
                if active_row else None)
            manifest = row["manifest"]
            if isinstance(manifest, str):
                try:
                    manifest = json.loads(manifest)
                except ValueError:
                    manifest = {}
            if active and active["pack_id"] == row["pack_id"] \
                    and active["version"] == version:
                detail = self._content_pack_detail_pg(
                    cur, row["pack_id"], version) or {}
                detail["upgrade"] = self._content_diff(active, manifest)
                return detail
            diff = self._content_diff(active, manifest)
            cur.execute(
                "UPDATE content_packs SET active=false WHERE name=%s", (name,))
            cur.execute(
                "UPDATE content_packs SET active=true "
                "WHERE pack_id=%s AND version=%s", (row["pack_id"], version))
            cur.execute(
                "INSERT INTO content_installs "
                "(pack_id, version, pack_sha256, installed_by, source, action) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (row["pack_id"], version, row["pack_sha256"], str(actor),
                 row["source"], str(action)[:32]))
            detail = self._content_pack_detail_pg(
                cur, row["pack_id"], version) or {}
            detail["upgrade"] = diff
            return detail

    def get_content_pack(self, pack_id: str, version: str) -> dict | None:
        with self._cur() as cur:
            return self._content_pack_detail_pg(cur, pack_id, version)

    def content_registry(self, limit: int = 50) -> dict:
        limit = max(1, min(int(limit), 500))
        with self._cur() as cur:
            cur.execute(
                "SELECT * FROM content_packs WHERE active=true "
                "ORDER BY id DESC LIMIT 1")
            active_row = cur.fetchone()
            cur.execute(
                "SELECT id, pack_id, name, version, pack_sha256, active, "
                "installed_at, installed_by, source FROM content_packs "
                "ORDER BY id DESC LIMIT %s", (limit,))
            packs = [dict(r) for r in cur.fetchall()]
            for item in packs:
                item["active"] = bool(item.get("active"))
                item["installed_at"] = _iso(item.get("installed_at"))
            cur.execute(
                "SELECT id, pack_id, version, pack_sha256, installed_at, "
                "installed_by, source, action FROM content_installs "
                "ORDER BY id DESC LIMIT %s", (limit,))
            installs = [dict(r) for r in cur.fetchall()]
            for item in installs:
                item["installed_at"] = _iso(item.get("installed_at"))
            active = (
                self._content_pack_detail_pg(
                    cur, active_row["pack_id"], active_row["version"])
                if active_row else None)
        return {"active": active, "packs": packs, "installs": installs}

    def bump_ingest(self, accepted: int = 0, rejected: int = 0,
                    generated: int = 0, last_reject: str | None = None,
                    last_reject_at: str | None = None) -> None:
        stats = self.ingest_stats()
        stats["accepted"] = int(stats.get("accepted", 0)) + int(accepted)
        stats["rejected"] = int(stats.get("rejected", 0)) + int(rejected)
        stats["alerts_generated"] = (int(stats.get("alerts_generated", 0))
                                     + int(generated))
        if last_reject is not None:
            stats["last_reject"] = last_reject
        if last_reject_at is not None:
            stats["last_reject_at"] = last_reject_at
        self._meta_set("ingest.stats", stats)

    def ingest_stats(self) -> dict:
        raw = self._meta_get("ingest.stats")
        try:
            data = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            data = {}
        return {
            "accepted": int(data.get("accepted", 0)),
            "rejected": int(data.get("rejected", 0)),
            "alerts_generated": int(data.get("alerts_generated", 0)),
            "last_reject": data.get("last_reject"),
            "last_reject_at": data.get("last_reject_at"),
        }

    # ---- alerts ------------------------------------------------------------
    def alert_review_candidates(self, min_count: int = 3, limit: int = 10,
                                tenant: str | None = None) -> list[dict]:
        """Signatures repeatedly closed as a false positive (review only)."""
        if not self._alert_index_available():
            return []
        tenant_id = self._tenant(tenant)
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT i.signature AS signature, COUNT(*) AS n, MAX(i.ts)::text AS last "
                "FROM alert_index i JOIN alert_state s "
                "ON s.tenant_id=i.tenant_id AND s.eid=i.eid "
                "WHERE s.tenant_id=%s AND s.reason='false_positive' "
                "GROUP BY i.signature HAVING COUNT(*) >= %s "
                "ORDER BY n DESC LIMIT %s",
                (tenant_id, int(min_count), int(limit)))
            return [{"signature": r["signature"], "count": int(r["n"]),
                     "last": r["last"]} for r in cur.fetchall()]

    def set_alert_state(self, eid: int, status: str | None = None,
                        assignee: str | None = None,
                        note: str | None = None,
                        reason: str | None = None,
                        tenant: str | None = None) -> dict:
        if status is not None and status not in ("open", "ack", "closed"):
            raise ValueError("status must be open, ack or closed")
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "SELECT status,assignee,note,reason FROM alert_state "
                "WHERE tenant_id=%s AND eid=%s",
                (tenant, int(eid)))
            row = cur.fetchone()
            cur_state = {
                "status": row["status"] if row else "open",
                "assignee": row["assignee"] if row else None,
                "note": row["note"] if row else None,
                "reason": row["reason"] if row else None,
            }
            if status is not None:
                cur_state["status"] = status
            if assignee is not None:
                cur_state["assignee"] = str(assignee)[:200]
            if note is not None:
                cur_state["note"] = str(note)[:10_000]
            if reason is not None:
                cur_state["reason"] = str(reason).strip()[:200] or None
            if status is not None and status != "closed":
                cur_state["reason"] = None
            cur.execute(
                """INSERT INTO alert_state
                     (tenant_id,eid,status,assignee,note,reason,updated)
                   VALUES (%s,%s,%s,%s,%s,%s,now())
                   ON CONFLICT (tenant_id,eid) DO UPDATE SET
                     status=EXCLUDED.status, assignee=EXCLUDED.assignee,
                     note=EXCLUDED.note, reason=EXCLUDED.reason, updated=now()""",
                (tenant, int(eid), cur_state["status"],
                 cur_state["assignee"], cur_state["note"],
                 cur_state["reason"]))
        return {"eid": int(eid), **cur_state}

    def set_alert_states(self, eids: list, status: str = "ack",
                         assignee: str | None = None,
                         note: str | None = None,
                         reason: str | None = None,
                         tenant: str | None = None) -> dict:
        """Set state on a bounded set of alert event ids for one tenant."""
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
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "SELECT id FROM events WHERE event_type='alert' "
                "AND tenant_id=%s AND id = ANY(%s)",
                (tenant, ids))
            allowed_set = {int(r["id"]) for r in cur.fetchall()}
            allowed = [eid for eid in ids if eid in allowed_set]
            for eid in allowed:
                cur.execute(
                    "SELECT status,assignee,note,reason FROM alert_state "
                    "WHERE tenant_id=%s AND eid=%s", (tenant, eid))
                row = cur.fetchone()
                cur_state = {
                    "status": row["status"] if row else "open",
                    "assignee": row["assignee"] if row else None,
                    "note": row["note"] if row else None,
                    "reason": row["reason"] if row else None,
                }
                cur_state["status"] = status
                if assignee is not None:
                    cur_state["assignee"] = str(assignee)[:200]
                if note is not None:
                    cur_state["note"] = str(note)[:10_000]
                if reason is not None:
                    cur_state["reason"] = str(reason).strip()[:200] or None
                if status != "closed":
                    cur_state["reason"] = None
                cur.execute(
                    """INSERT INTO alert_state
                         (tenant_id,eid,status,assignee,note,reason,updated)
                       VALUES (%s,%s,%s,%s,%s,%s,now())
                       ON CONFLICT (tenant_id,eid) DO UPDATE SET
                         status=EXCLUDED.status, assignee=EXCLUDED.assignee,
                         note=EXCLUDED.note, reason=EXCLUDED.reason,
                         updated=now()""",
                    (tenant, eid, cur_state["status"],
                     cur_state["assignee"], cur_state["note"],
                     cur_state["reason"]))
        return {"status": status, "updated": len(allowed),
                "requested": len(ids), "eids": allowed}

    def alert_meta_events(self, limit: int = 50000,
                          tenant: str | None = None) -> list[dict]:
        """Fast alert projection from the alert_index table.

        Cases, dashboards, and ATT&CK aggregation only need the signature,
        severity, host and network tuple. The projection is written at ingest
        and backfilled, so these views never touch the event heap.
        """
        tenant_id = self._tenant(tenant)
        limit = max(1, min(int(limit), 200000))
        if self._alert_index_available():
            with self._cur(tenant) as cur:
                cur.execute(
                    "SELECT tenant_id, ts, signature, signature_id, category, "
                    "severity, severity_label, host, source, src_ip, dest_ip, "
                    "src_port, dest_port, proto, message "
                    "FROM alert_index WHERE tenant_id=%s "
                    "ORDER BY ts DESC LIMIT %s", (tenant_id, limit))
                rows = cur.fetchall()
            out = []
            for row in rows:
                label = str(row["severity_label"] or "").strip().upper()
                numeric = row["severity"]
                if numeric is None:
                    numeric = {"CRITICAL": 1, "HIGH": 2, "MAJOR": 2,
                               "MEDIUM": 3, "MINOR": 3, "LOW": 4,
                               "INFO": 5, "INFORMATIONAL": 5}.get(label, 3)
                alert = {
                    "signature": row["signature"] or "alert",
                    "signature_id": row["signature_id"],
                    "category": row["category"],
                    "severity": int(numeric),
                    "severity_label": label or None,
                    "metadata": {},
                }
                out.append({
                    "timestamp": _iso(row["ts"]),
                    "host": row["host"] or "unknown",
                    "source": row["source"] or "unknown",
                    "tenant": row["tenant_id"],
                    "data": {
                        "alert": alert,
                        "src_ip": row["src_ip"],
                        "dest_ip": row["dest_ip"],
                        "src_port": row["src_port"],
                        "dest_port": row["dest_port"],
                        "proto": row["proto"],
                        "event_type": "alert",
                        "message": row["message"],
                    },
                })
            return out
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT tenant_id, ts, host, source, payload_meta "
                "FROM events WHERE event_type='alert' AND tenant_id=%s "
                "ORDER BY ts DESC LIMIT %s", (tenant_id, limit))
            rows = cur.fetchall()
        out = []
        for row in rows:
            meta = row["payload_meta"]
            if isinstance(meta, str):
                try:
                    meta = json.loads(meta)
                except ValueError:
                    meta = {}
            meta = meta if isinstance(meta, dict) else {}
            label = str(meta.get("severity_label") or "").strip().upper()
            numeric = meta.get("alert_severity")
            if numeric is None:
                numeric = meta.get("severity")
            try:
                numeric = int(numeric)
            except (TypeError, ValueError):
                numeric = {"CRITICAL": 1, "HIGH": 2, "MAJOR": 2,
                           "MEDIUM": 3, "MINOR": 3, "LOW": 4,
                           "INFO": 5, "INFORMATIONAL": 5}.get(label, 3)
            alert = {
                "signature": meta.get("signature") or "alert",
                "signature_id": meta.get("signature_id"),
                "category": meta.get("category"),
                "severity": numeric,
                "severity_label": label or None,
                "metadata": {},
            }
            out.append({
                "timestamp": _iso(row["ts"]),
                "host": meta.get("host") or row["host"],
                "source": meta.get("source") or row["source"],
                "tenant": row["tenant_id"],
                "data": {
                    "alert": alert,
                    "src_ip": meta.get("src_ip"),
                    "dest_ip": meta.get("dst_ip") or meta.get("dest_ip"),
                    "src_port": meta.get("src_port"),
                    "dest_port": meta.get("dst_port"),
                    "proto": meta.get("proto"),
                    "event_type": "alert",
                    "message": meta.get("message"),
                },
            })
        return out

    def alert_summary(self, limit: int = 5000,
                      tenant: str | None = None,
                      since=None, until=None) -> dict:
        """Exact alert counts from indexed metadata, without decryption."""
        tenant_id = self._tenant(tenant)
        window, iwindow, ewindow, window_params = "", "", "", []
        if since:
            window += " AND ts>=%s"
            iwindow += " AND i.ts>=%s"
            ewindow += " AND e.ts>=%s"
            window_params.append(_dt(since))
        if until:
            window += " AND ts<=%s"
            iwindow += " AND i.ts<=%s"
            ewindow += " AND e.ts<=%s"
            window_params.append(_dt(until))
        params = (tenant_id, *window_params)
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        if self._alert_index_available():
            with self._cur(tenant) as cur:
                cur.execute(
                    "SELECT count(*) AS n FROM alert_index "
                    "WHERE tenant_id=%s" + window, params)
                total = int(cur.fetchone()["n"])
                cur.execute(
                    "SELECT severity_label AS label, severity AS numeric, "
                    "count(*) AS n FROM alert_index WHERE tenant_id=%s"
                    + window + " GROUP BY 1,2", params)
                for r in cur.fetchall():
                    label = str(r["label"] or "").strip()
                    a = {"severity": r["numeric"],
                         "metadata": {"signature_severity": [label]}
                         if label else {}}
                    sev[self._sev(a)] += int(r["n"])
                cur.execute(
                    "SELECT signature, count(*) AS n FROM alert_index "
                    "WHERE tenant_id=%s" + window +
                    " GROUP BY 1 ORDER BY n DESC LIMIT 50", params)
                signatures = [{"signature": r["signature"],
                               "count": int(r["n"])}
                              for r in cur.fetchall()]
                cur.execute(
                    "SELECT host, count(*) AS n FROM alert_index "
                    "WHERE tenant_id=%s" + window +
                    " GROUP BY 1 ORDER BY n DESC LIMIT 20", params)
                hosts = [{"host": r["host"], "count": int(r["n"])}
                         for r in cur.fetchall()]
                # Untracked alerts are open; state outside the window is ignored.
                cur.execute(
                    "SELECT COALESCE(s.status, 'open') AS status, count(*) AS n "
                    "FROM alert_index i LEFT JOIN alert_state s "
                    "ON s.tenant_id=i.tenant_id AND s.eid=i.eid "
                    "WHERE i.tenant_id=%s" + iwindow + " GROUP BY 1", params)
                ack = {"open": 0, "ack": 0, "closed": 0}
                for r in cur.fetchall():
                    if r["status"] in ack:
                        ack[r["status"]] = int(r["n"])
            return {
                "total": total, "sampled": total,
                "sample_limit": max(1, min(int(limit), 20000)),
                "severity": sev, "ack": ack,
                "signatures": signatures, "hosts": hosts,
            }
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT count(*) AS n FROM events "
                "WHERE event_type='alert' AND tenant_id=%s" + ewindow, params)
            total = int(cur.fetchone()["n"])
            cur.execute(
                "SELECT payload_meta->>'severity_label' AS label, "
                "payload_meta->>'alert_severity' AS numeric, "
                "count(*) AS n FROM events "
                "WHERE event_type='alert' AND tenant_id=%s" + ewindow +
                " GROUP BY 1,2", params)
            for r in cur.fetchall():
                try:
                    numeric = int(r["numeric"])
                except (TypeError, ValueError):
                    numeric = None
                label = str(r["label"] or "").strip()
                a = {"severity": numeric,
                     "metadata": {"signature_severity": [label]} if label else {}}
                sev[self._sev(a)] += int(r["n"])
            cur.execute(
                "SELECT COALESCE(NULLIF(payload_meta->>'signature',''),'alert') "
                "AS signature, count(*) AS n FROM events "
                "WHERE event_type='alert' AND tenant_id=%s" + ewindow +
                " GROUP BY 1 ORDER BY n DESC LIMIT 50", params)
            signatures = [{"signature": r["signature"], "count": int(r["n"])}
                          for r in cur.fetchall()]
            cur.execute(
                "SELECT COALESCE(NULLIF(payload_meta->>'host',''),host) AS host, "
                "count(*) AS n FROM events "
                "WHERE event_type='alert' AND tenant_id=%s" + ewindow +
                " GROUP BY 1 ORDER BY n DESC LIMIT 20", params)
            hosts = [{"host": r["host"], "count": int(r["n"])}
                     for r in cur.fetchall()]
            cur.execute(
                "SELECT COALESCE(s.status, 'open') AS status, count(*) AS n "
                "FROM events e LEFT JOIN alert_state s "
                "ON s.tenant_id=e.tenant_id AND s.eid=e.id "
                "WHERE e.event_type='alert' AND e.tenant_id=%s" + ewindow +
                " GROUP BY 1", params)
            ack = {"open": 0, "ack": 0, "closed": 0}
            for r in cur.fetchall():
                if r["status"] in ack:
                    ack[r["status"]] = int(r["n"])
        return {
            "total": total, "sampled": total,
            "sample_limit": max(1, min(int(limit), 20000)),
            "severity": sev, "ack": ack,
            "signatures": signatures,
            "hosts": hosts,
        }

    # ---- cases -------------------------------------------------------------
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
                    datetime.datetime.fromisoformat(due.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ValueError("due must be an ISO date/datetime") from exc
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "SELECT status,assignee,note,due,title,host,severity,category,"
                "tenant_id FROM case_state WHERE id=%s", (case_id,))
            row = cur.fetchone()
            created = row is None
            old_state = {
                "status": row["status"] if row else "open",
                "assignee": row["assignee"] if row else None,
                "note": row["note"] if row else None,
                "due": row["due"].isoformat() if row and row["due"] else None,
                "title": row["title"] if row else None,
                "host": row["host"] if row else None,
                "severity": row["severity"] if row else None,
                "category": row["category"] if row else None,
                "tenant": row["tenant_id"] if row else tenant,
            }
            cur_state = dict(old_state)
            if status is not None:
                cur_state["status"] = status
            if assignee is not None:
                cur_state["assignee"] = str(assignee)[:200] or None
            if note is not None:
                cur_state["note"] = str(note)[:10_000]
            if due is not None:
                cur_state["due"] = due
            if title is not None:
                cur_state["title"] = str(title)[:500]
            if host is not None:
                cur_state["host"] = str(host)[:200]
            if severity is not None:
                cur_state["severity"] = severity
            if category is not None:
                cur_state["category"] = category
            cur.execute(
                """INSERT INTO case_state
                     (tenant_id,id,status,assignee,note,due,title,host,
                      severity,category,updated)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())
                   ON CONFLICT (tenant_id,id) DO UPDATE SET
                     status=EXCLUDED.status, assignee=EXCLUDED.assignee,
                     note=EXCLUDED.note, due=EXCLUDED.due,
                     title=EXCLUDED.title, host=EXCLUDED.host,
                     severity=EXCLUDED.severity, category=EXCLUDED.category,
                     updated=now()""",
                (tenant, case_id, cur_state["status"], cur_state["assignee"],
                 cur_state["note"],
                 (_dt(cur_state["due"]).date()
                  if cur_state["due"] else None),
                 cur_state["title"], cur_state["host"],
                 cur_state["severity"], cur_state["category"]))
            if actor:
                fields = ("status", "assignee", "due", "title", "host",
                          "severity", "category")
                changes = {
                    key: {"from": old_state.get(key),
                          "to": cur_state.get(key)}
                    for key in fields
                    if old_state.get(key) != cur_state.get(key)
                }
                action = "case.create" if created else "case.update"
                detail = {
                    "status": cur_state["status"],
                    "severity": cur_state["severity"],
                    "category": cur_state["category"],
                } if created else {"changes": changes}
                if created or changes:
                    self._record_case_activity(
                        cur, tenant, case_id, actor, action, detail)
        return {"id": case_id, **cur_state}

    def _record_case_activity(self, cur, tenant: str, case_id: str,
                              actor: str, action: str,
                              detail: dict | None = None) -> None:
        cur.execute(
            "INSERT INTO case_activity"
            "(tenant_id,case_id,actor,action,detail) "
            "VALUES (%s,%s,%s,%s,%s::jsonb)",
            (tenant, str(case_id)[:64], str(actor)[:200], str(action)[:80],
             json.dumps(detail or {}, sort_keys=True)))

    def get_case_state(self, case_id: str,
                       tenant: str | None = None) -> dict:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT status,assignee,note,due,title,host,severity,"
                "category,tenant_id,updated FROM case_state WHERE id=%s",
                (case_id,))
            row = cur.fetchone()
        return {
            "id": case_id,
            "status": row["status"] if row else "open",
            "assignee": row["assignee"] if row else None,
            "note": row["note"] if row else None,
            "due": row["due"].isoformat() if row and row["due"] else None,
            "title": row["title"] if row else None,
            "host": row["host"] if row else None,
            "severity": row["severity"] if row else None,
            "category": row["category"] if row else None,
            "tenant": row["tenant_id"] if row else None,
            "updated": _iso(row["updated"]) if row else None,
        }

    def case_activity(self, case_id: str, limit: int = 500,
                      tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,case_id,ts,actor,action,detail FROM case_activity "
                "WHERE case_id=%s ORDER BY id ASC LIMIT %s",
                (str(case_id)[:64], max(1, min(int(limit), 1000))))
            return [_serialize(dict(r)) for r in cur.fetchall()]

    def add_case_comment(self, case_id: str, actor: str, body: str,
                         tenant: str | None = None) -> dict:
        body = str(body or "").strip()
        if not body:
            raise ValueError("comment body must not be empty")
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO case_comments(tenant_id,case_id,actor,body) "
                "VALUES (%s,%s,%s,%s) RETURNING id,case_id,ts,actor,body",
                (tenant, str(case_id)[:64], str(actor)[:200], body[:10_000]))
            row = _serialize(dict(cur.fetchone()))
            self._record_case_activity(
                cur, tenant, case_id, actor, "comment",
                {"comment_id": row["id"]})
            return row

    def case_comments(self, case_id: str, limit: int = 200,
                      tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,case_id,ts,actor,body FROM case_comments "
                "WHERE case_id=%s ORDER BY id ASC LIMIT %s",
                (str(case_id)[:64], max(1, min(int(limit), 500))))
            return [_serialize(dict(r)) for r in cur.fetchall()]

    def add_case_evidence(self, case_id: str, actor: str, kind: str,
                          value: str, note: str | None = None,
                          tenant: str | None = None) -> dict:
        kind = str(kind or "").strip().lower()
        if kind not in ("link", "hash", "path", "text"):
            raise ValueError("evidence kind must be link, hash, path or text")
        value = str(value or "").strip()
        if not value:
            raise ValueError("evidence value must not be empty")
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO case_evidence"
                "(tenant_id,case_id,actor,kind,value,note) "
                "VALUES (%s,%s,%s,%s,%s,%s) "
                "RETURNING id,case_id,ts,actor,kind,value,note",
                (tenant, str(case_id)[:64], str(actor)[:200], kind,
                 value[:2000], (str(note)[:5000] if note else None)))
            row = _serialize(dict(cur.fetchone()))
            self._record_case_activity(
                cur, tenant, case_id, actor, "evidence",
                {"evidence_id": row["id"], "kind": kind})
            return row

    def case_evidence(self, case_id: str, limit: int = 200,
                      tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,case_id,ts,actor,kind,value,note FROM case_evidence "
                "WHERE case_id=%s ORDER BY id ASC LIMIT %s",
                (str(case_id)[:64], max(1, min(int(limit), 500))))
            return [_serialize(dict(r)) for r in cur.fetchall()]

    def add_case_attachment(self, case_id: str, actor: str, filename: str,
                            data: bytes, note: str | None = None,
                            tenant: str | None = None) -> dict:
        case_id = str(case_id or "").strip()[:64]
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", case_id):
            raise ValueError("invalid case id")
        filename = str(filename or "").strip()
        filename = "".join(
            ch for ch in Path(filename).name
            if ch >= " " and ch != "\x7f")[:200].strip()
        if filename in ("", ".", ".."):
            filename = "attachment"
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("attachment data must be bytes")
        data = bytes(data)
        if not data:
            raise ValueError("attachment must not be empty")
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise ValueError(f"attachment exceeds {MAX_ATTACHMENT_BYTES} bytes")
        tenant = self._tenant(tenant)
        stored = self.envelope.encrypt_bytes(data, tenant, purpose=b"attachment")
        digest = hashlib.sha256(data).hexdigest()
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO case_attachments"
                "(tenant_id,case_id,actor,filename,sha256,size,note,data) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
                "RETURNING id,case_id,ts,actor,filename,sha256,size,note",
                (tenant, case_id, str(actor)[:200], filename, digest,
                 len(data), (str(note)[:5000] if note else None), stored))
            row = _serialize(dict(cur.fetchone()))
            self._record_case_activity(
                cur, tenant, case_id, actor, "attachment",
                {"attachment_id": row["id"], "filename": filename,
                 "sha256": digest, "size": len(data)})
            return row

    def case_attachments(self, case_id: str, limit: int = 200,
                         tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,case_id,ts,actor,filename,sha256,size,note "
                "FROM case_attachments WHERE case_id=%s ORDER BY id ASC LIMIT %s",
                (str(case_id)[:64], max(1, min(int(limit), 500))))
            return [_serialize(dict(r)) for r in cur.fetchall()]

    def _case_tenant(self, case_id: str,
                     tenant: str | None = None) -> str:
        with self._cur(tenant) as cur:
            cur.execute("SELECT tenant_id FROM case_state WHERE id=%s",
                        (str(case_id)[:64],))
            row = cur.fetchone()
        return str(row["tenant_id"]) if row else self._tenant(tenant)

    def get_case_attachment(self, case_id: str, attachment_id: int,
                            tenant: str | None = None) -> dict | None:
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,case_id,ts,actor,filename,sha256,size,note,data "
                "FROM case_attachments WHERE id=%s AND case_id=%s",
                (int(attachment_id), str(case_id)[:64]))
            row = cur.fetchone()
        if not row:
            return None
        out = _serialize(dict(row))
        data = out.pop("data")
        out["data"] = self.envelope.decrypt_bytes(
            bytes(data), tenant, purpose=b"attachment")
        return out

    def merge_cases(self, target: str, source: str,
                    tenant: str | None = None,
                    actor: str | None = None) -> dict:
        target = str(target or "").strip()[:64]
        source = str(source or "").strip()[:64]
        if not target or not source:
            raise ValueError("target and source case ids are required")
        if target == source:
            raise ValueError("cannot merge a case into itself")
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            cur.execute("UPDATE case_comments SET case_id=%s WHERE case_id=%s",
                        (target, source))
            comments = cur.rowcount
            cur.execute("UPDATE case_evidence SET case_id=%s WHERE case_id=%s",
                        (target, source))
            evidence = cur.rowcount
            cur.execute(
                "UPDATE case_attachments SET case_id=%s WHERE case_id=%s",
                (target, source))
            attachments = cur.rowcount
            if actor:
                self._record_case_activity(
                    cur, tenant, target, actor, "case.merge",
                    {"source": source, "comments": comments,
                     "evidence": evidence, "attachments": attachments})
                self._record_case_activity(
                    cur, tenant, source, actor, "case.merged",
                    {"target": target})
        self.set_case_state(source, status="closed", tenant=tenant,
                            actor=actor)
        return {"target": target, "source": source, "comments": comments,
                "evidence": evidence, "attachments": attachments,
                "case": self.get_case_state(target, tenant=tenant)}

    def overdue_cases(self, now: str | None = None, limit: int = 500,
                      tenant: str | None = None) -> list[dict]:
        now = now or datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%d")
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,status,assignee,note,due,title,host,tenant_id "
                "FROM case_state WHERE due IS NOT NULL AND due < %s "
                "AND status != 'closed' ORDER BY due ASC LIMIT %s",
                (now, max(1, min(int(limit), 5000))))
            return [{"id": r["id"], "status": r["status"],
                     "assignee": r["assignee"], "note": r["note"],
                     "due": r["due"].isoformat() if r["due"] else None,
                     "title": r["title"], "host": r["host"],
                     "tenant": r["tenant_id"]} for r in cur.fetchall()]

    def cases(self, limit: int = 200, members_cap: int = 60,
              max_alerts: int = 50000, window_seconds: int = 86400,
              tenant: str | None = None) -> list[dict]:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        max_alerts = max(1, min(int(max_alerts), 200000))
        window_seconds = max(0, int(window_seconds))
        events = list(reversed(self.alert_meta_events(limit=max_alerts,
                                                      tenant=tenant)))
        groups: dict[tuple, dict] = {}
        for ev in events:
            d = ev.get("data") or {}
            a = d.get("alert") or {}
            sig = a.get("signature") or "alert"
            host = ev.get("host", "?")
            ev_tenant = str(ev.get("tenant") or self._tenant(tenant))
            bucket = self._case_bucket(ev.get("timestamp"), window_seconds)
            key = (sig, host, bucket, ev_tenant)
            g = groups.get(key)
            if g is None:
                g = groups[key] = {"title": sig, "host": host,
                                   "bucket": bucket, "tenant": ev_tenant,
                                   "count": 0, "first": ev.get("timestamp"),
                                   "last": ev.get("timestamp"),
                                   "severity": "INFO", "members": []}
            g["count"] += 1
            g["last"] = ev.get("timestamp") or g["last"]
            sev = self._sev(a)
            if order[sev] < order[g["severity"]]:
                g["severity"] = sev
            if len(g["members"]) < members_cap:
                g["members"].append({
                    "timestamp": ev.get("timestamp"), "signature": sig,
                    "src": "%s:%s" % (d.get("src_ip", "?"),
                                      d.get("src_port", "")),
                    "dst": "%s:%s" % (d.get("dest_ip", "?"),
                                      d.get("dest_port", "")),
                    "proto": d.get("proto"),
                    "rule": ((a.get("metadata") or {}).get(
                        "sigma_rule") or [None])[0]})
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,status,assignee,note,due,severity,category,"
                "tenant_id,updated FROM case_state")
            states = {r["id"]: r for r in cur.fetchall()}
        for g in groups.values():
            g["id"] = self.case_key(g["title"], g["host"], g["bucket"],
                                    g["tenant"])
            srow = states.get(g["id"])
            g["status"] = srow["status"] if srow else "open"
            g["assignee"] = srow["assignee"] if srow else None
            g["note"] = srow["note"] if srow else None
            g["due"] = srow["due"].isoformat() if srow and srow["due"] else None
            g["alert_severity"] = g["severity"]
            if srow and srow["severity"] in order:
                g["severity"] = srow["severity"]
            g["category"] = srow["category"] if srow else None
            g["case_severity"] = srow["severity"] if srow else None
            g["tenant"] = (srow["tenant_id"] if srow and srow["tenant_id"]
                           else self._tenant(tenant))
            g["updated"] = _iso(srow["updated"]) if srow else None
        return sorted(groups.values(),
                      key=lambda g: (order[g["severity"]], -g["count"]))[:limit]

    def discover_fields(self, limit: int = 400) -> list[dict]:
        with self._cur() as cur:
            cur.execute(
                "WITH recent AS ("
                "  SELECT payload_meta FROM events "
                "  WHERE payload_meta IS NOT NULL "
                "  ORDER BY ts DESC LIMIT 1000"
                ") "
                "SELECT DISTINCT jsonb_object_keys(payload_meta) AS k "
                "FROM recent LIMIT %s", (max(1, int(limit)),))
            keys = [r["k"] for r in cur.fetchall()]
        out = []
        for key in sorted(keys):
            field = _META_INVERSE.get(key, key)
            if field not in [x["name"] for x in out]:
                out.append({"name": field, "types": ["str"]})
        return out

    def case_related(self, case_id: str, window_seconds: int = 86400,
                     limit: int = 50, max_alerts: int = 20_000,
                     tenant: str | None = None) -> dict | None:
        case_id = str(case_id or "").strip()[:64]
        limit = max(1, min(int(limit), 100))
        window_seconds = max(0, int(window_seconds))
        state = self.get_case_state(case_id, tenant=tenant)
        if tenant and state.get("tenant") and state["tenant"] != tenant:
            return None
        title, host = state.get("title"), state.get("host")
        if not host:
            for group in self.cases(limit=500, window_seconds=window_seconds,
                                    tenant=tenant):
                if group.get("id") == case_id:
                    title, host = group.get("title"), group.get("host")
                    break
        if not host:
            return None
        grouped: dict[str, dict] = {}
        for ev in self.alert_meta_events(limit=max_alerts, tenant=tenant):
            data = ev.get("data") or {}
            alert = data.get("alert") or {}
            sig = alert.get("signature") or "alert"
            ev_host = ev.get("host") or "?"
            ev_tenant = str(ev.get("tenant") or self._tenant(tenant))
            bucket = self._case_bucket(ev.get("timestamp"), window_seconds)
            cid = self.case_key(sig, ev_host, bucket, ev_tenant)
            entry = grouped.setdefault(cid, {
                "id": cid, "title": sig, "host": ev_host, "count": 0,
                "entities": {}})
            entry["count"] += 1
            for entity in self._event_entities(ev):
                entry["entities"][entity] = entry["entities"].get(entity, 0) + 1
        current = grouped.get(case_id)
        entities = (current["entities"] if current
                    else {("host", host): 1})
        if current:
            title = title or current["title"]
        related = []
        for cid, entry in grouped.items():
            if cid == case_id:
                continue
            shared = [
                {"type": kind, "value": value,
                 "count": min(entities[(kind, value)],
                              entry["entities"][(kind, value)])}
                for (kind, value) in entities
                if (kind, value) in entry["entities"]]
            if shared:
                related.append({"id": cid, "title": entry["title"],
                                "host": entry["host"], "count": entry["count"],
                                "shared": shared})
        related.sort(key=lambda r: (-len(r["shared"]), -r["count"], r["title"]))
        return {
            "case_id": case_id, "title": title or "case", "host": host,
            "entities": [{"type": kind, "value": value, "count": count}
                         for (kind, value), count in sorted(
                             entities.items(), key=lambda i: (-i[1], i[0]))],
            "related": related[:limit],
        }

    def case_timeline(self, case_id: str, limit: int = 200,
                      window_seconds: int = 86400,
                      tenant: str | None = None) -> dict | None:
        case_id = str(case_id or "").strip()[:64]
        limit = max(1, min(int(limit), 500))
        state = self.get_case_state(case_id, tenant=tenant)
        if tenant and state.get("tenant") and state["tenant"] != tenant:
            return None
        title, host = state.get("title"), state.get("host")
        if not host:
            for group in self.cases(limit=500, window_seconds=window_seconds,
                                    tenant=tenant):
                if group.get("id") == case_id:
                    title, host = group.get("title"), group.get("host")
                    break
        if not host:
            return None
        events = self.query(host=host, limit=limit, tenant=tenant)
        events.reverse()
        return {"case_id": case_id, "title": title or "case",
                "host": host, "events": events}

    # ---- reports -----------------------------------------------------------
    def save_report(self, report: dict, name: str | None = None,
                    tenant: str | None = None) -> int:
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO reports(tenant_id,name,payload) "
                "VALUES (%s,%s,%s::jsonb) RETURNING id",
                (tenant, name or report.get("name")
                 or report.get("repo") or "report",
                 _dump(report)))
            return int(cur.fetchone()["id"])

    def list_reports(self, limit: int = 100,
                     tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,name,payload,created FROM reports "
                "ORDER BY id DESC LIMIT %s", (max(1, int(limit)),))
            rows = cur.fetchall()
        out = []
        for r in rows:
            try:
                payload = r["payload"]
            except (TypeError, ValueError):
                payload = {}
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except json.JSONDecodeError:
                    payload = {}
            counts = self._report_counts(payload or {})
            out.append({"id": r["id"], "name": r["name"],
                        "repo": (payload or {}).get("repo"),
                        "ts": (payload or {}).get("timestamp"),
                        "findings": counts["findings"],
                        "critical": counts["critical"], "high": counts["high"],
                        "medium": counts["medium"], "low": counts["low"],
                        "info": counts["info"],
                        "dependencies": counts["dependencies"],
                        "tenant": self._tenant(tenant),
                        "created": _iso(r["created"])})
        return out

    def get_report(self, report_id: int,
                   tenant: str | None = None) -> dict | None:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,name,payload,created FROM reports WHERE id=%s",
                (int(report_id),))
            row = cur.fetchone()
        if not row:
            return None
        payload = row["payload"]
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                payload = None
        return {"id": row["id"], "name": row["name"],
                "payload": _dump(payload) if payload is not None else None,
                "report": payload, "created": _iso(row["created"]),
                "tenant": self._tenant(tenant)}

    def delete_report(self, report_id: int,
                      tenant: str | None = None) -> bool:
        with self._cur(tenant) as cur:
            cur.execute("DELETE FROM reports WHERE id=%s", (int(report_id),))
            return cur.rowcount > 0

    # ---- saved objects/searches -------------------------------------------
    def save_object(self, type_: str, name: str, payload: dict,
                    tenant: str | None = None) -> int:
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO saved_objects(tenant_id,type,name,payload) "
                "VALUES (%s,%s,%s,%s::jsonb) RETURNING id",
                (tenant, type_, name, _dump(payload)))
            return int(cur.fetchone()["id"])

    def list_objects(self, type_: str | None = None,
                     tenant: str | None = None) -> list[dict]:
        clauses, params = [], []
        if type_:
            clauses.append("type=%s"); params.append(type_)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,type,name,tenant_id AS tenant,created,updated "
                f"FROM saved_objects{where} ORDER BY id DESC", params)
            out = []
            for r in cur.fetchall():
                d = dict(r)
                d["created"] = _iso(d["created"])
                d["updated"] = _iso(d["updated"])
                out.append(d)
            return out

    def get_object(self, oid: int,
                   tenant: str | None = None) -> dict | None:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,type,name,payload,tenant_id AS tenant,created,updated "
                "FROM saved_objects WHERE id=%s", (int(oid),))
            row = cur.fetchone()
        if not row:
            return None
        d = dict(row)
        payload = d["payload"]
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                payload = {}
        d["payload"] = payload
        d["created"] = _iso(d["created"])
        d["updated"] = _iso(d["updated"])
        return d

    def update_object(self, oid: int, payload: dict | None = None,
                      name: str | None = None,
                      tenant: str | None = None) -> bool:
        sets, params = [], []
        if payload is not None:
            sets.append("payload=%s::jsonb"); params.append(_dump(payload))
        if name is not None:
            sets.append("name=%s"); params.append(name)
        if not sets:
            return False
        sets.append("updated=now()")
        with self._cur(tenant) as cur:
            cur.execute(
                f"UPDATE saved_objects SET {', '.join(sets)} WHERE id=%s",
                [*params, int(oid)])
            return cur.rowcount > 0

    def delete_object(self, oid: int,
                      tenant: str | None = None) -> bool:
        with self._cur(tenant) as cur:
            cur.execute("DELETE FROM saved_objects WHERE id=%s", (int(oid),))
            return cur.rowcount > 0

    def save_search(self, name: str, query: str,
                    tenant: str | None = None) -> dict:
        tenant = self._tenant(tenant)
        with self._cur(tenant) as cur:
            self._ensure_tenant(cur, tenant)
            cur.execute(
                "INSERT INTO saved_searches(tenant_id,name,query) "
                "VALUES (%s,%s,%s) RETURNING id,name,query,created",
                (tenant, str(name)[:200], str(query)[:4000]))
            row = dict(cur.fetchone())
        row["created"] = _iso(row["created"])
        row["tenant"] = tenant
        return row

    def list_saved_searches(self,
                            tenant: str | None = None) -> list[dict]:
        with self._cur(tenant) as cur:
            cur.execute(
                "SELECT id,name,query,created,tenant_id AS tenant "
                "FROM saved_searches ORDER BY id DESC")
            out = []
            for r in cur.fetchall():
                d = dict(r)
                d["created"] = _iso(d["created"])
                out.append(d)
            return out

    def delete_saved_search(self, search_id: int,
                            tenant: str | None = None) -> bool:
        with self._cur(tenant) as cur:
            cur.execute("DELETE FROM saved_searches WHERE id=%s",
                        (int(search_id),))
            return cur.rowcount > 0


class PostgresKeyStore:
    """Wrapped tenant DEKs stored in the enterprise ``tenant_keys`` table."""

    def __init__(self, dsn: str):
        import psycopg
        from psycopg.rows import dict_row
        self._conn = psycopg.connect(dsn, row_factory=dict_row,
                                     autocommit=True)
        self._lock = threading.RLock()

    def _set(self, tenant: str) -> None:
        self._conn.execute(
            "SELECT set_config('oculi.tenant_id', %s, false)",
            (str(tenant or "default")[:64],))

    def get(self, tenant: str, key_id: str | None = None):
        from .envelope import WrappedKey
        with self._lock:
            self._set(tenant)
            if key_id:
                cur = self._conn.execute(
                    "SELECT key_id,wrapped_dek FROM tenant_keys "
                    "WHERE tenant_id=%s AND key_id=%s", (tenant, key_id))
            else:
                cur = self._conn.execute(
                    "SELECT key_id,wrapped_dek FROM tenant_keys "
                    "WHERE tenant_id=%s ORDER BY created_at DESC, key_id DESC "
                    "LIMIT 1", (tenant,))
            row = cur.fetchone()
        return (WrappedKey(str(row["key_id"]), bytes(row["wrapped_dek"]))
                if row else None)

    def put(self, tenant: str, key, *, activate: bool = True) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO tenants(id,name) VALUES (%s,%s) "
                "ON CONFLICT (id) DO NOTHING", (tenant, tenant))
            self._set(tenant)
            self._conn.execute(
                "INSERT INTO tenant_keys(tenant_id,key_id,wrapped_dek) "
                "VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (tenant, key.key_id, key.wrapped))

    def activate(self, tenant: str, key_id: str) -> None:
        with self._lock:
            self._set(tenant)
            self._conn.execute(
                "UPDATE tenant_keys SET retired_at=now() "
                "WHERE tenant_id=%s AND key_id<>%s AND retired_at IS NULL",
                (tenant, key_id))

    def key_ids(self, tenant: str) -> list[str]:
        with self._lock:
            self._set(tenant)
            cur = self._conn.execute(
                "SELECT key_id FROM tenant_keys WHERE tenant_id=%s "
                "ORDER BY key_id", (tenant,))
            return [str(r["key_id"]) for r in cur.fetchall()]

    def tenants(self) -> list[str]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT DISTINCT tenant_id FROM tenant_keys ORDER BY tenant_id")
            return [str(r["tenant_id"]) for r in cur.fetchall()]

    def active_key_id(self, tenant: str) -> str | None:
        with self._lock:
            self._set(tenant)
            cur = self._conn.execute(
                "SELECT key_id FROM tenant_keys WHERE tenant_id=%s "
                "AND retired_at IS NULL ORDER BY created_at DESC LIMIT 1",
                (tenant,))
            row = cur.fetchone()
        return str(row["key_id"]) if row else None


def open_storage(cfg: dict) -> Storage:
    """Build the configured storage backend (SQLite or PostgreSQL)."""
    storage_cfg = (cfg or {}).get("storage") or {}
    backend = str(storage_cfg.get("backend", "sqlite")).lower()
    enc_cfg = storage_cfg.get("encryption") or {}
    if backend == "postgres":
        dsn = storage_cfg.get("dsn") or ""
        if not dsn:
            raise RuntimeError("storage.backend=postgres requires storage.dsn")
        if not enc_cfg.get("enabled"):
            raise RuntimeError(
                "storage.backend=postgres requires storage.encryption.enabled")
        store = PostgresKeyStore(dsn)
        envelope = EnvelopeCipher.from_config(enc_cfg, store=store)
        return PostgresStorage(
            dsn, storage_cfg.get("retention_days", 90),
            storage_cfg.get("vacuum_interval_days", 30),
            envelope=envelope, tenant=storage_cfg.get("tenant", "default"),
            backup_dsn=(storage_cfg.get("backup_dsn")
                        or os.environ.get("OCULI_PG_BACKUP_DSN")))
    envelope = (EnvelopeCipher.from_config(enc_cfg)
                if enc_cfg.get("enabled") else None)
    return Storage(
        storage_cfg.get("path", "/var/lib/oculi/events.db"),
        storage_cfg.get("retention_days", 90),
        storage_cfg.get("vacuum_interval_days", 30),
        envelope=envelope)


def ensure_partitions(dsn: str, months_ahead: int = 3) -> list[str]:
    """Create monthly event partitions using a maintenance/admin DSN."""
    import psycopg
    now = datetime.datetime.now(datetime.timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    created = []
    with psycopg.connect(dsn, autocommit=True) as con:
        for offset in range(max(1, int(months_ahead))):
            cur = start
            for _ in range(offset):
                cur = (cur.replace(day=28) + datetime.timedelta(days=4)).replace(day=1)
            if cur.month == 12:
                end = cur.replace(year=cur.year + 1, month=1)
            else:
                end = cur.replace(month=cur.month + 1)
            name = "events_" + cur.strftime("%Y_%m")
            con.execute(
                f"CREATE TABLE IF NOT EXISTS {name} PARTITION OF events "
                f"FOR VALUES FROM ('{cur.date().isoformat()}') "
                f"TO ('{end.date().isoformat()}')")
            # Parent-table grants do not automatically propagate to a new
            # partition.  Without this, direct partition reads as the login
            # role fail even though app queries through the parent succeed.
            con.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO oculi_app")
            created.append(name)
    return created
