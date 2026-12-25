"""``oculi agent`` — collect, normalize, and ship events.

Collectors (all optional, degrade gracefully):
- continuous: Suricata eve.json, rsyslog, Zeek logs, journald, auditd, nft
- periodic:   file-integrity monitoring (FIM), security
  configuration assessment (SCA), asset inventory, YARA malware scan

Each collector normalizes to the Oculi event envelope and ships to ``/ingest``
over TLS (mTLS when a client cert is configured). The Suricata sensor must run
on a *plaintext* vantage point (a managed client's own NIC, not a monitor
radio).
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import random
import secrets
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from . import __version__
from . import config
from . import collectors
from .init import default_config_dir, secure_tls_permissions


class PermanentSendError(RuntimeError):
    """The server refused this batch; retrying it forever cannot help."""


class Shipper:
    """Posts normalized events to the Oculi server over TLS."""

    def __init__(self, server_url: str, tls: dict | None = None,
                 token: str | None = None, dead_letter_path: str | Path | None = None):
        self.server_url = server_url.rstrip("/")
        parsed = urlparse(self.server_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"server_url must be http(s), got {server_url!r}")
        if parsed.scheme == "http" and parsed.hostname not in (
                "localhost", "127.0.0.1", "::1"):
            raise ValueError(
                "server_url must use HTTPS outside loopback; the server "
                "rejects plaintext ingest")
        self.token = token
        self.dead_letter_path = Path(dead_letter_path) if dead_letter_path else None
        self.ctx = ssl.create_default_context()
        tls = tls or {}
        if tls.get("ca"):
            self.ctx.load_verify_locations(tls["ca"])
        if tls.get("cert") and tls.get("key"):
            self.ctx.load_cert_chain(tls["cert"], tls["key"])

    def send(self, events: list[dict]) -> bool:
        if not events:
            return True
        data = json.dumps(events).encode()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = Request(f"{self.server_url}/ingest", data=data, headers=headers)
        try:
            with urlopen(req, context=self.ctx, timeout=5) as resp:
                raw = resp.read()
                if resp.status != 200:
                    if 400 <= resp.status < 500 and resp.status not in (408, 429):
                        raise PermanentSendError(f"server returned HTTP {resp.status}")
                    return False
                result = {}
                if raw:
                    try:
                        result = json.loads(raw)
                    except json.JSONDecodeError:
                        result = {}
                if isinstance(result, dict):
                    rejected = result.get("rejected") or []
                    if rejected:
                        try:
                            accepted = int(result.get("accepted") or 0)
                        except (TypeError, ValueError):
                            accepted = 0
                        print(f"  server rejected {len(rejected)} event(s): "
                              f"{str(rejected[:1])[:200]}")
                        if accepted <= 0:
                            raise PermanentSendError(
                                f"server rejected all {len(rejected)} event(s)"
                            )
                return True
        except HTTPError as exc:
            # 4xx (except timeout/rate-limit) is a permanent schema/auth
            # failure.  Retrying the same bytes forever would wedge the agent.
            if 400 <= exc.code < 500 and exc.code not in (408, 429):
                raise PermanentSendError(f"server returned HTTP {exc.code}") from exc
            return False
        except (URLError, TimeoutError, OSError, ValueError):
            # Network, TLS, or transient server failure: keep the batch and
            # retry with backoff.
            return False

    def dead_letter(self, events: list[dict], reason) -> None:
        """Persist a permanently rejected batch instead of silently dropping it."""
        if not self.dead_letter_path:
            return
        p = self.dead_letter_path
        p.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "error": str(reason)[:500],
            "events": events,
        }
        fd = os.open(p, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(p, 0o600)
        except OSError:
            pass


class Spool:
    """Durable, bounded on-disk queue for batches during server outages.

    One JSON file == one batch.  Files are written atomically and only deleted
    after a successful send, so an agent restart does not lose queued events.
    The byte cap keeps a long outage from filling the endpoint's disk; when the
    cap is reached the agent falls back to in-memory backpressure.
    """

    def __init__(self, path: str | Path, max_bytes: int = 256 * 1024 * 1024):
        self.path = Path(path)
        self.max_bytes = max(0, int(max_bytes))
        self.path.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path, 0o700)
        except OSError:
            pass
        self._bytes = 0
        for p in self._files():
            try:
                self._bytes += p.stat().st_size
            except OSError:
                pass

    def _files(self) -> list[Path]:
        try:
            return sorted(p for p in self.path.glob("batch-*.json") if p.is_file())
        except OSError:
            return []

    def count(self) -> int:
        return len(self._files())

    def size(self) -> int:
        return self._bytes

    def put(self, events: list[dict]) -> bool:
        payload = json.dumps(events, separators=(",", ":")).encode()
        if len(payload) > self.max_bytes:
            return False
        if self._bytes + len(payload) > self.max_bytes:
            return False
        name = (f"batch-{time.time_ns():020d}-{os.getpid()}-"
                f"{secrets.token_hex(4)}.json")
        final = self.path / name
        tmp = self.path / f".tmp-{name}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(tmp, final)
            os.chmod(final, 0o600)
            self._bytes += len(payload)
            return True
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
            return False

    def batches(self):
        for p in self._files():
            try:
                data = json.loads(p.read_text())
            except (OSError, json.JSONDecodeError):
                # A corrupt spool file cannot ever be replayed.  Remove it so
                # the queue cannot wedge forever.
                self.remove(p)
                continue
            if not isinstance(data, list):
                self.remove(p)
                continue
            yield p, data

    def remove(self, path: Path) -> None:
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        try:
            path.unlink()
            self._bytes = max(0, self._bytes - size)
        except OSError:
            pass


def stamp_event(ev, host: str, sensor_id: str | None = None):
    """Add the fields every producer must declare for strict ingest.

    A stable id makes retries idempotent; the schema version is the contract
    version this agent speaks. Both are only filled when the collector did not
    provide them.
    """
    if not isinstance(ev, dict):
        return ev
    if sensor_id:
        ev.setdefault("sensor_id", sensor_id)
    ev.setdefault("schema_version", 1)
    if not ev.get("id"):
        ev["id"] = f"agent:{host}:{secrets.token_hex(16)}"
    return ev


def _heartbeat(host: str, spool: Spool, queue_depth: int,
               streams: list[str], periodic: list[str],
               interval: int, now: float | None = None,
               sensor_id: str | None = None) -> dict:
    """Build a stable, low-volume agent liveness event."""
    now = time.time() if now is None else now
    interval = max(1, int(interval))
    event = {
        "event_type": "health",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "source": "oculi-agent",
        "host": host,
        # One event per interval bucket, so a restart or retry does not create
        # a duplicate health row for the same window.
        "id": f"oculi-agent:{host}:{int(now) // interval}",
        "data": {
            "status": "ok",
            "health": {
                "version": __version__,
                "spool_batches": spool.count(),
                "spool_bytes": spool.size(),
                "queue_depth": queue_depth,
                "streams": sorted(streams),
                "periodic": sorted(periodic),
                "heartbeat_interval_s": interval,
            },
        },
    }
    if sensor_id:
        event["sensor_id"] = sensor_id
        event["id"] = f"oculi-agent:{host}:{sensor_id}:{int(now) // interval}"
    return event


def _interval(cfg, default: int) -> int:
    if isinstance(cfg, dict):
        return int(cfg.get("interval", default))
    return default


def _build_periodic(c: dict, host: str) -> list[tuple[str, int, callable]]:
    """Return [(name, interval_seconds, func -> list[events])]."""
    periodic: list[tuple[str, int, callable]] = []

    fc = c.get("fim")
    if isinstance(fc, dict) and fc.get("paths"):
        paths = fc["paths"]
        # Scope the baseline to the watched paths so changing config doesn't
        # emit spurious "removed" events for files outside the new watch set.
        key = hashlib.sha256("|".join(sorted(str(p) for p in paths)).encode()).hexdigest()[:12]
        state = Path(fc.get("state", default_config_dir() / f"fim-{key}.json"))
        def _fim():
            return collectors.fim(paths, state, host)
        periodic.append(("fim", _interval(fc, 3600), _fim))

    sc = c.get("sca")
    if sc:
        checks = sc.get("checks") if isinstance(sc, dict) else sc
        def _sca():
            return collectors.sca(checks, host)
        periodic.append(("sca", _interval(sc, 3600), _sca))

    ic = c.get("inventory")
    if ic:
        def _inventory():
            return collectors.inventory(host)
        periodic.append(("inventory", _interval(ic, 86400), _inventory))

    lc = c.get("lan_inventory")
    if lc:
        settings = lc if isinstance(lc, dict) else {}
        lease_paths = [str(x) for x in (settings.get("leases") or [])]

        def _lan():
            texts = []
            for lease in lease_paths:
                try:
                    texts.append(Path(lease).read_text(errors="replace"))
                except OSError:
                    pass
            return collectors.lan_inventory(host, lease_texts=texts)

        periodic.append(("lan_inventory", _interval(lc, 300), _lan))

    mc = c.get("malware")
    if isinstance(mc, dict) and mc.get("paths") and mc.get("yara_rules"):
        paths = mc["paths"]
        rules = mc["yara_rules"]
        def _malware():
            return collectors.malware(paths, rules, host)
        periodic.append(("malware", _interval(mc, 86400), _malware))

    return periodic


def _tail_state(state_dir, name: str, path) -> Path | None:
    if not state_dir:
        return None
    key = hashlib.sha256(str(path).encode()).hexdigest()[:16]
    return Path(state_dir) / f"{name}-{key}.json"


def _suricata_sources(value) -> list[tuple[str, str | None]]:
    """Accept one eve path, a list, or [{path, sensor_id}, ...]."""
    if isinstance(value, str):
        return [(value, None)] if value else []
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        return []
    out: list[tuple[str, str | None]] = []
    for item in value:
        if isinstance(item, str):
            path, sid = item, None
        elif isinstance(item, dict):
            path, sid = item.get("path"), item.get("sensor_id")
        else:
            continue
        if not path:
            continue
        sid = str(sid).strip()[:64] if sid else None
        out.append((str(path), sid))
    return out


def _build_streams(c: dict, host: str,
                   state_dir: str | Path | None = None) -> list[tuple[str, callable]]:
    """Return [(name, generator-factory)] for continuous collectors.

    Each entry is a *callable* that returns a fresh generator, so a collector
    can be restarted (e.g. after its source rotates or its tool exits) without
    tearing down the whole agent.  File-backed streams persist their tail
    offset under ``state_dir`` so an agent restart does not miss log lines.
    """
    streams: list[tuple[str, callable]] = []
    for idx, (path, sid) in enumerate(_suricata_sources(c.get("suricata_eve"))):
        name = "suricata" if idx == 0 else f"suricata-{idx + 1}"
        cp = _tail_state(state_dir, name, path)

        def _factory(path=path, sid=sid, cp=cp):
            def _gen():
                for ev in collectors.suricata_stream(path, host, cp):
                    if sid and isinstance(ev, dict):
                        ev.setdefault("sensor_id", sid)
                    yield ev
            return _gen()
        streams.append((name, _factory))
    if c.get("rsyslog"):
        path = c["rsyslog"]
        include = c.get("rsyslog_include")
        exclude = c.get("rsyslog_exclude")
        cp = _tail_state(state_dir, "rsyslog", path)
        streams.append(("rsyslog", lambda path=path, include=include, exclude=exclude, cp=cp:
                        collectors.syslog_stream(path, host, include, exclude, cp)))
    if c.get("zeek"):
        path = c["zeek"]
        cp = _tail_state(state_dir, "zeek", path)
        streams.append(("zeek", lambda path=path, cp=cp:
                        collectors.zeek(path, host, state_file=cp)))
    if c.get("journald"):
        include = c.get("journald_include")
        exclude = c.get("journald_exclude")
        max_priority = c.get("journald_max_priority")
        streams.append(("journald", lambda include=include, max_priority=max_priority, exclude=exclude:
                        collectors.journald(host, include, max_priority, exclude)))
    if c.get("auditd"):
        audit_cfg = c["auditd"]
        if isinstance(audit_cfg, dict):
            path = audit_cfg.get("path") or "/var/log/audit/audit.log"
            include_keys = audit_cfg.get("include_keys") or []
        else:
            path = audit_cfg
            include_keys = []
        cp = _tail_state(state_dir, "auditd", path)
        streams.append(("auditd", lambda path=path, cp=cp,
                        include_keys=include_keys:
                        collectors.auditd(
                            path, host, cp, include_keys=include_keys,
                            exclude_pids={str(os.getpid())},
                            exclude_comms={"oculi-auditd",
                                           "oculi-suricata"})))
    if c.get("nft"):
        path = c["nft"]
        cp = _tail_state(state_dir, "nft", path)
        streams.append(("nft", lambda path=path, cp=cp:
                        collectors.nft(path, host, cp)))
    return streams


def run(config_path: str) -> None:
    cfg = config.load(config_path)
    version = config.version_of(cfg)
    if version > config.SCHEMA_VERSION:
        raise SystemExit(
            f"oculi: config schema {version} is newer than this build "
            f"({config.SCHEMA_VERSION}); upgrade Oculi")
    if version < config.SCHEMA_VERSION:
        print(f"oculi: config schema {version} is older than "
              f"{config.SCHEMA_VERSION}; run `oculi config migrate`")
    host = cfg.get("host", socket.gethostname())
    sensor_id = str(cfg.get("sensor_id") or "").strip() or None
    failed_file = cfg.get("failed_events_file")
    if not failed_file:
        failed_file = Path(config_path).with_name("failed-events.jsonl")
    spool_dir = cfg.get("spool_dir") or Path(config_path).with_name("spool")
    spool = Spool(spool_dir, cfg.get("spool_max_bytes", 256 * 1024 * 1024))
    agent_tls = cfg.get("tls") or {}
    secure_tls_permissions(agent_tls)
    if agent_tls.get("ca") and agent_tls.get("ca_sha256"):
        from .trust import verify_pin
        try:
            verify_pin(agent_tls["ca"], agent_tls["ca_sha256"])
        except Exception as exc:
            raise SystemExit(
                f"oculi agent: refusing to start with a changed CA: {exc}. "
                "Restore the CA or update the pin after an explicit rotation."
            )
    shipper = Shipper(cfg.get("server_url", "https://127.0.0.1:6969"),
                      agent_tls, cfg.get("auth_token"),
                      dead_letter_path=failed_file)
    c = cfg.get("collectors", {})
    tail_state_dir = cfg.get("tail_state_dir") or Path(config_path).with_name("tail-state")

    streams = _build_streams(c, host, tail_state_dir)
    periodic = _build_periodic(c, host)

    if not streams and not periodic:
        print("no collectors configured — nothing to do. Set a collector in agent config.")
        return

    print(f"oculi agent running (host={host}, sensor_id={sensor_id or 'unset'}), "
          f"shipping to {cfg.get('server_url')}")
    print(f"  continuous: {', '.join(n for n, _ in streams) or 'none'}")
    print(f"  periodic:   {', '.join(n for n, _, _ in periodic) or 'none'}")
    pending = spool.count()
    if pending:
        print(f"  spool:      {pending} pending batch(es) at {spool.path}")

    last_run = {name: 0.0 for name, _, _ in periodic}
    heartbeat_interval = max(1, int(cfg.get("heartbeat_interval", 60)))
    last_heartbeat = 0.0

    # One queue feeds a single sender. Bounded so a long server outage applies
    # backpressure to the collectors instead of growing memory without limit.
    events: queue.Queue = queue.Queue(maxsize=10000)

    def stamp(ev):
        return stamp_event(ev, host, sensor_id)

    def stream_worker(name: str, factory: callable) -> None:
        backoff = 2.0
        while True:
            try:
                for ev in factory():
                    events.put(stamp(ev))
                # A clean run (periodic collector returned its batch) resets
                # the backoff to the normal 2s poll interval.
                backoff = 2.0
            except Exception as exc:  # a single collector must not kill the agent
                print(f"  collector {name} stopped: {exc}")
                # A missing/broken source must not be re-opened every 2s
                # forever; back off to 60s and recover when it returns.
                backoff = min(backoff * 2, 60.0)
            time.sleep(backoff)

    def drain_spool() -> bool:
        """Replay spooled batches oldest-first; stop at the first outage."""
        for path, batch in spool.batches():
            try:
                if not shipper.send(batch):
                    return False
            except PermanentSendError as exc:
                shipper.dead_letter(batch, exc)
                print(f"  dropping rejected spooled batch "
                      f"({len(batch)} events): {exc}")
            spool.remove(path)
        return True

    def send_worker() -> None:
        delay = 2.0
        down = False
        retry_at = 0.0
        while True:
            # Durable spool first: during an outage these are the oldest
            # events and must not be overtaken by new traffic.  While the
            # server is down, keep consuming new batches into the spool rather
            # than stalling the collectors at the first failed batch.
            if spool.count() and (not down or time.monotonic() >= retry_at):
                if drain_spool():
                    down = False
                    delay = 2.0
                else:
                    down = True
                    retry_at = time.monotonic() + delay
                    print(f"  server unavailable; {spool.count()} spooled "
                          f"batch(es) pending, retrying in {delay:.0f}s")

            try:
                batch = [events.get(timeout=delay if down else None)]
            except queue.Empty:
                continue
            while len(batch) < 50:
                try:
                    batch.append(events.get_nowait())
                except queue.Empty:
                    break
            try:
                if shipper.send(batch):
                    down = False
                    delay = 2.0
                    continue
            except PermanentSendError as exc:
                # A poisoned/permanently-rejected batch must not block all
                # later events.  Persist it for inspection before moving on.
                shipper.dead_letter(batch, exc)
                print(f"  dropping rejected batch ({len(batch)} events): {exc}")
                continue

            if spool.put(batch):
                down = True
                retry_at = time.monotonic() + delay
                print(f"  server unavailable; spooled {len(batch)} event(s)")
                continue

            # Spool is full: keep this batch in memory and retry with
            # backoff, which applies backpressure to the collectors.
            while True:
                try:
                    if shipper.send(batch):
                        delay = 2.0
                        break
                except PermanentSendError as exc:
                    shipper.dead_letter(batch, exc)
                    print(f"  dropping rejected batch ({len(batch)} events): {exc}")
                    break
                print(f"  server unavailable and spool is full; "
                      f"retrying in {delay:.0f}s")
                time.sleep(delay + random.uniform(0, delay * 0.25))
                delay = min(delay * 2, 60.0)

    for name, factory in streams:
        threading.Thread(
            target=stream_worker, args=(name, factory),
            name=f"oculi-{name}", daemon=True,
        ).start()
    threading.Thread(target=send_worker, name="oculi-shipper", daemon=True).start()

    while True:
        now = time.time()
        if now - last_heartbeat >= heartbeat_interval:
            last_heartbeat = now
            try:
                events.put_nowait(stamp(_heartbeat(
                    host, spool, events.qsize(),
                    [n for n, _ in streams], [n for n, _, _ in periodic],
                    heartbeat_interval, now, sensor_id,
                )))
            except queue.Full:
                pass
        for name, interval, fn in periodic:
            if now - last_run[name] >= interval:
                last_run[name] = now
                try:
                    for ev in fn():
                        events.put(stamp(ev))
                except Exception:
                    pass  # a failing collector must not take down the agent
        time.sleep(1)
