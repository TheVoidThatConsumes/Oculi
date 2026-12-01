"""``ocelli agent`` — collect, normalize, and ship events.

Collectors (all optional, degrade gracefully):
- continuous: Suricata eve.json, rsyslog, Zeek logs, journald, auditd, nft
- periodic:   file-integrity monitoring (FIM), security
  configuration assessment (SCA), asset inventory, YARA malware scan

Each collector normalizes to the Ocelli event envelope and ships to ``/ingest``
over TLS (mTLS when a client cert is configured). The Suricata sensor must run
on a *plaintext* vantage point (a managed client's own NIC, not a monitor
radio).
"""
from __future__ import annotations

import hashlib
import json
import queue
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError

from . import config
from . import collectors
from .init import default_config_dir


class Shipper:
    """Posts normalized events to the Ocelli server over TLS."""

    def __init__(self, server_url: str, tls: dict | None = None,
                 token: str | None = None):
        self.server_url = server_url.rstrip("/")
        self.token = token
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
                return resp.status == 200
        except (URLError, TimeoutError, OSError):
            # A slow/busy server must not kill the agent; keep the batch and
            # retry after the next collect cycle.
            return False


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

    mc = c.get("malware")
    if isinstance(mc, dict) and mc.get("paths") and mc.get("yara_rules"):
        paths = mc["paths"]
        rules = mc["yara_rules"]
        def _malware():
            return collectors.malware(paths, rules, host)
        periodic.append(("malware", _interval(mc, 86400), _malware))

    return periodic


def _build_streams(c: dict, host: str) -> list[tuple[str, callable]]:
    """Return [(name, generator-factory)] for continuous collectors.

    Each entry is a *callable* that returns a fresh generator, so a collector
    can be restarted (e.g. after its source rotates or its tool exits) without
    tearing down the whole agent.
    """
    streams: list[tuple[str, callable]] = []
    if c.get("suricata_eve"):
        path = c["suricata_eve"]
        streams.append(("suricata", lambda path=path: collectors.suricata_stream(path, host)))
    if c.get("rsyslog"):
        path = c["rsyslog"]
        include = c.get("rsyslog_include")
        exclude = c.get("rsyslog_exclude")
        streams.append(("rsyslog", lambda path=path, include=include, exclude=exclude:
                        collectors.syslog_stream(path, host, include, exclude)))
    if c.get("zeek"):
        path = c["zeek"]
        streams.append(("zeek", lambda path=path: collectors.zeek(path, host)))
    if c.get("journald"):
        include = c.get("journald_include")
        exclude = c.get("journald_exclude")
        max_priority = c.get("journald_max_priority")
        streams.append(("journald", lambda include=include, max_priority=max_priority, exclude=exclude:
                        collectors.journald(host, include, max_priority, exclude)))
    if c.get("auditd"):
        path = c["auditd"]
        streams.append(("auditd", lambda path=path: collectors.auditd(path, host)))
    if c.get("nft"):
        path = c["nft"]
        streams.append(("nft", lambda path=path: collectors.nft(path, host)))
    return streams


def run(config_path: str) -> None:
    cfg = config.load(config_path)
    host = cfg.get("host", socket.gethostname())
    shipper = Shipper(cfg.get("server_url", "https://127.0.0.1:8443"),
                      cfg.get("tls"), cfg.get("auth_token"))
    c = cfg.get("collectors", {})

    streams = _build_streams(c, host)
    periodic = _build_periodic(c, host)

    if not streams and not periodic:
        print("no collectors configured — nothing to do. Set a collector in agent config.")
        return

    print(f"ocelli agent running (host={host}), shipping to {cfg.get('server_url')}")
    print(f"  continuous: {', '.join(n for n, _ in streams) or 'none'}")
    print(f"  periodic:   {', '.join(n for n, _, _ in periodic) or 'none'}")

    last_run = {name: 0.0 for name, _, _ in periodic}

    # One queue feeds a single sender. Bounded so a long server outage applies
    # backpressure to the collectors instead of growing memory without limit.
    events: queue.Queue = queue.Queue(maxsize=10000)

    def stream_worker(name: str, factory: callable) -> None:
        while True:
            try:
                for ev in factory():
                    events.put(ev)
            except Exception as exc:  # a single collector must not kill the agent
                print(f"  collector {name} stopped: {exc}")
            time.sleep(2)

    def send_worker() -> None:
        while True:
            batch = [events.get()]
            while len(batch) < 50:
                try:
                    batch.append(events.get_nowait())
                except queue.Empty:
                    break
            while not shipper.send(batch):
                time.sleep(2)

    for name, factory in streams:
        threading.Thread(
            target=stream_worker, args=(name, factory),
            name=f"ocelli-{name}", daemon=True,
        ).start()
    threading.Thread(target=send_worker, name="ocelli-shipper", daemon=True).start()

    while True:
        for name, interval, fn in periodic:
            if time.time() - last_run[name] >= interval:
                last_run[name] = time.time()
                try:
                    for ev in fn():
                        events.put(ev)
                except Exception:
                    pass  # a failing collector must not take down the agent
        time.sleep(1)
