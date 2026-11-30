"""``ocelli agent`` — collect, normalize, and ship events.

Collectors (all optional, degrade gracefully):
- continuous: Suricata eve.json, rsyslog, Zeek logs, journald, auditd, nft
- periodic:   gossamer audit, file-integrity monitoring (FIM), security
  configuration assessment (SCA), asset inventory, YARA malware scan

Each collector normalizes to the Ocelli event envelope and ships to ``/ingest``
over TLS (mTLS when a client cert is configured). The Suricata sensor must run
on a *plaintext* vantage point (a managed client's own NIC, not a monitor
radio).
"""
from __future__ import annotations

import hashlib
import json
import socket
import ssl
import subprocess
import time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError

from . import config
from . import collectors
from .gossamer import audit_report_to_events
from .init import default_config_dir


class Shipper:
    """Posts normalized events to the Ocelli server over TLS."""

    def __init__(self, server_url: str, tls: dict | None = None):
        self.server_url = server_url.rstrip("/")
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
        req = Request(
            f"{self.server_url}/ingest",
            data=data,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urlopen(req, context=self.ctx, timeout=5) as resp:
                return resp.status == 200
        except URLError:
            return False


def run_gossamer_audit(repo: str = ".") -> dict | None:
    """Run ``gossamer audit --json``; return the report or None if unavailable."""
    try:
        proc = subprocess.run(
            ["gossamer", "audit", "--json", "--repo", repo],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def _interval(cfg, default: int) -> int:
    if isinstance(cfg, dict):
        return int(cfg.get("interval", default))
    return default


def _build_periodic(c: dict, host: str) -> list[tuple[str, int, callable]]:
    """Return [(name, interval_seconds, func -> list[events])]."""
    periodic: list[tuple[str, int, callable]] = []

    gc = c.get("gossamer")
    if gc and (not isinstance(gc, dict) or gc.get("enabled", True)):
        repo = gc.get("repo", ".") if isinstance(gc, dict) else "."
        def _gossamer():
            report = run_gossamer_audit(repo)
            return audit_report_to_events(report, host) if report else []
        periodic.append(("gossamer", _interval(gc, 3600), _gossamer))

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
    """Return [(name, envelope-generator)] for continuous collectors."""
    streams: list[tuple[str, callable]] = []
    if c.get("suricata_eve"):
        streams.append(("suricata", collectors.suricata_stream(c["suricata_eve"], host)))
    if c.get("rsyslog"):
        streams.append(("rsyslog", collectors.syslog_stream(c["rsyslog"], host)))
    if c.get("zeek"):
        streams.append(("zeek", collectors.zeek(c["zeek"], host)))
    if c.get("journald"):
        streams.append(("journald", collectors.journald(host)))
    if c.get("auditd"):
        streams.append(("auditd", collectors.auditd(c["auditd"], host)))
    if c.get("nft"):
        streams.append(("nft", collectors.nft(c["nft"], host)))
    return streams


def run(config_path: str) -> None:
    cfg = config.load(config_path)
    host = cfg.get("host", socket.gethostname())
    shipper = Shipper(cfg.get("server_url", "https://127.0.0.1:8443"), cfg.get("tls"))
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
    batch: list[dict] = []

    def flush():
        nonlocal batch
        if batch and shipper.send(batch):
            batch = []

    while True:
        for name, interval, fn in periodic:
            if time.time() - last_run[name] >= interval:
                last_run[name] = time.time()
                try:
                    batch.extend(fn())
                except Exception:
                    pass  # a failing collector must not take down the agent
                flush()

        for name, stream in streams:
            for ev in stream:
                batch.append(ev)
                if len(batch) >= 50:
                    flush()

        flush()
        time.sleep(1)
