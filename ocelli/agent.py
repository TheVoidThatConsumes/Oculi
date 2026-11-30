"""``ocelli agent`` — collect, normalize, and ship events.

Collectors (all optional, degrade gracefully):
- Suricata eve.json (the sensor — must run on a *plaintext* vantage point,
  e.g. a managed client's own NIC, not a monitor radio)
- rsyslog text log
- journald / auditd / nft (placeholders wired through the same shipper)

Each collector normalizes to the Ocelli event envelope and POSTs to
``/ingest`` over TLS (mTLS when a client cert is configured).
"""
from __future__ import annotations

import json
import socket
import ssl
import subprocess
import time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError

from . import config
from .gossamer import audit_report_to_events

# Suricata event types that carry security signal. `stats` is dropped to avoid
# flooding retention with per-interval counters.
KEEP_EVENT_TYPES = {
    "alert", "anomaly", "dns", "http", "tls", "ssh", "flow",
    "smtp", "ftp", "smb", "dcerpc", "ike", "krb5", "dhcp", "fileinfo",
}


class Shipper:
    """Posts normalized events to the Ocelli server."""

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


def follow(path: str | Path):
    """Yield new lines appended to a file (tail -f semantics)."""
    p = Path(path)
    if not p.exists():
        yield from ()
        return
    with p.open() as f:
        f.seek(0, 2)  # start at end; only new events
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            yield line


def normalize_suricata(raw: str, host: str) -> dict | None:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None
    et = obj.get("event_type")
    if et not in KEEP_EVENT_TYPES:
        return None
    return {
        "event_type": et,
        "timestamp": obj.get("timestamp"),
        "source": "suricata",
        "host": host,
        "id": obj.get("flow_id") or obj.get("alert", {}).get("signature_id"),
        "data": obj,
    }


def normalize_syslog(raw: str, host: str) -> dict | None:
    raw = raw.rstrip("\n")
    if not raw:
        return None
    return {
        "event_type": "syslog",
        "timestamp": None,  # filled by caller
        "source": "rsyslog",
        "host": host,
        "data": {"message": raw},
    }


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run_gossamer_audit(repo: str = ".") -> dict | None:
    """Run ``gossamer audit --json`` and return the report, or None if the
    suite is unavailable or fails. Ocelli never hard-fails on a missing
    suite member — same degrade-gracefully rule as gossamer itself."""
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


def run(config_path: str) -> None:
    cfg = config.load(config_path)
    host = cfg.get("host", socket.gethostname())
    shipper = Shipper(cfg.get("server_url", "https://127.0.0.1:8443"), cfg.get("tls"))
    collectors = cfg.get("collectors", {})

    eve_path = collectors.get("suricata_eve")
    syslog_path = collectors.get("rsyslog")
    gossamer_cfg = collectors.get("gossamer") or {}

    generators = []
    if eve_path:
        generators.append(
            ("suricata", follow(eve_path), normalize_suricata)
        )
    if syslog_path:
        generators.append(("rsyslog", follow(syslog_path), normalize_syslog))

    gossamer_enabled = bool(gossamer_cfg.get("enabled", True))
    gossamer_repo = gossamer_cfg.get("repo", ".")
    gossamer_interval = int(gossamer_cfg.get("interval", 3600))
    last_gossamer = 0.0

    if not generators and not gossamer_enabled:
        print("no collectors configured — nothing to do. Set a collector in agent config.")
        return

    print(f"ocelli agent running (host={host}), shipping to {cfg.get('server_url')}")
    batch: list[dict] = []
    while True:
        # Supply-chain findings via gossamer (periodic, degrade-gracefully).
        if gossamer_enabled and (time.time() - last_gossamer) >= gossamer_interval:
            last_gossamer = time.time()
            report = run_gossamer_audit(gossamer_repo)
            if report:
                batch.extend(audit_report_to_events(report, host))

        for name, gen, norm in generators:
            for line in gen:
                ev = norm(line, host)
                if ev is None:
                    continue
                if ev.get("timestamp") is None:
                    ev["timestamp"] = _now()
                batch.append(ev)
                if len(batch) >= 50:
                    if shipper.send(batch):
                        batch = []
        if batch:
            if shipper.send(batch):
                batch = []
        time.sleep(1)
