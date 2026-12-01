"""Collectors for ``ocelli agent``.

Each collector normalizes its source to an Ocelli event envelope. Collectors
fall into two kinds:

- **Continuous** — tail a file/stream and yield events as they arrive.
- **Periodic** — run on a schedule and return a batch of events per run.

Every collector is optional and degrades gracefully: a missing tool, file, or
dependency produces no events (or a quiet skip), never a crash. Collectors that
rely on a platform-specific facility (journald, auditd, nft) no-op where it is
unavailable.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import time
from pathlib import Path
from typing import Iterator

# Suricata event types that carry security signal. `stats` is dropped to avoid
# flooding retention with per-interval counters.
KEEP_EVENT_TYPES = {
    "alert", "anomaly", "dns", "http", "tls", "ssh", "flow",
    "smtp", "ftp", "smb", "dcerpc", "ike", "krb5", "dhcp", "fileinfo",
}

ZEK_LOG_TYPES = {
    "conn": "flow",
    "dns": "dns",
    "http": "http",
    "ssl": "tls",
    "ssh": "ssh",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------

def follow(path: str | Path) -> Iterator[str]:
    """Yield new lines appended to a file (tail -f semantics).

    Survives log rotation (reopens a file with a new inode and reads it from
    the start) and in-place truncation (seeks back to 0), so a daily Suricata
    or syslog rotation does not silently stop the agent.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        return
    f = p.open(errors="replace")
    f.seek(0, 2)  # start at end; only new events
    inode = os.fstat(f.fileno()).st_ino
    try:
        while True:
            line = f.readline()
            if line:
                yield line
                continue
            time.sleep(0.2)
            try:
                st = p.stat()
            except FileNotFoundError:
                continue  # rotated away; wait for the replacement
            if st.st_ino != inode:
                f.close()
                f = p.open(errors="replace")  # new file: read from its start
                inode = os.fstat(f.fileno()).st_ino
            elif st.st_size < f.tell():
                f.seek(0)  # truncated in place
    finally:
        f.close()


def _envelope(event_type: str, source: str, host: str, data: dict) -> dict:
    return {
        "event_type": event_type,
        "timestamp": _now(),
        "source": source,
        "host": host,
        "data": data,
    }


# --------------------------------------------------------------------------
# continuous collectors
# --------------------------------------------------------------------------

def suricata(raw: str, host: str) -> dict | None:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None
    et = obj.get("event_type")
    if et not in KEEP_EVENT_TYPES:
        return None
    fid = obj.get("flow_id") or (obj.get("alert", {}) or {}).get("signature_id")
    ts = obj.get("timestamp")
    if isinstance(ts, str):
        # Suricata emits +0100; RFC3339 (and the event schema) wants +01:00.
        ts = re.sub(r"([+-][0-9]{2})([0-9]{2})$", r"\1:\2", ts)
    ev = {
        "event_type": et,
        "timestamp": ts,
        "source": "suricata",
        "host": host,
        "data": obj,
    }
    # The envelope's `id` is a string; Suricata's flow_id/signature_id are ints.
    if fid is not None:
        ev["id"] = str(fid)
    return ev


def syslog(raw: str, host: str, include: str | None = None,
           exclude: str | None = None) -> dict | None:
    raw = raw.rstrip("\n")
    if not raw:
        return None
    if exclude and re.search(exclude, raw, re.I):
        return None
    if include and not re.search(include, raw, re.I):
        return None
    return _envelope("syslog", "rsyslog", host, {"message": raw})


def suricata_stream(path: str | Path, host: str) -> Iterator[dict]:
    """Tail a Suricata eve.json and yield normalized events."""
    for raw in follow(path):
        ev = suricata(raw, host)
        if ev is not None:
            yield ev


def syslog_stream(path: str | Path, host: str, include: str | None = None,
                  exclude: str | None = None) -> Iterator[dict]:
    """Tail a syslog text file and yield normalized events."""
    for raw in follow(path):
        ev = syslog(raw, host, include, exclude)
        if ev is not None:
            yield ev


def _parse_zeek_fields(path: Path) -> dict[str, int]:
    """Map Zeek column name -> index from a ``#fields`` header line."""
    with path.open(errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                return {name: i for i, name in enumerate(fields)}
            if not line.startswith("#"):
                break
    return {}


def zeek(log_dir: str | Path, host: str) -> Iterator[dict]:
    """Tail a Zeek log directory and normalize new TSV rows.

    Maps conn/dns/http/ssl/ssh logs to flow/dns/http/tls/ssh event types.
    """
    log_dir = Path(log_dir)
    if not log_dir.is_dir():
        return

    watched: dict[str, object] = {}
    for name, _et in ZEK_LOG_TYPES.items():
        for suffix in ("", ".log"):
            p = log_dir / f"{name}{suffix}"
            if p.is_file():
                watched[str(p)] = p

    while True:
        produced = False
        for key, path in list(watched.items()):
            p = Path(key)
            if not p.exists():
                continue
            fields = _parse_zeek_fields(p)
            if not fields:
                continue
            offset = watched[p] if isinstance(watched[p], int) else None
            with p.open(errors="replace") as f:
                if offset is not None:
                    f.seek(offset)
                else:
                    f.seek(0, 2)  # start at end on first sight
                for line in f:
                    if line.startswith("#"):
                        continue
                    row = line.rstrip("\n").split("\t")
                    if not row:
                        continue
                    et = ZEK_LOG_TYPES.get(p.stem.rstrip(".log"), "flow")
                    data = {name: row[i] for name, i in fields.items() if i < len(row)}
                    yield _envelope(et, "zeek", host, data)
                watched[p] = f.tell()
            produced = True
        if not produced:
            time.sleep(0.5)
        time.sleep(0.2)


def journald(host: str, include: str | None = None,
             max_priority: int | None = None,
             exclude: str | None = None) -> Iterator[dict]:
    """Tail the systemd journal (Linux only).

    ``include`` is an optional regex over MESSAGE; ``max_priority`` drops
    entries below the given syslog priority (0 emerg .. 7 debug).
    """
    if os.name == "nt" or not Path("/run/systemd").exists():
        return
    try:
        proc = subprocess.Popen(
            ["journalctl", "-f", "-o", "json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except FileNotFoundError:
        return
    for line in proc.stdout:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if max_priority is not None:
            try:
                priority = int(data.get("PRIORITY", 6))
            except (TypeError, ValueError):
                priority = 6
            if priority > int(max_priority):
                continue
        message = str(data.get("MESSAGE", ""))
        # Filter on the message plus identity fields: some units log bare
        # strings like "ERROR:" that are only identifiable by unit/comm.
        haystack = " ".join(str(data.get(k, "")) for k in
                           ("MESSAGE", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "_COMM", "UNIT"))
        if exclude and re.search(exclude, haystack, re.I):
            continue
        if include and not re.search(include, haystack, re.I):
            continue
        yield _envelope("journald", "journald", host, data)


def auditd(path: str | Path, host: str) -> Iterator[dict]:
    """Tail the Linux audit log."""
    for line in follow(path):
        line = line.rstrip("\n")
        if not line:
            continue
        data = {"message": line}
        # Best-effort: pull the audit record type (e.g. type=SYSCALL).
        for tok in line.split():
            if tok.startswith("type="):
                data["type"] = tok[5:]
                break
        yield _envelope("auditd", "auditd", host, data)


def nft(syslog_path: str | Path, host: str) -> Iterator[dict]:
    """Tail syslog for kernel/nftables drop log lines."""
    for line in follow(syslog_path):
        if "nft" not in line.lower() and "NFT" not in line and "kernel" not in line.lower():
            continue
        yield _envelope("nft", "nft", host, {"message": line.rstrip("\n")})


# --------------------------------------------------------------------------
# periodic collectors
# --------------------------------------------------------------------------

def _walk_files(paths: list[str]) -> Iterator[Path]:
    for p in paths:
        base = Path(p)
        if base.is_file():
            yield base
        elif base.is_dir():
            for f in base.rglob("*"):
                if f.is_file():
                    yield f


def fim(paths: list[str], state_file: str | Path, host: str) -> list[dict]:
    """File-integrity monitoring: hash watched files, diff against baseline."""
    state_file = Path(state_file)
    baseline = {}
    if state_file.exists():
        try:
            baseline = json.loads(state_file.read_text())
        except json.JSONDecodeError:
            baseline = {}

    current = {}
    for f in _walk_files(paths):
        try:
            current[str(f)] = hashlib.sha256(f.read_bytes()).hexdigest()
        except OSError:
            continue

    events = []
    for path, digest in current.items():
        if path not in baseline:
            events.append(_envelope("fim", "fim", host, {"path": path, "change": "added"}))
        elif baseline[path] != digest:
            events.append(_envelope("fim", "fim", host, {"path": path, "change": "modified"}))
    for path in baseline:
        if path not in current:
            events.append(_envelope("fim", "fim", host, {"path": path, "change": "removed"}))

    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(current))
    return events


def sca(checks: list[dict], host: str) -> list[dict]:
    """Security configuration assessment: verify file existence / mode.

    ``checks`` items look like ``{"path": "/etc/ssh/sshd_config", "mode": 600}``
    (``mode`` is an octal integer; absent means "exists" only).
    """
    events = []
    for c in checks:
        p = Path(c.get("path", ""))
        if not p.exists():
            events.append(_envelope("sca", "sca", host, {"path": str(p), "issue": "missing"}))
            continue
        if "mode" in c:
            actual = p.stat().st_mode & 0o777
            if actual != c["mode"]:
                events.append(_envelope(
                    "sca", "sca", host,
                    {"path": str(p), "issue": "bad-mode",
                     "expected": oct(c["mode"]), "actual": oct(actual)},
                ))
    return events


def inventory(host: str) -> list[dict]:
    """Asset/software inventory: OS + Python + host identity."""
    data = {
        "os": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "hostname": platform.node(),
    }
    return [_envelope("inventory", "inventory", host, data)]


def malware(paths: list[str], yara_rules: str | Path, host: str) -> list[dict]:
    """YARA-based malware scan over watched paths."""
    try:
        import yara  # noqa: F401
    except ImportError:
        return []

    try:
        rules = yara.compile(str(yara_rules))
    except Exception:
        return []  # missing/empty rules file -> no scan

    events = []
    for f in _walk_files(paths):
        try:
            matches = rules.match(str(f))
        except Exception:
            continue
        if matches:
            events.append(_envelope(
                "malware", "yara", host,
                {"path": str(f), "rules": [m.rule for m in matches]},
            ))
    return events
