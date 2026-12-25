"""Collectors for ``oculi agent``.

Each collector normalizes its source to an Oculi event envelope. Collectors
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
from datetime import datetime, timedelta, timezone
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


def _iso_from_epoch(ts) -> str | None:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (TypeError, ValueError, OSError):
        return None


# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------

def _load_checkpoint(path: str | Path | None):
    if not path:
        return None
    try:
        obj = json.loads(Path(path).read_text())
        return int(obj["inode"]), int(obj["offset"])
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None


def _save_checkpoint(path: str | Path | None, inode: int, offset: int) -> None:
    if not path:
        return
    p = Path(path)
    tmp = p.with_name(p.name + ".tmp")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.parent != Path("."):
            try:
                os.chmod(p.parent, 0o700)
            except OSError:
                pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"inode": inode, "offset": offset}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
        os.chmod(p, 0o600)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def follow(path: str | Path, checkpoint: str | Path | None = None) -> Iterator[str]:
    """Yield new lines appended to a file (tail -f semantics).

    Survives log rotation (reopens a file with a new inode and reads it from
    the start) and in-place truncation (seeks back to 0), so a daily Suricata
    or syslog rotation does not silently stop the agent.  When ``checkpoint``
    is supplied, the inode/offset is persisted and a restarted agent resumes
    where it stopped instead of dropping everything logged during downtime.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        return
    saved = _load_checkpoint(checkpoint)
    f = p.open(errors="replace")
    inode = os.fstat(f.fileno()).st_ino
    if saved and saved[0] == inode and 0 <= saved[1] <= p.stat().st_size:
        f.seek(saved[1])
    else:
        f.seek(0, 2)  # start at end; only new events
    saved_offset = f.tell()
    last_save = time.monotonic()
    lines = 0
    try:
        while True:
            line = f.readline()
            if line:
                lines += 1
                now = time.monotonic()
                if checkpoint and (lines >= 200 or now - last_save >= 2.0):
                    _save_checkpoint(checkpoint, inode, f.tell())
                    saved_offset = f.tell()
                    last_save = now
                    lines = 0
                yield line
                continue
            if checkpoint and f.tell() != saved_offset:
                _save_checkpoint(checkpoint, inode, f.tell())
                saved_offset = f.tell()
                last_save = time.monotonic()
                lines = 0
            time.sleep(0.2)
            try:
                st = p.stat()
            except FileNotFoundError:
                continue  # rotated away; wait for the replacement
            if st.st_ino != inode:
                f.close()
                f = p.open(errors="replace")  # new file: read from its start
                inode = os.fstat(f.fileno()).st_ino
                saved_offset = 0
                _save_checkpoint(checkpoint, inode, 0)
            elif st.st_size < f.tell():
                f.seek(0)  # truncated in place
                saved_offset = 0
                _save_checkpoint(checkpoint, inode, 0)
    finally:
        if checkpoint:
            _save_checkpoint(checkpoint, inode, f.tell())
        f.close()


def _envelope(event_type: str, source: str, host: str, data: dict) -> dict:
    return {
        "event_type": event_type,
        "timestamp": _now(),
        "source": source,
        "host": host,
        "data": data,
    }


# RFC3164-shaped syslog prefix (month/day/time host program[pid]: message).
_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)
_AUDIT_TS_RE = re.compile(r"audit\((\d+(?:\.\d+)?):")


def _syslog_data(raw: str) -> dict:
    data = {"message": raw}
    m = _SYSLOG_RE.match(raw)
    if m:
        data.update({
            "syslog_timestamp": m.group("ts"),
            "syslog_host": m.group("host"),
            "program": m.group("program"),
            "message": m.group("message"),
        })
        if m.group("pid"):
            data["pid"] = m.group("pid")
        # Common sshd/sudo phrasing: "... from 203.0.113.5 port 51234".
        src = re.search(r"\bfrom ((?:\d{1,3}\.){3}\d{1,3})\b",
                        data["message"])
        if src:
            data["src_ip"] = src.group(1)
        # SSH authentication lines carry the target account, not just the
        # source.  Expose it so spray/brute-force rules can count distinct
        # users instead of treating every failure as one opaque event.
        user = re.search(
            r"(?i)(?:Failed password for(?: invalid user)?|"
            r"Accepted \S+ for|Invalid user) (\S+)",
            data["message"],
        )
        if user:
            data["user"] = user.group(1)[:200]
    return data


def _syslog_time(stamp: str | None, fallback: str) -> str:
    """Turn an RFC3164 month/day/time into RFC3339 using the current year.

    Syslog omits the year.  A December line read in January must belong to the
    previous year, otherwise it appears in the future and skews time-windowed
    searches.
    """
    if not stamp:
        return fallback
    now = datetime.now(timezone.utc)
    for year in (now.year, now.year - 1):
        try:
            dt = datetime.strptime(
                f"{year} {stamp}", "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if dt <= now + timedelta(days=1):
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return fallback


_AUDIT_KV_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|\S+)')


def _audit_data(line: str) -> dict:
    data = {"message": line}
    for m in _AUDIT_KV_RE.finditer(line):
        key, value = m.group(1).lower(), m.group(3) if m.group(2).startswith('"') else m.group(2)
        data.setdefault(key, value)
    if data.get("comm"):
        data.setdefault("program", data["comm"])
    if data.get("uid"):
        data.setdefault("user", data["uid"])
    return data


def _firewall_data(line: str) -> dict:
    data = _syslog_data(line)
    values = {m.group(1).lower(): (m.group(3) if m.group(2).startswith('"') else m.group(2))
              for m in _AUDIT_KV_RE.finditer(line)}
    mapping = {
        "src": "src_ip", "dst": "dest_ip", "spt": "src_port",
        "dpt": "dest_port", "proto": "proto",
    }
    for src, dst in mapping.items():
        if values.get(src) is not None:
            data.setdefault(dst, values[src])
    if data.get("proto"):
        data["proto"] = str(data["proto"]).lower()
    return data


# --------------------------------------------------------------------------
# continuous collectors
# --------------------------------------------------------------------------

_IP_PROTOS = {
    1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah",
    58: "ipv6-icmp", 132: "sctp",
}


def _suricata_message(et: str, out: dict) -> str | None:
    if et == "alert":
        return (out.get("alert") or {}).get("signature")
    if et == "dns":
        return out.get("query")
    if et == "http":
        http = out.get("http") or {}
        host = http.get("hostname")
        url = http.get("url")
        if host and url:
            return f"{host}{url}"
        return url or host
    if et == "tls":
        tls = out.get("tls") or {}
        return tls.get("sni") or tls.get("subject")
    if et == "ssh":
        ssh = out.get("ssh") or {}
        client, server = ssh.get("client"), ssh.get("server")
        if client or server:
            return f"{client or '?'} -> {server or '?'}"
    if et == "fileinfo":
        return (out.get("fileinfo") or {}).get("filename")
    if et == "anomaly":
        return (out.get("anomaly") or {}).get("type")
    return None


def _suricata_normalize(et: str, obj: dict) -> dict:
    """Add Oculi's common fields while preserving the raw Suricata payload.

    Suricata's native field names are mostly already compatible with Oculi:
    top-level ``src_ip``/``dest_ip``/``dest_port`` and nested ``alert``,
    ``http`` and ``tls`` blocks.  The main gaps are numeric IP protocols,
    DNS's list-shaped ``query``, and a human-readable ``message``.
    """
    out = dict(obj)
    for field in ("src_ip", "dest_ip", "src_port", "dest_port"):
        if obj.get(field) is not None:
            out.setdefault(field, obj[field])
    proto = obj.get("proto")
    if isinstance(proto, int):
        out.setdefault("proto_name", _IP_PROTOS.get(proto, str(proto)))
    if obj.get("app_proto") not in (None, "failed"):
        out.setdefault("app_proto", obj["app_proto"])

    if et == "dns":
        dns = dict(obj.get("dns") or {})
        raw_query = dns.get("query")
        qname = None
        if isinstance(raw_query, list):
            for q in raw_query:
                if isinstance(q, dict) and q.get("name"):
                    qname = q["name"]
                    break
                if isinstance(q, str) and q:
                    qname = q
                    break
        elif isinstance(raw_query, str) and raw_query:
            qname = raw_query
        if qname:
            if isinstance(raw_query, list):
                # Keep the original query records losslessly.
                dns.setdefault("query_records", raw_query)
            dns["query"] = qname
            out["dns"] = dns
            out.setdefault("query", qname)
        answers = [
            a["name"] for a in (dns.get("answer") or [])
            if isinstance(a, dict) and a.get("name")
        ]
        if answers:
            dns["answers"] = answers
    elif et == "http":
        http = dict(obj.get("http") or {})
        aliases = {
            "http_hostname": "hostname", "http_url": "url",
            "http_method": "method", "http_user_agent": "user_agent",
            "http_content_type": "content_type",
        }
        for src, dst in aliases.items():
            if src in http and dst not in http:
                http[dst] = http[src]
        if http:
            out["http"] = http
    elif et == "tls":
        tls = dict(obj.get("tls") or {})
        if "sni" not in tls and obj.get("sni"):
            tls["sni"] = obj["sni"]
        if tls:
            out["tls"] = tls
    elif et == "fileinfo":
        fi = dict(obj.get("fileinfo") or {})
        file_info = {k: fi.get(k) for k in
                     ("filename", "magic", "md5", "sha1", "sha256", "size")
                     if fi.get(k) is not None}
        if file_info:
            out.setdefault("file", file_info)
    elif et == "ssh":
        ssh = dict(obj.get("ssh") or {})
        if ssh:
            out["ssh"] = ssh
    elif et == "alert":
        alert = dict(obj.get("alert") or {})
        if alert:
            out["alert"] = alert

    message = _suricata_message(et, out)
    if message:
        out.setdefault("message", message)
    return out


def suricata(raw: str, host: str) -> dict | None:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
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
        "data": _suricata_normalize(et, obj),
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
    data = _syslog_data(raw)
    ev = _envelope("syslog", "rsyslog", host, data)
    ev["timestamp"] = _syslog_time(data.get("syslog_timestamp"), ev["timestamp"])
    return ev


def suricata_stream(path: str | Path, host: str,
                    checkpoint: str | Path | None = None) -> Iterator[dict]:
    """Tail a Suricata eve.json and yield normalized events."""
    for raw in follow(path, checkpoint):
        ev = suricata(raw, host)
        if ev is not None:
            yield ev


def syslog_stream(path: str | Path, host: str, include: str | None = None,
                  exclude: str | None = None,
                  checkpoint: str | Path | None = None) -> Iterator[dict]:
    """Tail a syslog text file and yield normalized events."""
    for raw in follow(path, checkpoint):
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


def _zeek_normalize(et: str, data: dict) -> dict:
    """Add Oculi's common fields while preserving the raw Zeek columns."""
    out = dict(data)
    src = data.get("id.orig_h")
    dst = data.get("id.resp_h")
    if src:
        out.setdefault("src_ip", src)
    if dst:
        out.setdefault("dest_ip", dst)
    if data.get("id.orig_p"):
        out.setdefault("src_port", data["id.orig_p"])
    if data.get("id.resp_p"):
        out.setdefault("dest_port", data["id.resp_p"])
    if data.get("proto"):
        out.setdefault("proto", data["proto"])

    if et == "dns":
        query = data.get("query") or data.get("qname")
        if query:
            out.setdefault("query", query)
            out.setdefault("dns", {"query": query})
    elif et == "http":
        host = data.get("host")
        uri = data.get("uri")
        method = data.get("method")
        ua = data.get("user_agent")
        http = {k: v for k, v in (
            ("hostname", host), ("url", uri), ("method", method),
            ("user_agent", ua),
        ) if v}
        if http:
            out.setdefault("http", http)
    elif et == "tls":
        sni = data.get("server_name")
        if sni:
            out.setdefault("sni", sni)
            out.setdefault("tls", {"sni": sni})
    return out


def zeek(log_dir: str | Path, host: str, start_at_end: bool = True,
         state_file: str | Path | None = None) -> Iterator[dict]:
    """Tail a Zeek log directory and normalize new TSV rows.

    Maps conn/dns/http/ssl/ssh logs to flow/dns/http/tls/ssh event types.
    Offsets are tracked per inode so rotation/truncation does not replay or
    stall a log.  ``start_at_end=False`` is useful for replay/tests.  When
    ``state_file`` is supplied, offsets survive an agent restart.
    """
    log_dir = Path(log_dir)
    if not log_dir.is_dir():
        return

    candidates: list[Path] = [
        log_dir / f"{name}{suffix}"
        for name in ZEK_LOG_TYPES
        for suffix in ("", ".log")
    ]

    # path -> (inode, byte offset)
    watched: dict[Path, tuple[int, int]] = {}
    state_path = Path(state_file) if state_file else None
    if state_path and state_path.exists():
        try:
            saved = json.loads(state_path.read_text())
            for name, pos in saved.items():
                watched[Path(name)] = (int(pos[0]), int(pos[1]))
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            watched = {}

    last_save = 0.0

    def save_state(force: bool = False) -> None:
        nonlocal last_save
        if not state_path:
            return
        now = time.monotonic()
        if not force and now - last_save < 2.0:
            return
        payload = {str(p): [i, o] for p, (i, o) in watched.items()}
        state_path.parent.mkdir(parents=True, exist_ok=True)
        if state_path.parent != Path("."):
            try:
                os.chmod(state_path.parent, 0o700)
            except OSError:
                pass
        tmp = state_path.with_name(state_path.name + ".tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, state_path)
            os.chmod(state_path, 0o600)
            last_save = now
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass

    try:
        while True:
            produced = False
            for p in candidates:
                if not p.is_file():
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue

                if p not in watched:
                    watched[p] = (st.st_ino, st.st_size if start_at_end else 0)
                inode, offset = watched[p]
                if st.st_ino != inode or st.st_size < offset:
                    # Rotated or truncated: read the replacement from the start.
                    offset = 0

                fields = _parse_zeek_fields(p)
                if not fields:
                    continue

                et = ZEK_LOG_TYPES.get(p.stem) or ZEK_LOG_TYPES.get(
                    p.name.split(".", 1)[0], "flow"
                )
                with p.open(errors="replace") as f:
                    f.seek(offset)
                    # readline() rather than iteration: text-file iteration
                    # uses read-ahead and disables tell(), which we need for
                    # durable per-record checkpoints.
                    while True:
                        line = f.readline()
                        if not line:
                            break
                        if line.startswith("#"):
                            continue
                        row = line.rstrip("\n").split("\t")
                        if not row:
                            continue
                        data = {name: row[i] for name, i in fields.items() if i < len(row)}
                        ev = _envelope(et, "zeek", host, _zeek_normalize(et, data))
                        source_ts = _iso_from_epoch(data.get("ts"))
                        if source_ts:
                            ev["timestamp"] = source_ts
                        # Persist progress per record, not only at EOF: a
                        # shutdown while the generator is paused at `yield`
                        # must not replay the record.
                        watched[p] = (st.st_ino, f.tell())
                        yield ev
                produced = True
            if produced:
                save_state()
            else:
                time.sleep(0.5)
            time.sleep(0.2)
    finally:
        save_state(force=True)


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
        if not isinstance(data, dict):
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
        data.setdefault("message", message)
        data.setdefault("program", data.get("SYSLOG_IDENTIFIER")
                        or data.get("_COMM") or data.get("UNIT"))
        data.setdefault("pid", data.get("_PID"))
        data.setdefault("hostname", data.get("_HOSTNAME"))
        ev = _envelope("journald", "journald", host, data)
        realtime = data.get("__REALTIME_TIMESTAMP")
        if realtime:
            try:
                source_ts = _iso_from_epoch(int(realtime) / 1_000_000)
            except (TypeError, ValueError):
                source_ts = None
            if source_ts:
                ev["timestamp"] = source_ts
        yield ev


def auditd(path: str | Path, host: str,
           checkpoint: str | Path | None = None,
           include_keys: list[str] | None = None,
           exclude_pids: set[str] | None = None,
           exclude_comms: set[str] | None = None) -> Iterator[dict]:
    """Tail the Linux audit log, optionally only selected audit keys.

    Auditd writes many kernel/container records unrelated to Oculi.  The
    ``include_keys`` list keeps only lines whose ``key=`` value starts with a
    configured prefix, which prevents the collector from shipping the whole
    host audit stream.
    """
    prefixes = tuple(str(k) for k in (include_keys or []) if str(k))
    skip_pids = {str(p) for p in (exclude_pids or set())}
    skip_comms = {str(c) for c in (exclude_comms or set())}
    for line in follow(path, checkpoint):
        line = line.rstrip("\n")
        if not line:
            continue
        data = _audit_data(line)
        if skip_pids and str(data.get("pid") or "") in skip_pids:
            continue
        if skip_comms and str(data.get("comm") or "") in skip_comms:
            continue
        if prefixes:
            key = str(data.get("key") or "")
            if not any(key.startswith(prefix) for prefix in prefixes):
                continue
        ev = _envelope("auditd", "auditd", host, data)
        m = _AUDIT_TS_RE.search(line)
        if m:
            source_ts = _iso_from_epoch(m.group(1))
            if source_ts:
                ev["timestamp"] = source_ts
        yield ev


def nft(syslog_path: str | Path, host: str,
        checkpoint: str | Path | None = None) -> Iterator[dict]:
    """Tail syslog for kernel/nftables/firewall drop log lines."""
    markers = ("nft", "nftables", "iptables", "ufw", "firewall", " firewall")
    for line in follow(syslog_path, checkpoint):
        low = line.lower()
        if not any(marker in low for marker in markers):
            continue
        data = _firewall_data(line.rstrip("\n"))
        ev = _envelope("nft", "nft", host, data)
        ev["timestamp"] = _syslog_time(data.get("syslog_timestamp"), ev["timestamp"])
        yield ev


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


# Bound a single FIM/YARA run: on a large watched tree, hashing/scanning every
# file in one interval spikes I/O and memory. Files beyond the cap are picked
# up on the next interval.
_MAX_SCAN_FILES = 20_000


def _sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    """Hash a file in bounded chunks instead of read_bytes() (whole file)."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            data = fh.read(chunk)
            if not data:
                break
            h.update(data)
    return h.hexdigest()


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
        if len(current) >= _MAX_SCAN_FILES:
            break
        try:
            current[str(f)] = _sha256_file(f)
        except OSError:
            continue

    def _fim_event(path: str, change: str) -> dict:
        return _envelope("fim", "fim", host, {
            "path": path,
            "change": change,
            "message": f"file {change}: {path}",
            "file": {"path": path},
        })

    events = []
    for path, digest in current.items():
        if path not in baseline:
            events.append(_fim_event(path, "added"))
        elif baseline[path] != digest:
            events.append(_fim_event(path, "modified"))
    for path in baseline:
        if path not in current:
            events.append(_fim_event(path, "removed"))

    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_name(state_file.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(current, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, state_file)
    os.chmod(state_file, 0o600)
    return events


def _mode_candidates(value) -> list[int]:
    """Interpret a configured file mode.

    JSON cannot express an octal literal, so configs in the wild use both
    ``600`` (meaning 0o600) and ``384`` (the decimal value of 0o600).
    Accept both without guessing when the decimal value already matches.
    """
    if isinstance(value, str):
        s = value.strip().lower()
        try:
            return [int(s, 8) if s.startswith(("0o", "0")) else int(s, 10)]
        except ValueError:
            return []
    if not isinstance(value, int) or isinstance(value, bool):
        return []
    candidates = [value]
    text = str(value)
    if len(text) >= 3 and all(ch in "01234567" for ch in text):
        candidates.append(int(text, 8))
    return candidates


def sca(checks: list[dict], host: str) -> list[dict]:
    """Security configuration assessment: verify file existence / mode.

    ``checks`` items look like ``{"path": "/etc/ssh/sshd_config", "mode": 600}``
    (``mode`` may be the octal digits as an int, the decimal mode, or a string
    such as ``"0600"``; absent means "exists" only).
    """
    events = []
    for c in checks:
        p = Path(c.get("path", ""))
        if not p.exists():
            events.append(_envelope("sca", "sca", host, {
                "path": str(p), "issue": "missing",
                "message": f"missing: {p}",
                "check": {"path": str(p), "issue": "missing"},
                "file": {"path": str(p)},
            }))
            continue
        if "mode" in c:
            actual = p.stat().st_mode & 0o777
            candidates = _mode_candidates(c["mode"])
            if not candidates or actual not in candidates:
                expected = (" or ".join(oct(x) for x in candidates)
                            if candidates else str(c["mode"]))
                events.append(_envelope(
                    "sca", "sca", host,
                    {"path": str(p), "issue": "bad-mode",
                     "expected": expected, "actual": oct(actual),
                     "message": f"bad mode: {p} is {oct(actual)}, expected {expected}",
                     "check": {"path": str(p), "issue": "bad-mode",
                               "expected": expected, "actual": oct(actual)},
                     "file": {"path": str(p)}},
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
    scanned = 0
    for f in _walk_files(paths):
        if scanned >= _MAX_SCAN_FILES:
            break
        scanned += 1
        try:
            matches = rules.match(str(f))
        except Exception:
            continue
        if matches:
            rule_names = [m.rule for m in matches]
            events.append(_envelope(
                "malware", "yara", host,
                {
                    "path": str(f),
                    "rules": rule_names,
                    "message": "malware match: " + ", ".join(rule_names),
                    "file": {"path": str(f)},
                },
            ))
    return events


_NEIGH_RE = re.compile(
    r"^(?P<ip>\S+)\s+dev\s+(?P<iface>\S+)"
    r"(?:\s+lladdr\s+(?P<mac>[0-9a-fA-F:]{17}))?\s*(?P<state>[A-Z]+)?")


def parse_ip_neigh(text: str) -> list[dict]:
    """Parse `ip neigh show` into device rows (no failed/incomplete entries)."""
    out = []
    for line in str(text or "").splitlines():
        match = _NEIGH_RE.match(line.strip())
        if not match or not match.group("mac"):
            continue
        state = (match.group("state") or "").upper()
        if state in ("FAILED", "INCOMPLETE"):
            continue
        ip = match.group("ip")
        if ip.lower().startswith("fe80:"):
            continue
        out.append({"ip": ip, "mac": match.group("mac").lower(),
                    "interface": match.group("iface"),
                    "state": state.lower() or "unknown"})
    return out


def parse_dnsmasq_leases(text: str) -> dict[str, str]:
    """Map MAC to hostname from a dnsmasq lease file."""
    hosts: dict[str, str] = {}
    for line in str(text or "").splitlines():
        parts = line.split()
        if (len(parts) >= 4
                and re.fullmatch(r"[0-9a-fA-F:]{17}", parts[1] or "")):
            host = "" if parts[3] == "*" else parts[3][:64]
            hosts[parts[1].lower()] = host
    return hosts


def lan_inventory(host: str, neigh_text: str | None = None,
                  lease_texts: list[str] | None = None,
                  max_devices: int = 500) -> list[dict]:
    """LAN neighbours from the kernel neighbour table plus lease hostnames.

    Passive and unprivileged: reads `ip neigh` and local lease files only.
    Stable ids let the server dedupe repeats while keeping state changes.
    """
    if neigh_text is None:
        try:
            neigh_text = subprocess.run(
                ["ip", "neigh", "show"], capture_output=True, text=True,
                timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            neigh_text = ""
    leases: dict[str, str] = {}
    for text in lease_texts or []:
        leases.update(parse_dnsmasq_leases(text))
    events = []
    for device in sorted(parse_ip_neigh(neigh_text), key=lambda d: d["ip"])[
            :max(1, int(max_devices))]:
        hostname = leases.get(device["mac"], "")
        record = {**device, "hostname": hostname, "stable": True}
        event = _envelope("inventory", "inventory", host, {"device": record})
        event["id"] = ("lan-inventory:"
                       f"{device['mac']}:{device['ip']}:"
                       f"{device['state']}:{hostname}")
        events.append(event)
    return events
