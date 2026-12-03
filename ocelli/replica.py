"""Pull-based read-only replica.

This is deliberately not a multi-writer cluster.  It polls a primary Ocelli
``/events`` endpoint with a bearer token and stores the returned events in a
local SQLite replica.  Failover/write-forwarding/consensus are out of scope.
"""
from __future__ import annotations

import json
import ssl
import time
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from .storage import Storage


class ReplicaError(Exception):
    pass


def _check_peer(peer: str, allow_http: bool) -> str:
    p = urlparse(peer)
    host = (p.hostname or "").lower()
    local = host in ("localhost", "127.0.0.1", "::1")
    if p.scheme != "https" and not (allow_http and local):
        raise ReplicaError("replica peer must be HTTPS (or loopback HTTP)")
    return peer.rstrip("/")


def pull_once(storage: Storage, peer: str, token: str,
              since: str | None = None, limit: int = 1000,
              cafile: str | None = None, allow_http: bool = False) -> dict:
    peer = _check_peer(peer, allow_http)
    limit = max(1, min(int(limit), 1000))
    query = {"limit": limit}
    if since:
        query["since"] = since
    req = Request(
        peer + "/events?" + urlencode(query),
        headers={"Authorization": f"Bearer {token}",
                 "Accept": "application/json"},
    )
    context = ssl.create_default_context(cafile=cafile) if cafile else None
    try:
        with urlopen(req, timeout=20, context=context) as resp:
            if resp.status != 200:
                raise ReplicaError(f"primary returned HTTP {resp.status}")
            data = json.loads(resp.read().decode())
    except ReplicaError:
        raise
    except Exception as exc:
        raise ReplicaError(f"replica pull failed: {exc}") from exc
    events = data.get("events") if isinstance(data, dict) else None
    if not isinstance(events, list):
        raise ReplicaError("primary returned no event list")
    inserted = 0
    newest = since
    for event in reversed(events):
        if not isinstance(event, dict):
            continue
        if storage.insert(event):
            inserted += 1
        ts = event.get("timestamp")
        if isinstance(ts, str) and (newest is None or ts > newest):
            newest = ts
    return {"fetched": len(events), "inserted": inserted,
            "newest": newest, "limit": limit}


def run(storage: Storage, peer: str, token: str, interval: float = 10,
        limit: int = 1000, cafile: str | None = None,
        allow_http: bool = False, once: bool = False) -> None:
    since = storage.meta_get("replica.last_ts")
    while True:
        result = pull_once(storage, peer, token, since, limit, cafile,
                           allow_http)
        if result["newest"]:
            since = result["newest"]
            storage.meta_set("replica.last_ts", since)
        if once:
            return
        time.sleep(max(1.0, float(interval)))
