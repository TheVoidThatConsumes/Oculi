#!/usr/bin/env python3
"""Bounded replay/retention drill for the SQLite edge profile.

Generates synthetic events, exercises retention pruning, then runs the real
`ocelli rules test` replay path. The default is intentionally smaller than a
multi-million maintenance-window run; pass --events and --replay-limit to size
the test for the host under test.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _event(i: int, when: datetime) -> dict:
    return {
        "event_type": "flow",
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "replay-drill",
        "host": f"host-{i % 20}",
        "data": {
            "src_ip": f"192.0.2.{i % 250 + 1}",
            "dest_ip": f"198.51.100.{i % 250 + 1}",
            "src_port": 40000 + (i % 20000),
            "dest_port": 443,
            "proto": "TCP",
        },
    }


def run_drill(events: int = 1_000_000, replay_limit: int = 200_000,
              workdir: Path | None = None, keep: bool = False) -> dict:
    from ocelli.storage import Storage

    events = max(1, int(events))
    replay_limit = max(0, int(replay_limit))
    own_dir = workdir is None
    root = Path(workdir) if workdir else Path(tempfile.mkdtemp(
        prefix="ocelli-replay-"))
    root.mkdir(parents=True, exist_ok=True)
    db = root / "events.db"
    config = root / "server.json"
    config.write_text(json.dumps({
        "role": "server",
        "storage": {"backend": "sqlite", "path": str(db)},
    }))
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=45)
    recent = now - timedelta(hours=1)
    storage = Storage(db, retention_days=30)
    started = time.monotonic()
    try:
        for start in range(0, events, 2000):
            batch = []
            for index in range(start, min(events, start + 2000)):
                when = old if index % 10 == 0 else recent
                batch.append(_event(index, when))
            storage.insert_many(batch)
        insert_seconds = round(time.monotonic() - started, 3)
        before = storage.counts()
        pruned = storage.prune()
        after = storage.counts()
    finally:
        storage.close()
    replay_seconds = 0.0
    replay_rc = 0
    replay_events = 0
    if replay_limit:
        replay_started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "ocelli.cli", "rules", "test",
             "--config", str(config), "--limit", str(replay_limit),
             "--json"],
            cwd=ROOT, capture_output=True, text=True)
        replay_seconds = round(time.monotonic() - replay_started, 3)
        replay_rc = proc.returncode
        if proc.returncode == 0:
            try:
                replay_events = int(json.loads(proc.stdout)
                                    .get("events", 0))
            except (ValueError, AttributeError):
                replay_events = 0
    result = {
        "ok": replay_rc == 0,
        "events_generated": events,
        "insert_seconds": insert_seconds,
        "db_bytes": db.stat().st_size if db.exists() else 0,
        "before": before,
        "pruned": pruned,
        "after": after,
        "replay_limit": replay_limit,
        "replay_events": replay_events,
        "replay_seconds": replay_seconds,
        "replay_returncode": replay_rc,
    }
    if own_dir and not keep:
        shutil.rmtree(root, ignore_errors=True)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=1_000_000)
    parser.add_argument("--replay-limit", type=int, default=200_000,
                        help="events replayed by ocelli rules test; 0 skips")
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = run_drill(args.events, args.replay_limit,
                       Path(args.workdir) if args.workdir else None,
                       args.keep)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"generated {result['events_generated']} events in "
              f"{result['insert_seconds']}s; db {result['db_bytes']} bytes")
        print(f"pruned {result['pruned']}; remaining {result['after']}")
        print(f"replayed {result['replay_events']} events in "
              f"{result['replay_seconds']}s (rc {result['replay_returncode']})")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
