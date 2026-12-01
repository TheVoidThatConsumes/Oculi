"""Alerting sinks for generated alerts.

Generated `alert` events are always stored and surfaced in the dashboard.
When `alerting.enabled`, they are *also* emitted to configured outputs.

Outputs (offline-first; nothing is phoned home unless explicitly configured):
- ``file``    append JSONL to a local file (default: ``<data_dir>/alerts.jsonl``)
- ``webhook`` POST JSON to a user-configured URL (explicit, offline-capable;
              NOT automatic; only fires if `webhook_url` is set)

SOAR is a separate optional addon, not implied by alerting.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.request import Request, urlopen


def emit(alert: dict, cfg: dict, default_dir: Path | None = None) -> None:
    if not cfg or not cfg.get("enabled", True):
        return
    outputs = cfg.get("outputs", ["file"])

    if "file" in outputs:
        path = Path(cfg.get("file", (default_dir or Path("/var/lib/ocelli")) / "alerts.jsonl"))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a") as f:
                f.write(json.dumps(alert) + "\n")
        except OSError:
            pass

    if "webhook" in outputs:
        url = cfg.get("webhook_url")
        if url:
            try:
                urlopen(Request(url, data=json.dumps(alert).encode(),
                                headers={"Content-Type": "application/json"}), timeout=5)
            except Exception:
                pass  # alerting must never crash ingestion
