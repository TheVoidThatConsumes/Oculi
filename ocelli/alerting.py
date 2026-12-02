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
import os
import queue
import threading
from pathlib import Path
from urllib.request import Request, urlopen


_webhook_queue: queue.Queue = queue.Queue(maxsize=1000)
_webhook_started = False
_webhook_lock = threading.Lock()


def _webhook_worker() -> None:
    while True:
        url, alert, timeout = _webhook_queue.get()
        try:
            with urlopen(
                Request(
                    url,
                    data=json.dumps(alert).encode(),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=timeout,
            ):
                pass
        except Exception:
            # Alerting is best-effort and must never block ingestion.
            pass
        finally:
            _webhook_queue.task_done()


def _enqueue_webhook(url: str, alert: dict, timeout: float) -> None:
    global _webhook_started
    if not _webhook_started:
        with _webhook_lock:
            if not _webhook_started:
                threading.Thread(
                    target=_webhook_worker, name="ocelli-alert-webhook", daemon=True
                ).start()
                _webhook_started = True
    try:
        _webhook_queue.put_nowait((url, alert, timeout))
    except queue.Full:
        # Local file output has already been written; under sustained overload
        # dropping a webhook is preferable to blocking the ingest path.
        pass


def emit(alert: dict, cfg: dict, default_dir: Path | None = None) -> None:
    if not cfg or not cfg.get("enabled", True):
        return
    outputs = cfg.get("outputs", ["file"])

    if "file" in outputs:
        path = Path(cfg.get("file", (default_dir or Path("/var/lib/ocelli")) / "alerts.jsonl"))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                max_bytes = int(cfg.get("max_bytes", 64 * 1024 * 1024))
            except (TypeError, ValueError):
                max_bytes = 64 * 1024 * 1024
            if max_bytes > 0 and path.exists() and path.stat().st_size >= max_bytes:
                os.replace(path, path.with_name(path.name + ".1"))
            # Create 0600 before writing so a permissive umask cannot expose
            # generated alerts even for an instant.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    if "webhook" in outputs:
        url = cfg.get("webhook_url")
        if url:
            try:
                timeout = float(cfg.get("webhook_timeout", 5))
            except (TypeError, ValueError):
                timeout = 5.0
            _enqueue_webhook(str(url), alert, timeout)
