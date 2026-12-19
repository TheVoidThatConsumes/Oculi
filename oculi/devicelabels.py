"""Persistent operator labels for LAN devices, keyed by MAC.

A device is identified by its MAC, not its current IP. Labels are triage
metadata (name, allowlist flag) and live in a private JSON file next to the
server config; they are never sent to Wyrmwood.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

_LOCK = threading.RLock()
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_MAX_LABEL = 64


def normalize_mac(value: str) -> str:
    mac = str(value or "").strip().lower().replace("-", ":")
    if not _MAC.fullmatch(mac):
        raise ValueError("invalid MAC address")
    return mac


class DeviceLabels:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh, sort_keys=True)
        except Exception:
            os.close(fd)
            raise
        os.replace(tmp, self.path)

    def load(self) -> dict:
        with _LOCK:
            return self._load()

    def set(self, mac: str, *, label: str | None = None,
            allow: bool | None = None, actor: str = "") -> dict:
        mac = normalize_mac(mac)
        if label is not None:
            label = str(label).strip()[:_MAX_LABEL]
        with _LOCK:
            data = self._load()
            record = data.get(mac) if isinstance(data.get(mac), dict) else {}
            if label is not None:
                record["label"] = label
            if allow is not None:
                record["allow"] = bool(allow)
            record["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            record["by"] = str(actor)[:100]
            if not record.get("label") and not record.get("allow"):
                data.pop(mac, None)
            else:
                data[mac] = record
            self._save(data)
            return dict(record)

    def remove(self, mac: str) -> bool:
        mac = normalize_mac(mac)
        with _LOCK:
            data = self._load()
            if mac not in data:
                return False
            data.pop(mac)
            self._save(data)
            return True
