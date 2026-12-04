"""Explicit single-node maintenance mode.

Maintenance is a durable flag under the state directory.  The live-restore
helper sets it before stopping the service and clears it only after the service
is healthy again.  The flag is intentionally readable by the headless CLI and
the control plane without requiring the Web UI.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

HOME = Path.home()


def _state_dir() -> Path:
    if os.name == "nt":
        base = (os.environ.get("LOCALAPPDATA")
                or os.environ.get("APPDATA") or str(HOME))
    else:
        base = (os.environ.get("XDG_STATE_HOME")
                or str(HOME / ".local" / "state"))
    return Path(base) / "ocelli"


STATE = _state_dir()
CONTROL = STATE
FILE = CONTROL / "maintenance.json"


def status(path: Path | None = None) -> dict[str, Any]:
    target = Path(path) if path else FILE
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"enabled": False, "reason": "", "actor": "",
                "started": None, "until": None}
    except (OSError, json.JSONDecodeError):
        return {"enabled": True, "reason": "maintenance flag is unreadable",
                "actor": "", "started": None, "until": None,
                "error": "unreadable"}
    if not isinstance(raw, dict):
        return {"enabled": True, "reason": "maintenance flag is malformed",
                "actor": "", "started": None, "until": None,
                "error": "malformed"}
    return {
        "enabled": bool(raw.get("enabled")),
        "reason": str(raw.get("reason") or ""),
        "actor": str(raw.get("actor") or ""),
        "started": raw.get("started"),
        "until": raw.get("until"),
    }


def enable(reason: str = "", actor: str = "", until: float | None = None,
           path: Path | None = None) -> dict[str, Any]:
    target = Path(path) if path else FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    document = {
        "enabled": True,
        "reason": str(reason or "")[:500],
        "actor": str(actor or "")[:200],
        "started": time.time(),
        "until": until,
    }
    _write(target, document)
    return status(target)


def disable(path: Path | None = None) -> bool:
    target = Path(path) if path else FILE
    try:
        target.unlink()
        return True
    except FileNotFoundError:
        return False


def _write(target: Path, document: dict[str, Any]) -> None:
    tmp = target.parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
