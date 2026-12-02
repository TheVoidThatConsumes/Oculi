"""Configuration loading for Ocelli.

Config is JSON (stdlib-only, offline-first, consistent with the JSON schema
layer). ``ocelli init`` scaffolds the example files.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def load(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(
            f"config not found: {p}. Run `ocelli init --role server` or "
            "`ocelli init --role agent` first."
        )
    with p.open() as f:
        data = json.load(f)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return data


def dump(path: str | Path, data: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
        os.chmod(p, 0o600)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
