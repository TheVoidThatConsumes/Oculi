"""Configuration loading for Ocelli.

Config is JSON (stdlib-only, offline-first, consistent with the JSON schema
layer). ``ocelli init`` scaffolds the example files.
"""
from __future__ import annotations

import json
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
        return json.load(f)


def dump(path: str | Path, data: dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
