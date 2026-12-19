"""Configuration loading for Oculi.

Config is JSON (stdlib-only, offline-first, consistent with the JSON schema
layer). ``oculi init`` scaffolds the example files.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 2


def _migrate_v1_to_v2(cfg: dict) -> None:
    """Rewrite pre-rename Oculi paths to the current layout."""
    def fix(value):
        if isinstance(value, str):
            return (value.replace("/.config/ocelli/", "/.config/oculi/")
                    .replace("/.local/state/ocelli", "/.local/state/oculi"))
        if isinstance(value, dict):
            return {k: fix(v) for k, v in value.items()}
        if isinstance(value, list):
            return [fix(v) for v in value]
        return value

    rewritten = fix(cfg)
    cfg.clear()
    cfg.update(rewritten)


# from_version -> (description, migration)
MIGRATIONS = {
    1: ("rewrite pre-rename config and state paths", _migrate_v1_to_v2),
}


def version_of(cfg: dict[str, Any]) -> int:
    try:
        return int(cfg.get("schema_version") or 1)
    except (TypeError, ValueError):
        return 1


def migrate(cfg: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Return a migrated copy and the migrations applied. Idempotent."""
    out = json.loads(json.dumps(cfg))
    version = version_of(out)
    if version > SCHEMA_VERSION:
        raise ValueError(
            f"config schema {version} is newer than this Oculi "
            f"({SCHEMA_VERSION}); upgrade Oculi instead")
    applied: list[str] = []
    while version < SCHEMA_VERSION:
        entry = MIGRATIONS.get(version)
        if not entry:
            raise ValueError(f"no migration from config schema {version}")
        description, migrate_one = entry
        migrate_one(out)
        version += 1
        applied.append(f"{version - 1} -> {version}: {description}")
    out["schema_version"] = SCHEMA_VERSION
    return out, applied


def load(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(
            f"config not found: {p}. Run `oculi init --role server` or "
            "`oculi init --role agent` first."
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
