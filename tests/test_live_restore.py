"""Maintenance flag and live-restore helper safety boundaries."""
from __future__ import annotations

import importlib.util
import json
import stat
from pathlib import Path

import pytest

from ocelli import maintenance

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "enterprise" / "free" / "backup" / "ocelli-restore-live.py"


def _load():
    spec = importlib.util.spec_from_file_location("ocelli_restore_live", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_maintenance_flag_round_trip(tmp_path: Path):
    path = tmp_path / "maintenance.json"
    assert maintenance.status(path)["enabled"] is False
    state = maintenance.enable("live restore", "admin", path=path)
    assert state["enabled"] is True
    assert state["reason"] == "live restore"
    assert maintenance.status(path)["actor"] == "admin"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert maintenance.disable(path) is True
    assert maintenance.status(path)["enabled"] is False


def test_live_restore_rejects_unsafe_snapshot_and_phrase(tmp_path: Path):
    module = _load()
    assert module.main(["../escape", "--preflight"]) == 2
    assert module.main(["e95f4e1c"]) == 2
    assert module.CONFIRM_PHRASE == "LIVE-RESTORE"


def test_live_restore_identifiers_and_maintenance_file(tmp_path: Path):
    module = _load()
    assert module._ident("ocelli_pre_live_20260101t000000z")
    for value in ("ocelli;drop", "ocelli pre", "../ocelli", ""):
        with pytest.raises(module.RestoreError):
            module._ident(value)
    state = tmp_path / "state"
    module._maintenance_enable(state, "restore", "admin")
    assert module._maintenance_enabled(state) is True
    payload = json.loads((state / "maintenance.json").read_text())
    assert payload["enabled"] is True and payload["actor"] == "admin"
    module._maintenance_disable(state)
    assert module._maintenance_enabled(state) is False
