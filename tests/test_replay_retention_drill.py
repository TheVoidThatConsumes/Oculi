"""Replay/retention drill smoke test."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "replay_retention_drill.py"


def _load():
    spec = importlib.util.spec_from_file_location("replay_drill", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_replay_retention_drill_prunes_and_replays(tmp_path: Path):
    module = _load()
    result = module.run_drill(
        events=100, replay_limit=50, workdir=tmp_path / "drill",
        keep=True)
    assert result["ok"] is True
    assert result["events_generated"] == 100
    assert result["pruned"] == 10
    assert result["after"]["flow"] == 90
    assert result["replay_events"] == 50
