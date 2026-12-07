"""Keep the first-run CLI small and verify every command parser opens."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ["up", "status", "backup", "restore"]
ADVANCED = [
    "init", "server", "agent", "geoip", "user", "report", "doctor",
    "rules", "tls", "maintenance", "rollup", "keys", "partitions",
    "migrate", "export", "archive", "replica",
]


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "ocelli.cli", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=20,
    )


def test_public_help_is_small_and_advanced_commands_still_parse():
    top = _run("--help")
    assert top.returncode == 0
    assert "==SUPPRESS==" not in top.stdout
    for name in PUBLIC:
        assert name in top.stdout
    for name in ADVANCED:
        assert f"    {name} " not in top.stdout
        result = _run(name, "--help")
        assert result.returncode == 0, (name, result.stderr)
        assert "usage:" in result.stdout
