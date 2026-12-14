"""Tests for the deployment and failure matrix verifier."""
from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / "scripts" /
          "verify_deployment_matrix.py")
SPEC = importlib.util.spec_from_file_location("verify_deployment_matrix", SCRIPT)
assert SPEC and SPEC.loader
matrix = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(matrix)
MATRIX_FILE = Path(__file__).resolve().parents[1] / "docs" / "deployment-matrix.json"


def _data():
    return json.loads(MATRIX_FILE.read_text())


def test_current_matrix_is_valid():
    errors, warnings = matrix.verify(_data())
    assert errors == []
    assert warnings == []


def test_split_lan_and_tablet_cannot_claim_implemented():
    data = copy.deepcopy(_data())
    for row in data["modes"]:
        if row["id"] in ("split-private-lan", "tablet"):
            row["status"] = "implemented"
    errors, _ = matrix.verify(data)
    assert any("split-private-lan" in error for error in errors)
    assert any("tablet" in error for error in errors)


def test_forbidden_scope_fails():
    data = copy.deepcopy(_data())
    data["constraints"]["public_ingress"] = True
    errors, _ = matrix.verify(data)
    assert any("public_ingress" in error for error in errors)


def test_missing_mode_or_failure_fails():
    data = copy.deepcopy(_data())
    data["modes"] = [row for row in data["modes"]
                     if row["id"] != "split-private-lan"]
    data["failures"] = [row for row in data["failures"]
                        if row["id"] != "disk-full"]
    errors, _ = matrix.verify(data)
    assert any("missing modes" in error for error in errors)
    assert any("missing failures" in error for error in errors)


def test_completed_drill_requires_evidence():
    data = copy.deepcopy(_data())
    data["drills"][0]["status"] = "completed"
    data["drills"][0]["evidence"] = []
    errors, _ = matrix.verify(data)
    assert any("completed without evidence" in error for error in errors)


def test_cli_exit_code():
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--file", str(MATRIX_FILE), "--json"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True
