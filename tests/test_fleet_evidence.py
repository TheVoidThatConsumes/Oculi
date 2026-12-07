"""Tests for the Wyrmwood fleet gate evidence verifier."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).resolve().parents[1] / "scripts" /
          "verify_fleet_evidence.py")
SPEC = importlib.util.spec_from_file_location("verify_fleet_evidence", SCRIPT)
assert SPEC and SPEC.loader
fleet = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fleet)


def _slo(**overrides):
    data = {
        "steady_success_rate": 0.995,
        "p95_latency_ms": 120,
        "max_gap_s": 4.5,
        "recovery_s_max": 7,
        "bad_signature_rejected": True,
        "cache_present_all": True,
        "thresholds": {
            "steady_success_rate": 0.99,
            "p95_latency_ms": 1000,
            "recovery_gap_s": 9,
        },
        "pass": True,
    }
    data.update(overrides)
    return data


def _soak(sensors=10):
    rows = []
    for index in range(sensors):
        rows.append({
            "sensor_id": f"sensor-{index:02d}",
            "attempts": 300,
            "successes": 300,
            "success_times": [round(i * 2.0, 3) for i in range(300)],
            "errors": {},
            "latency_s": [0.05] * 300,
            "max_gap_s": 4.0,
            "cache_present": True,
        })
    return {
        "duration_s": 600,
        "phases": [
            {"name": "normal", "start_s": 0, "duration_s": 120},
            {"name": "503", "start_s": 120, "duration_s": 60},
            {"name": "recovery", "start_s": 180, "duration_s": 120},
            {"name": "bad-signature", "start_s": 300, "duration_s": 60},
            {"name": "recovery", "start_s": 360, "duration_s": 240},
        ],
        "sensors": rows,
    }


def _sizing(**overrides):
    data = {
        "sensors": 10,
        "interval_s": 2,
        "duration_s": 600,
        "requests_per_minute": 300,
        "config_bytes": 4096,
        "process_rss_kb": 200000,
        "cpu_seconds": 12.5,
        "per_sensor_rss_kb_estimate": 9000,
        "extrapolation": {"10": 90000, "50": 450000, "100": 900000},
        "note": ("Emulated 10 agents in one process, 600s, normal/503/"
                 "recovery/bad-signature/recovery. Not physical radios; "
                 "RSS is shared, not per-sensor."),
    }
    data.update(overrides)
    return data


def _write(tmp_path: Path, *, slo=None, soak=None, sizing=None):
    (tmp_path / "fleet-slo.json").write_text(
        json.dumps(slo if slo is not None else _slo()))
    (tmp_path / "fleet-soak.json").write_text(
        json.dumps(soak if soak is not None else _soak()))
    (tmp_path / "fleet-sizing.json").write_text(
        json.dumps(sizing if sizing is not None else _sizing()))


def test_valid_evidence_passes(tmp_path: Path):
    _write(tmp_path)
    result = fleet.verify_directory(tmp_path)
    assert result["ok"] is True
    assert result["errors"] == {
        "fleet-slo.json": [],
        "fleet-soak.json": [],
        "fleet-sizing.json": [],
    }


def test_slo_failure_criteria():
    assert fleet.verify_slo(_slo(steady_success_rate=0.98))[0]
    assert fleet.verify_slo(_slo(p95_latency_ms=1001))[0]
    assert fleet.verify_slo(_slo(recovery_s_max=10))[0]
    assert fleet.verify_slo(_slo(bad_signature_rejected=False))[0]
    assert fleet.verify_slo(_slo(cache_present_all=False))[0]
    assert fleet.verify_slo(_slo(**{"pass": False}))[0]
    assert fleet.verify_slo(_slo(thresholds={"steady_success_rate": 0.98,
                                             "p95_latency_ms": 1000,
                                             "recovery_gap_s": 9}))[0]


def test_soak_requires_ten_sensors_and_consistent_times(tmp_path: Path):
    _write(tmp_path, soak=_soak(9))
    assert "at least 10" in " ".join(
        fleet.verify_directory(tmp_path)["errors"]["fleet-soak.json"])
    soak = _soak()
    soak["sensors"][0]["success_times"] = soak["sensors"][0]["success_times"][:-1]
    _write(tmp_path, soak=soak)
    assert fleet.verify_directory(tmp_path)["ok"] is False


def test_soak_accepts_epoch_times_and_attempt_latency():
    errors, warnings = fleet.verify_soak(
        {"duration_s": 600,
         "phases": [{"name": "normal", "start_s": 0, "duration_s": 600}],
         "sensors": [{
             "sensor_id": "sensor-00", "attempts": 3, "successes": 2,
             "success_times": [1_700_000_000, 1_700_000_002],
             "errors": {"HTTP 503": 1},
             "latency_s": [0.1, 0.2, 0.3],
             "max_gap_s": 2, "cache_present": True,
         }]}, expected_sensors=1)
    assert errors == []
    assert warnings == []


def test_sizing_accepts_nested_extrapolation():
    data = _sizing(
        extrapolation={
            "10": {"requests_per_minute": 299.1},
            "50": {"requests_per_minute": 1495.5},
            "100": {"requests_per_minute": 2991.0},
        },
        note=("Threads in one process; RSS is shared, not per-sensor. "
              "Emulation, not physical radios."),
    )
    errors, warnings = fleet.verify_sizing(data, expected_sensors=10)
    assert errors == []
    assert warnings == []


def test_soak_cache_false_is_a_warning_not_a_failure():
    errors, warnings = fleet.verify_soak(
        {"duration_s": 600, "phases": [{"name": "normal", "start_s": 0,
                                        "duration_s": 600}],
         "sensors": [{
             "sensor_id": "sensor-00", "attempts": 1, "successes": 1,
             "success_times": [1], "errors": {}, "latency_s": [0.1],
             "max_gap_s": 1, "cache_present": False,
         }]}, expected_sensors=1)
    assert errors == []
    assert any("cache_present" in warning for warning in warnings)


def test_sizing_requires_fields_and_disclosure():
    errors, warnings = fleet.verify_sizing(
        _sizing(extrapolation={"10": 1}), expected_sensors=10)
    assert errors
    errors, warnings = fleet.verify_sizing(
        _sizing(note="short note"), expected_sensors=10)
    assert errors == []
    assert warnings


def test_secret_shaped_fields_fail(tmp_path: Path):
    slo = _slo()
    slo["psk"] = "must-not-be-here"
    _write(tmp_path, slo=slo)
    result = fleet.verify_directory(tmp_path)
    assert result["ok"] is False
    assert "possible secret field" in " ".join(
        result["errors"]["fleet-slo.json"])


def test_missing_artifact_fails(tmp_path: Path):
    result = fleet.verify_directory(tmp_path)
    assert result["ok"] is False
    assert "missing artifact" in result["errors"]["fleet-slo.json"][0]


def test_cli_json_exit_code(tmp_path: Path):
    _write(tmp_path)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--dir", str(tmp_path), "--json"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
