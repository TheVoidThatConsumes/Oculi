#!/usr/bin/env python3
"""Verify the Wyrmwood fleet gate evidence artifacts.

This is a gate tool, not a runtime service. It validates structure and the
stated pass criteria without executing anything and without printing sensor
payloads. Artifacts are expected to contain measurements only; no credentials,
PSKs, or raw captures belong in them.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

SLO_THRESHOLDS = {
    "steady_success_rate": 0.99,
    "p95_latency_ms": 1000.0,
    "recovery_gap_s": 9.0,
}
FILES = ("fleet-slo.json", "fleet-soak.json", "fleet-sizing.json")
PHASE_TOLERANCE_S = 1.0
SECRET_KEYS = {
    "api_key", "auth_token", "credential", "credentials", "password",
    "private_key", "psk", "secret", "token",
}
SECRET_SUFFIXES = ("_credential", "_key", "_password", "_psk", "_secret",
                   "_token")


class EvidenceError(Exception):
    pass


def _number(value, label: str, errors: list[str], *, minimum=None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(f"{label} must be a number")
        return None
    number = float(value)
    if not math.isfinite(number):
        errors.append(f"{label} must be finite")
        return None
    if minimum is not None and number < minimum:
        errors.append(f"{label} must be >= {minimum}")
        return None
    return number


def _integer(value, label: str, errors: list[str], *, minimum=None) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        errors.append(f"{label} must be an integer")
        return None
    if minimum is not None and value < minimum:
        errors.append(f"{label} must be >= {minimum}")
        return None
    return value


def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise EvidenceError(f"missing artifact: {path.name}") from exc
    except (OSError, ValueError) as exc:
        raise EvidenceError(f"cannot read {path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError(f"{path.name} must contain a JSON object")
    return data


def _secret_fields(value, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            label = f"{prefix}.{key}" if prefix else str(key)
            if name in SECRET_KEYS or name.endswith(SECRET_SUFFIXES):
                found.append(label)
            found.extend(_secret_fields(item, label))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_secret_fields(item, f"{prefix}[{index}]"))
    return found


def verify_slo(data: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    required = (
        "steady_success_rate", "p95_latency_ms", "max_gap_s",
        "recovery_s_max", "bad_signature_rejected", "cache_present_all",
        "thresholds", "pass",
    )
    for key in required:
        if key not in data:
            errors.append(f"missing field: {key}")

    rate = _number(data.get("steady_success_rate"), "steady_success_rate",
                   errors, minimum=0.0)
    p95 = _number(data.get("p95_latency_ms"), "p95_latency_ms", errors,
                  minimum=0.0)
    max_gap = _number(data.get("max_gap_s"), "max_gap_s", errors, minimum=0.0)
    recovery = _number(data.get("recovery_s_max"), "recovery_s_max", errors,
                       minimum=0.0)

    thresholds = data.get("thresholds")
    if not isinstance(thresholds, dict):
        errors.append("thresholds must be an object")
    else:
        for key, expected in SLO_THRESHOLDS.items():
            value = thresholds.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                errors.append(f"thresholds.{key} must be a number")
            elif abs(float(value) - expected) > 1e-9:
                errors.append(
                    f"thresholds.{key} is {value}, expected {expected}")

    if rate is not None and rate < SLO_THRESHOLDS["steady_success_rate"]:
        errors.append("steady_success_rate is below 0.99")
    if p95 is not None and p95 > SLO_THRESHOLDS["p95_latency_ms"]:
        errors.append("p95_latency_ms is above 1000")
    if recovery is not None and recovery > SLO_THRESHOLDS["recovery_gap_s"]:
        errors.append("recovery_s_max is above 9")
    if max_gap is not None and max_gap > SLO_THRESHOLDS["recovery_gap_s"]:
        warnings.append("max_gap_s is above the recovery gap threshold")

    if data.get("bad_signature_rejected") is not True:
        errors.append("bad_signature_rejected must be true")
    if data.get("cache_present_all") is not True:
        errors.append("cache_present_all must be true")
    if data.get("pass") is not True:
        errors.append("pass must be true")
    return errors, warnings


def verify_soak(data: dict, expected_sensors: int) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    duration = _number(data.get("duration_s"), "duration_s", errors,
                       minimum=0.001)
    phases = data.get("phases")
    sensors = data.get("sensors")
    if not isinstance(phases, list) or not phases:
        errors.append("phases must be a non-empty array")
        phases = []
    if not isinstance(sensors, list) or not sensors:
        errors.append("sensors must be a non-empty array")
        sensors = []
    if len(sensors) < expected_sensors:
        errors.append(
            f"sensors has {len(sensors)} entries, expected at least "
            f"{expected_sensors}")

    last_start = -1.0
    for index, phase in enumerate(phases):
        label = f"phases[{index}]"
        if not isinstance(phase, dict):
            errors.append(f"{label} must be an object")
            continue
        name = phase.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{label}.name must be a non-empty string")
        start = _number(phase.get("start_s"), f"{label}.start_s", errors,
                        minimum=0.0)
        length = _number(phase.get("duration_s"), f"{label}.duration_s",
                         errors, minimum=0.001)
        if start is not None:
            if start < last_start:
                errors.append(f"{label}.start_s is not ordered")
            last_start = start
        if start is not None and length is not None and duration is not None:
            if start + length > duration + PHASE_TOLERANCE_S:
                errors.append(f"{label} ends after duration_s")

    seen: set[str] = set()
    for index, sensor in enumerate(sensors):
        label = f"sensors[{index}]"
        if not isinstance(sensor, dict):
            errors.append(f"{label} must be an object")
            continue
        sensor_id = sensor.get("sensor_id")
        if not isinstance(sensor_id, str) or not sensor_id.strip():
            errors.append(f"{label}.sensor_id must be a non-empty string")
        elif sensor_id in seen:
            errors.append(f"{label}.sensor_id is duplicated")
        else:
            seen.add(sensor_id)

        attempts = _integer(sensor.get("attempts"), f"{label}.attempts",
                            errors, minimum=0)
        successes = _integer(sensor.get("successes"), f"{label}.successes",
                             errors, minimum=0)
        if attempts is not None and successes is not None and successes > attempts:
            errors.append(f"{label}.successes is greater than attempts")

        success_times = sensor.get("success_times")
        if not isinstance(success_times, list):
            errors.append(f"{label}.success_times must be an array")
            success_times = []
        times: list[float] = []
        for pos, value in enumerate(success_times):
            number = _number(value, f"{label}.success_times[{pos}]", errors,
                             minimum=0.0)
            if number is not None:
                times.append(number)
        if successes is not None and len(success_times) != successes:
            errors.append(
                f"{label}.success_times has {len(success_times)} entries, "
                f"expected {successes}")
        if times != sorted(times):
            errors.append(f"{label}.success_times is not ordered")
        if duration is not None and times:
            # Current artifacts use epoch timestamps; older evidence used
            # seconds relative to the start. Accept either shape and validate
            # the observed span.
            if times[-1] > 1_000_000_000:
                span = times[-1] - times[0]
                if span > duration + PHASE_TOLERANCE_S:
                    errors.append(f"{label}.success_times spans more than duration_s")
            elif times[-1] > duration + PHASE_TOLERANCE_S:
                errors.append(f"{label}.success_times exceeds duration_s")

        latencies = sensor.get("latency_s")
        if not isinstance(latencies, list):
            errors.append(f"{label}.latency_s must be an array")
            latencies = []
        for pos, value in enumerate(latencies):
            _number(value, f"{label}.latency_s[{pos}]", errors, minimum=0.0)
        if attempts is not None and successes is not None and len(latencies) not in (
                attempts, successes):
            errors.append(
                f"{label}.latency_s has {len(latencies)} entries, "
                f"expected {attempts} attempts or {successes} successes")

        max_gap = _number(sensor.get("max_gap_s"), f"{label}.max_gap_s",
                          errors, minimum=0.0)
        if max_gap is not None and max_gap > SLO_THRESHOLDS["recovery_gap_s"]:
            warnings.append(f"{label}.max_gap_s is above 9")

        cache = sensor.get("cache_present")
        if not isinstance(cache, bool):
            errors.append(f"{label}.cache_present must be a boolean")
        elif not cache:
            warnings.append(f"{label}.cache_present is false")

        errors_map = sensor.get("errors")
        if not isinstance(errors_map, dict):
            errors.append(f"{label}.errors must be an object")
        else:
            for message, count in errors_map.items():
                if not isinstance(message, str) or not message:
                    errors.append(f"{label}.errors has a non-string key")
                _integer(count, f"{label}.errors[{message!r}]", errors,
                         minimum=0)
    return errors, warnings


def verify_sizing(data: dict, expected_sensors: int) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    sensors = _integer(data.get("sensors"), "sensors", errors, minimum=1)
    interval = _number(data.get("interval_s"), "interval_s", errors,
                       minimum=0.001)
    _number(data.get("duration_s"), "duration_s", errors, minimum=0.001)
    rpm = _number(data.get("requests_per_minute"), "requests_per_minute",
                  errors, minimum=0.0)
    _integer(data.get("config_bytes"), "config_bytes", errors, minimum=0)
    _number(data.get("process_rss_kb"), "process_rss_kb", errors, minimum=0.0)
    _number(data.get("cpu_seconds"), "cpu_seconds", errors, minimum=0.0)
    per_sensor = _number(data.get("per_sensor_rss_kb_estimate"),
                         "per_sensor_rss_kb_estimate", errors, minimum=0.0)
    if sensors is not None and sensors < expected_sensors:
        errors.append(
            f"sensors is {sensors}, expected at least {expected_sensors}")

    extrapolation = data.get("extrapolation")
    if not isinstance(extrapolation, dict):
        errors.append("extrapolation must be an object")
    else:
        for key in ("10", "50", "100"):
            if key not in extrapolation:
                errors.append(f"extrapolation.{key} is missing")
                continue
            value = extrapolation[key]
            if isinstance(value, dict):
                # Current artifacts group extrapolated facts by sensor count.
                value = value.get("requests_per_minute")
                label = f"extrapolation.{key}.requests_per_minute"
            else:
                label = f"extrapolation.{key}"
            _number(value, label, errors, minimum=0.0)

    note = data.get("note")
    if not isinstance(note, str) or not note.strip():
        errors.append("note must be a non-empty string")
    else:
        lowered = note.lower()
        if "emulat" not in lowered:
            warnings.append("note does not say the fleet was emulated")
        if "not physical" not in lowered:
            warnings.append("note does not say the sensors are not physical radios")
        if "rss" not in lowered or "shared" not in lowered:
            warnings.append("note does not say RSS is shared, not per-sensor")

    if sensors and interval and rpm is not None:
        expected_rpm = sensors * (60.0 / interval)
        if expected_rpm > 0 and abs(rpm - expected_rpm) > expected_rpm * 0.10:
            warnings.append(
                f"requests_per_minute {rpm:g} differs from "
                f"{expected_rpm:g} by more than 10%")
    if per_sensor is not None and per_sensor <= 0:
        warnings.append("per_sensor_rss_kb_estimate is not positive")
    return errors, warnings


def verify_directory(directory: str | Path,
                     expected_sensors: int = 10) -> dict:
    root = Path(directory)
    result = {
        "directory": str(root),
        "expected_sensors": expected_sensors,
        "ok": False,
        "files": {},
        "errors": {},
        "warnings": {},
    }
    loaded: dict[str, dict] = {}
    for name in FILES:
        path = root / name
        result["files"][name] = str(path)
        try:
            loaded[name] = _load(path)
        except EvidenceError as exc:
            result["errors"][name] = [str(exc)]

    if "fleet-slo.json" in loaded:
        result["errors"]["fleet-slo.json"], result["warnings"]["fleet-slo.json"] = (
            verify_slo(loaded["fleet-slo.json"]))
    if "fleet-soak.json" in loaded:
        result["errors"]["fleet-soak.json"], result["warnings"]["fleet-soak.json"] = (
            verify_soak(loaded["fleet-soak.json"], expected_sensors))
    if "fleet-sizing.json" in loaded:
        result["errors"]["fleet-sizing.json"], result["warnings"]["fleet-sizing.json"] = (
            verify_sizing(loaded["fleet-sizing.json"], expected_sensors))
    for name, data in loaded.items():
        secrets = _secret_fields(data)
        if secrets:
            result["errors"].setdefault(name, []).append(
                "possible secret field(s): " + ", ".join(secrets[:10]))
    result["ok"] = (
        len(loaded) == len(FILES)
        and not any(result["errors"].get(name) for name in FILES)
    )
    return result


def _print_human(result: dict) -> None:
    print(f"Fleet evidence: {result['directory']}")
    for name in FILES:
        errors = result["errors"].get(name, [])
        warnings = result["warnings"].get(name, [])
        state = "FAIL" if errors else "OK"
        print(f"  {state:4} {name}")
        for error in errors:
            print(f"        error: {error}")
        for warning in warnings:
            print(f"        warn:  {warning}")
    print("GATE PASS" if result["ok"] else "GATE OPEN")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dir",
        default=str(Path.home() / "research-data" / "harness" / "results"),
        help="directory containing fleet-slo.json, fleet-soak.json, and "
             "fleet-sizing.json")
    parser.add_argument("--sensors", type=int, default=10,
                        help="minimum sensor count (default: 10)")
    parser.add_argument("--json", action="store_true",
                        help="emit a JSON result")
    args = parser.parse_args(argv)
    if args.sensors < 1:
        parser.error("--sensors must be positive")
    result = verify_directory(args.dir, expected_sensors=args.sensors)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_human(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
