#!/usr/bin/env python3
"""Validate the Ocelli deployment and failure matrix.

The matrix is a claims document. This verifier fails closed on missing modes,
unvalidated claims presented as implemented, forbidden network scope, or rows
without evidence.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MODES = {"bundled-local", "headless", "sensor-only", "split-private-lan",
         "tablet"}
FAILURES = {"wyrmwood-down", "ocelli-down", "web-down", "vpn-down",
            "dns-mdns-down", "outbox-blocked", "disk-full", "clock-skew",
            "certificate-expiry"}
DRILLS = {"stop-ocelli", "stop-wyrmwood", "stop-web", "break-dns-mdns",
          "outbox-block", "disk-full", "certificate-expiry"}
MODE_STATUS = {"implemented", "partial", "designed", "not_validated",
               "blocked"}
FAILURE_STATUS = MODE_STATUS
DRILL_STATUS = {"planned", "partial", "completed", "failed"}
OWNERS = {"ocelli", "wyrmwood", "joint"}


def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"missing matrix: {path}") from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read matrix: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("matrix must contain a JSON object")
    return data


def verify(data: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    constraints = data.get("constraints")
    if not isinstance(constraints, dict):
        errors.append("constraints must be an object")
    else:
        for key in ("public_ingress", "public_relay", "cloud_dependency",
                    "cross_network_vpn", "paid_ingress"):
            if constraints.get(key) is not False:
                errors.append(f"constraints.{key} must be false")
    if "same-lan" not in str(data.get("scope", "")).lower():
        errors.append("scope must state same-LAN")

    modes = data.get("modes")
    if not isinstance(modes, list):
        errors.append("modes must be an array")
        modes = []
    seen_modes: set[str] = set()
    for index, row in enumerate(modes):
        label = f"modes[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        mode_id = row.get("id")
        if mode_id not in MODES:
            errors.append(f"{label}.id is not a known mode")
            continue
        if mode_id in seen_modes:
            errors.append(f"{label}.id is duplicated")
        seen_modes.add(mode_id)
        if row.get("status") not in MODE_STATUS:
            errors.append(f"{label}.status is invalid")
        if row.get("owner") not in OWNERS:
            errors.append(f"{label}.owner is invalid")
        evidence = row.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            errors.append(f"{label}.evidence must be non-empty")
        notes = str(row.get("notes", "")).lower()
        if "same lan" not in notes or "no public ingress" not in notes:
            warnings.append(
                f"{label}.notes should repeat same-LAN and no-public-ingress")
    missing_modes = MODES - seen_modes
    if missing_modes:
        errors.append("missing modes: " + ", ".join(sorted(missing_modes)))

    for index, row in enumerate(modes):
        if not isinstance(row, dict):
            continue
        mode_id = row.get("id")
        status = row.get("status")
        if mode_id == "split-private-lan" and status not in (
                "designed", "not_validated"):
            errors.append("split-private-lan must remain designed or not validated")
        if mode_id == "tablet" and status not in ("blocked", "not_validated"):
            errors.append("tablet must remain blocked or not validated")
        if status == "implemented" and not row.get("evidence"):
            errors.append(f"{mode_id} is implemented without evidence")

    failures = data.get("failures")
    if not isinstance(failures, list):
        errors.append("failures must be an array")
        failures = []
    seen_failures: set[str] = set()
    for index, row in enumerate(failures):
        label = f"failures[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        failure_id = row.get("id")
        if failure_id not in FAILURES:
            errors.append(f"{label}.id is not a known failure")
            continue
        if failure_id in seen_failures:
            errors.append(f"{label}.id is duplicated")
        seen_failures.add(failure_id)
        if row.get("status") not in FAILURE_STATUS:
            errors.append(f"{label}.status is invalid")
        if row.get("owner") not in OWNERS:
            errors.append(f"{label}.owner is invalid")
        evidence = row.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            errors.append(f"{label}.evidence must be non-empty")
    missing_failures = FAILURES - seen_failures
    if missing_failures:
        errors.append("missing failures: " + ", ".join(sorted(missing_failures)))

    drills = data.get("drills")
    if not isinstance(drills, list):
        errors.append("drills must be an array")
        drills = []
    seen_drills: set[str] = set()
    for index, row in enumerate(drills):
        label = f"drills[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        drill_id = row.get("id")
        if drill_id not in DRILLS:
            errors.append(f"{label}.id is not a known drill")
            continue
        if drill_id in seen_drills:
            errors.append(f"{label}.id is duplicated")
        seen_drills.add(drill_id)
        if row.get("status") not in DRILL_STATUS:
            errors.append(f"{label}.status is invalid")
        if row.get("status") == "completed" and not row.get("evidence"):
            errors.append(f"{label} is completed without evidence")
    missing_drills = DRILLS - seen_drills
    if missing_drills:
        errors.append("missing drills: " + ", ".join(sorted(missing_drills)))
    return errors, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        default=str(Path(__file__).resolve().parents[1] / "docs" /
                    "deployment-matrix.json"),
        help="matrix JSON path")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        data = _load(Path(args.file))
        errors, warnings = verify(data)
    except ValueError as exc:
        errors, warnings = [str(exc)], []
    result = {
        "file": args.file,
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Deployment matrix: {args.file}")
        for error in errors:
            print(f"  error: {error}")
        for warning in warnings:
            print(f"  warn:  {warning}")
        print("MATRIX OK" if result["ok"] else "MATRIX INVALID")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
