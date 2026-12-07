"""Tests for the read-only content pack verifier."""
from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path

import pytest

from ocelli.content import ContentPackError, _canonical, load_pack, verify_pack
from ocelli.cli import main


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_pack(tmp_path: Path) -> Path:
    root = tmp_path / "pack"
    (root / "rules").mkdir(parents=True)
    (root / "correlations").mkdir()
    (root / "fixtures").mkdir()
    rule = root / "rules" / "test.yml"
    rule.write_text("title: Test rule\ndetection:\n  condition: selection\n"
                    "  selection:\n    event_type: alert\n")
    correlation = root / "correlations" / "test.yml"
    correlation.write_text("title: Test correlation\n"
                           "correlation:\n  type: event_count\n")
    pack_id = str(uuid.uuid4())
    rule_id = str(uuid.uuid4())
    corr_id = str(uuid.uuid4())
    fixtures = {
        "pack_id": pack_id,
        "fixtures": {
            rule_id: {
                "positive": {"event_type": "alert"},
                "negative": {"event_type": "flow"},
            },
        },
        "correlations": {
            corr_id: {"events": [{"id": "a"}, {"id": "b"}],
                      "negative_events": []},
        },
    }
    fixtures_path = root / "fixtures" / "events.json"
    fixtures_path.write_text(json.dumps(fixtures, sort_keys=True) + "\n")
    files = [
        {"path": "rules/test.yml", "sha256": _sha(rule.read_bytes())},
        {"path": "correlations/test.yml",
         "sha256": _sha(correlation.read_bytes())},
    ]
    manifest = {
        "schema_version": 1,
        "pack_id": pack_id,
        "name": "test-pack",
        "version": "1.0.0",
        "created": "2026-12-07",
        "sigma_version": "2.1",
        "event_schema_version": 1,
        "content_owner": "wyrmwood",
        "evaluation_owner": "ocelli",
        "duplicate_policy": "Ocelli must not re-implement atomic rules.",
        "compatibility": {"ocelli_event_schema": 1, "sigma": "2.1"},
        "files": files,
        "rules": [{
            "id": rule_id,
            "name": "test_rule",
            "title": "Test rule",
            "level": "high",
            "status": "test",
            "source": "wyrm-ids",
            "file": "rules/test.yml",
            "sha256": _sha(rule.read_bytes()),
            "owner": "wyrmwood",
            "fixture": "fixtures/events.json",
        }],
        "correlations": [{
            "id": corr_id,
            "name": "test_corr",
            "title": "Test correlation",
            "type": "event_count",
            "file": "correlations/test.yml",
            "sha256": _sha(correlation.read_bytes()),
            "owner": "ocelli",
            "fixture": "fixtures/events.json",
        }],
        "fixtures": "fixtures/events.json",
        "fixtures_sha256": _sha(fixtures_path.read_bytes()),
        "deprecated": [],
    }
    manifest["pack_sha256"] = _sha(_canonical({
        "files": sorted(files, key=lambda item: item["path"]),
        "fixtures_sha256": manifest["fixtures_sha256"],
        "rules": sorted([rule_id]),
        "correlations": sorted([corr_id]),
    }).encode())
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return root


def test_valid_pack_verifies(tmp_path: Path):
    root = _make_pack(tmp_path)
    result = verify_pack(root)
    assert result["ok"] is True, result["errors"]
    assert result["counts"] == {
        "files": 2, "rules": 1, "correlations": 1, "deprecated": 0}
    assert load_pack(root)["pack_id"] == result["pack_id"]


def test_file_hash_mismatch_fails(tmp_path: Path):
    root = _make_pack(tmp_path)
    (root / "rules" / "test.yml").write_text("tampered\n")
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("does not match" in error for error in result["errors"])


def test_pack_digest_mismatch_fails(tmp_path: Path):
    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    manifest["pack_sha256"] = "0" * 64
    (root / "pack.json").write_text(json.dumps(manifest))
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("pack_sha256" in error for error in result["errors"])


def test_missing_fixture_fails(tmp_path: Path):
    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    fixtures = json.loads((root / "fixtures" / "events.json").read_text())
    fixtures["fixtures"] = {}
    (root / "fixtures" / "events.json").write_text(json.dumps(fixtures))
    manifest["fixtures_sha256"] = _sha(
        (root / "fixtures" / "events.json").read_bytes())
    # Pack digest must change too, but the fixture check should still fail.
    (root / "pack.json").write_text(json.dumps(manifest))
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("missing rule fixture" in error for error in result["errors"])


def test_path_traversal_fails(tmp_path: Path):
    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    manifest["files"][0]["path"] = "../rules/test.yml"
    (root / "pack.json").write_text(json.dumps(manifest))
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("must not be absolute" in error for error in result["errors"])


def test_bad_pack_raises_for_loader(tmp_path: Path):
    root = _make_pack(tmp_path)
    (root / "pack.json").write_text("{}")
    with pytest.raises(ContentPackError):
        load_pack(root)


def test_cli_verifies_pack(tmp_path: Path):
    root = _make_pack(tmp_path)
    assert main(["content", "verify", "--pack", str(root)]) == 0


def test_bundled_wyrm_pack_if_present():
    root = Path("/home/harbinger/Documents/GitHub/wyrm/packaging/sigma")
    if not (root / "pack.json").is_file():
        pytest.skip("Wyrmwood checkout is not present")
    result = verify_pack(root)
    assert result["ok"] is True, result["errors"]
    assert result["counts"]["rules"] >= 1
