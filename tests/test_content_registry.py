"""Tests for the read-only content pack verifier."""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from pathlib import Path

import pytest

from oculi.content import ContentPackError, _canonical, load_pack, verify_pack
from oculi.cli import main


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_pack(tmp_path: Path) -> Path:
    root = tmp_path / "pack"
    (root / "rules").mkdir(parents=True)
    (root / "correlations").mkdir()
    (root / "fixtures").mkdir()
    pack_id = str(uuid.uuid4())
    rule_id = str(uuid.uuid4())
    corr_id = str(uuid.uuid4())
    rule = root / "rules" / "test.yml"
    rule.write_text(f"title: Test rule\nid: {rule_id}\ndetection:\n"
                    "  condition: selection\n"
                    "  selection:\n    event_type: alert\n")
    correlation = root / "correlations" / "test.yml"
    correlation.write_text(f"title: Test correlation\nid: {corr_id}\n"
                           "correlation:\n  type: event_count\n")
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
        "evaluation_owner": "oculi",
        "duplicate_policy": "Oculi must not re-implement atomic rules.",
        "compatibility": {"oculi_event_schema": 1, "sigma": "2.1"},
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
            "owner": "oculi",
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


def _rewrite_fixtures(root: Path, fixtures: dict) -> None:
    fixtures_path = root / "fixtures" / "events.json"
    fixtures_path.write_text(json.dumps(fixtures, sort_keys=True) + "\n")
    manifest = json.loads((root / "pack.json").read_text())
    manifest["fixtures_sha256"] = _sha(fixtures_path.read_bytes())
    manifest["pack_sha256"] = _sha(_canonical({
        "files": sorted(manifest["files"], key=lambda item: item["path"]),
        "fixtures_sha256": manifest["fixtures_sha256"],
        "rules": sorted(item["id"] for item in manifest["rules"]),
        "correlations": sorted(
            item["id"] for item in manifest["correlations"]),
    }).encode())
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")


def test_valid_pack_verifies(tmp_path: Path):
    root = _make_pack(tmp_path)
    result = verify_pack(root)
    assert result["ok"] is True, result["errors"]
    assert result["counts"] == {
        "files": 2, "rules": 1, "correlations": 1, "deprecated": 0}
    assert result["fixtures"] == {"executed": 1, "skipped": 0,
                                   "correlations_skipped": 1}
    assert load_pack(root)["pack_id"] == result["pack_id"]


def test_fixture_execution_rejects_matching_negative(tmp_path: Path):
    root = _make_pack(tmp_path)
    fixtures = json.loads(
        (root / "fixtures" / "events.json").read_text())
    rule_id = next(iter(fixtures["fixtures"]))
    fixtures["fixtures"][rule_id]["negative"] = {"event_type": "alert"}
    _rewrite_fixtures(root, fixtures)
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("negative event matched" in error
               for error in result["errors"])
    assert result["fixtures"]["executed"] == 1


def test_pack_rules_carry_manifest_identity(tmp_path: Path):
    from oculi.content import load_pack_rules

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    rules = load_pack_rules(root, manifest)
    assert len(rules) == 1
    meta = rules[0]["_content"]
    assert meta["pack_id"] == manifest["pack_id"]
    assert meta["version"] == "1.0.0"
    assert meta["revision"] == manifest["rules"][0]["sha256"]

    from oculi import sigma
    fixtures = json.loads(
        (root / "fixtures" / "events.json").read_text())
    alert = sigma.to_alert(
        rules[0], fixtures["fixtures"][manifest["rules"][0]["id"]]["positive"])
    assert alert["data"]["alert"]["signature_id"] == manifest["rules"][0]["id"]
    assert alert["data"]["alert"]["signature_rev"] == meta["revision"]


def test_compatibility_ranges_are_enforced(tmp_path: Path):
    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    manifest["compatibility"]["min_oculi_version"] = "99.0.0"
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("requires Oculi >=" in error for error in result["errors"])

    manifest["compatibility"] = {
        "oculi_event_schema": 1,
        "oculi": ">=0.1.0,<1.0.0",
    }
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    assert verify_pack(root)["ok"] is True

    manifest["compatibility"]["oculi"] = "not-a-range"
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("unsupported version constraint" in error
               for error in result["errors"])


def test_signed_pack_verification(tmp_path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    key = Ed25519PrivateKey.generate()
    public_path = tmp_path / "pack.pub.pem"
    public_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    signature = key.sign(json.dumps(
        manifest, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode())
    (root / "pack.json.sig").write_text(json.dumps({
        "algorithm": "ed25519",
        "signature": base64.b64encode(signature).decode(),
    }))

    result = verify_pack(root, public_key=public_path)
    assert result["ok"] is True, result["errors"]
    assert result["signature"] == "verified"

    manifest["rules"][0]["title"] = "tampered"
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    result = verify_pack(root, public_key=public_path)
    assert result["ok"] is False
    assert result["signature"] == "invalid"
    assert any("signature verification failed" in error
               for error in result["errors"])


def test_sign_content_pack_script(tmp_path: Path):
    import subprocess
    import sys

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    root = _make_pack(tmp_path)
    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "pack.pem"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    public_path = tmp_path / "pack.pub.pem"
    public_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))

    script = Path(__file__).resolve().parents[1] / "scripts" / "sign-content-pack.py"
    proc = subprocess.run(
        [sys.executable, str(script), str(root), "--key", str(key_path)],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr

    result = verify_pack(root, public_key=public_path)
    assert result["signature"] == "verified", result["errors"]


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


def test_cli_install_and_status(tmp_path: Path, capsys):
    from types import SimpleNamespace
    from oculi.cli import _cmd_content

    root = _make_pack(tmp_path)
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({
        "role": "server",
        "storage": {"backend": "sqlite", "path": str(tmp_path / "events.db")},
    }))
    assert _cmd_content(SimpleNamespace(
        content_action="install", config=str(cfg), pack=str(root),
        actor="tester", json=True)) == 0
    out = capsys.readouterr().out
    assert "test-pack" in out
    assert _cmd_content(SimpleNamespace(
        content_action="status", config=str(cfg), json=True)) == 0
    out = capsys.readouterr().out
    assert "1.0.0" in out
    assert "test_rule" in out


def test_cli_content_rollback(tmp_path: Path, capsys):
    from types import SimpleNamespace
    from oculi.cli import _cmd_content
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({
        "role": "server",
        "storage": {"backend": "sqlite", "path": str(tmp_path / "events.db")},
    }))
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    try:
        storage.install_content_pack(
            manifest, actor="tester", source=str(root))
        second = json.loads(json.dumps(manifest))
        second["version"] = "1.0.1"
        second["pack_sha256"] = "e" * 64
        storage.install_content_pack(
            second, actor="tester", source=str(root))
    finally:
        storage.close()
    assert _cmd_content(SimpleNamespace(
        content_action="rollback", config=str(cfg), name="test-pack",
        version="1.0.0", actor="tester", json=True)) == 0
    out = capsys.readouterr().out
    assert '"version": "1.0.0"' in out


def test_content_upgrade_diff_downgrade_guard_and_rollback(tmp_path: Path):
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    try:
        storage.install_content_pack(
            manifest, actor="tester", source=str(root))
        second = json.loads(json.dumps(manifest))
        second["version"] = "1.0.1"
        second["pack_sha256"] = "c" * 64
        old_rule = manifest["rules"][0]["id"]
        new_rule = str(uuid.uuid4())
        second["rules"][0]["id"] = new_rule
        second["deprecated"] = [{
            "id": old_rule, "date": "2026-12-08", "reason": "replaced",
            "replaced_by": new_rule,
        }]
        installed = storage.install_content_pack(
            second, actor="tester", source=str(root))
        assert installed["upgrade"]["rules"]["added"] == [new_rule]
        assert installed["upgrade"]["rules"]["removed"] == [old_rule]

        with pytest.raises(ValueError, match="downgrade"):
            storage.install_content_pack(
                manifest, actor="tester", source=str(root))
        rolled = storage.activate_content_pack(
            "test-pack", "1.0.0", actor="tester")
        assert rolled["version"] == "1.0.0"
        assert rolled["upgrade"]["rules"]["added"] == [old_rule]
        assert rolled["upgrade"]["rules"]["removed"] == [new_rule]
        registry = storage.content_registry()
        assert registry["active"]["version"] == "1.0.0"
        assert any(item["action"] == "rollback"
                   for item in registry["installs"])
    finally:
        storage.close()


def test_content_removal_requires_deprecated_ledger(tmp_path: Path):
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    try:
        storage.install_content_pack(
            manifest, actor="tester", source=str(root))
        target = json.loads(json.dumps(manifest))
        target["version"] = "1.1.0"
        target["pack_sha256"] = "d" * 64
        target["rules"] = []
        target["correlations"] = []
        with pytest.raises(ValueError, match="deprecated"):
            storage.install_content_pack(
                target, actor="tester", source=str(root))
        target["deprecated"] = [
            {"id": manifest["rules"][0]["id"], "date": "2026-12-08",
             "reason": "removed"},
            {"id": manifest["correlations"][0]["id"], "date": "2026-12-08",
             "reason": "removed"},
        ]
        installed = storage.install_content_pack(
            target, actor="tester", source=str(root))
        assert installed["upgrade"]["rules"]["removed"] == [
            manifest["rules"][0]["id"]]
        assert installed["upgrade"]["correlations"]["removed"] == [
            manifest["correlations"][0]["id"]]
    finally:
        storage.close()


def test_deprecated_rule_requires_ledger_and_is_not_evaluated(tmp_path: Path):
    from oculi.content import load_active_pack_rules

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    rule_id = manifest["rules"][0]["id"]
    manifest["rules"][0]["status"] = "deprecated"
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    result = verify_pack(root)
    assert result["ok"] is False
    assert any("deprecated ledger" in error for error in result["errors"])

    manifest["deprecated"] = [{
        "id": rule_id, "date": "2026-12-08", "reason": "retired",
        "replaced_by": str(uuid.uuid4()),
    }]
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    assert verify_pack(root)["ok"] is True

    class FakeStorage:
        @staticmethod
        def content_registry():
            return {"active": {"source": str(root), "manifest": manifest}}

    assert load_active_pack_rules(FakeStorage()) == []


def test_storage_install_is_idempotent_and_keeps_history(tmp_path: Path):
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    try:
        first = storage.install_content_pack(
            manifest, actor="tester", source=str(root))
        assert first["active"] is True
        assert first["rules"][0]["rule_id"] == manifest["rules"][0]["id"]
        again = storage.install_content_pack(
            manifest, actor="tester", source=str(root))
        assert again["pack_sha256"] == first["pack_sha256"]
        registry = storage.content_registry()
        assert len(registry["packs"]) == 1
        assert len(registry["installs"]) == 1

        second = json.loads(json.dumps(manifest))
        second["version"] = "1.0.1"
        second["pack_sha256"] = "b" * 64
        installed = storage.install_content_pack(
            second, actor="tester", source=str(root))
        assert installed["active"] is True
        registry = storage.content_registry()
        assert len(registry["packs"]) == 2
        assert len(registry["installs"]) == 2
        assert registry["active"]["version"] == "1.0.1"
        assert sum(1 for item in registry["packs"] if item["active"]) == 1

        from oculi.content import load_active_pack_rules
        active_rules = load_active_pack_rules(storage)
        assert [rule["id"] for rule in active_rules] == [
            manifest["rules"][0]["id"]]
    finally:
        storage.close()


def test_api_reads_content_registry(tmp_path: Path):
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from oculi.auth import Auth
    from oculi.correlate import Correlator
    from oculi.server import _build_handler
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    storage.install_content_pack(manifest, actor="tester")
    handler = _build_handler(
        storage, Auth(tmp_path / "users.json"), Correlator(), None, [], {},
        tmp_path)
    handler.tls = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_address[1]}"
                "/api/v1/content/packs", timeout=10) as response:
            body = json.loads(response.read())
        assert response.status == 200
        assert body["active"]["version"] == "1.0.0"
        assert len(body["active"]["rules"]) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_storage_replaces_corrected_pack_same_version(tmp_path: Path):
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    try:
        storage.install_content_pack(manifest, actor="tester")
        corrected = json.loads(json.dumps(manifest))
        corrected["pack_sha256"] = "d" * 64
        replaced = storage.install_content_pack(
            corrected, actor="tester", replace=True)
        assert replaced["pack_sha256"] == "d" * 64
        registry = storage.content_registry()
        assert len(registry["packs"]) == 1
        assert [row["action"] for row in registry["installs"]] == [
            "replace", "install"]
    finally:
        storage.close()


def test_storage_rejects_changed_digest_for_same_version(tmp_path: Path):
    from oculi.storage import Storage

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    storage = Storage(tmp_path / "events.db")
    try:
        storage.install_content_pack(manifest, actor="tester")
        changed = json.loads(json.dumps(manifest))
        changed["pack_sha256"] = "c" * 64
        with pytest.raises(ValueError, match="different digest"):
            storage.install_content_pack(changed, actor="tester")
    finally:
        storage.close()


def test_legacy_pack_owner_and_schema_keys_are_accepted(tmp_path: Path):
    from oculi.content import verify_pack

    root = _make_pack(tmp_path)
    manifest = json.loads((root / "pack.json").read_text())
    manifest["evaluation_owner"] = "ocelli"
    manifest["compatibility"] = {"ocelli_event_schema": 1, "sigma": "2.1"}
    (root / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n")
    result = verify_pack(root)
    assert result["ok"] is True, result["errors"]


def test_bundled_wyrm_pack_if_present():
    # Sibling checkout, wherever the repository lives.
    root = (Path(__file__).resolve().parents[1].parent
            / "wyrm" / "packaging" / "sigma")
    if not (root / "pack.json").is_file():
        pytest.skip("Wyrmwood checkout is not present")
    result = verify_pack(root)
    assert result["ok"] is True, result["errors"]
    assert result["counts"]["rules"] >= 1
