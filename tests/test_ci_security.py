"""CI security-gate policy tests."""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SECURITY = ROOT / ".github" / "workflows" / "security.yml"


def _load_verifier():
    path = ROOT / "scripts" / "verify_supply_chain.py"
    spec = importlib.util.spec_from_file_location("verify_supply_chain_ci", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _workflow() -> dict:
    return yaml.safe_load(SECURITY.read_text())


def _triggers(data: dict) -> dict:
    # PyYAML 1.1 resolves the bare key `on` to True.
    value = data.get("on", data.get(True))
    assert isinstance(value, dict), "security workflow has no trigger map"
    return value


def test_security_workflow_exists_and_has_required_gates():
    data = _workflow()
    jobs = data["jobs"]
    assert {"gitleaks", "supply-chain", "python-security", "vsac", "sbom",
            "ui", "release-gate"} <= set(jobs)

    triggers = _triggers(data)
    assert "push" in triggers and "pull_request" in triggers
    assert triggers["workflow_run"]["workflows"] == ["release"]

    text = json.dumps(data)
    for token in ("verify_supply_chain.py --actions", "pip-audit",
                  "bandit", "semgrep", "vsac", "verify-release.sh",
                  "--require-hashes"):
        assert token in text, f"security workflow is missing {token}"


def test_owned_workflows_pin_actions_by_commit_sha():
    verify = _load_verifier()
    assert verify.check_actions(ROOT) == []


def test_security_workflow_actions_are_sha_pinned():
    data = _workflow()
    text = json.dumps(data)
    refs = re.findall(r'"uses":\s*"([^"]+)"', text)
    assert refs
    for ref in refs:
        assert re.search(r"@[0-9a-f]{40}$", ref), f"unpinned action: {ref}"


def test_release_gate_compensates_for_fail_open_release():
    data = _workflow()
    text = json.dumps(data)
    assert "ocelli-dist-signed" in text
    assert "verify-release.sh dist" in text
    assert "workflow_run.conclusion == 'success'" in text
    # The release workflow still contains its signing and verification steps;
    # the gate above is what turns unsigned artifacts into a failure even when
    # release.yml itself exits successfully without a key.
    release = (ROOT / ".github/workflows/release.yml").read_text()
    assert "gpg --batch --verify" in release


def test_sbom_job_uses_pinned_generator():
    data = _workflow()
    text = json.dumps(data)
    assert "anchore/sbom-action@" in text
    assert "ocelli.spdx.json" in text


def test_vsac_wrapper_fails_closed_when_required_and_missing():
    if not shutil.which("bash"):
        pytest.skip("bash is not available")
    env = {"VSAC_BIN": "/nonexistent/vsac"}
    proc = subprocess.run(
        ["bash", str(ROOT / "scripts" / "run-vsac.sh"), "--require"],
        capture_output=True, text=True, check=False, env=env,
    )
    assert proc.returncode != 0
    assert "vsac is not installed" in proc.stderr
