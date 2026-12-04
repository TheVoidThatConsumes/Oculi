"""Supply-chain policy tests: pinning, offline URLs, and hash locks."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_verifier():
    path = ROOT / "scripts" / "verify_supply_chain.py"
    spec = importlib.util.spec_from_file_location("verify_supply_chain", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


verify = _load_verifier()


def test_all_container_images_are_digest_pinned():
    assert verify.check_images(ROOT) == []


def test_web_assets_have_no_external_runtime_urls():
    assert verify.check_web_assets(ROOT) == []


def test_python_runtime_has_no_new_external_url_constants():
    assert verify.check_python_runtime_urls(ROOT) == []


def test_requirement_locks_are_fully_hash_pinned():
    assert verify.check_requirements(ROOT) == []


def test_pyproject_build_backend_is_exactly_pinned():
    import tomllib

    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert data["build-system"]["requires"] == ["hatchling==1.33.0"]


def test_minio_latest_and_dockerhub_reference_are_gone():
    combined = "\n".join(
        (ROOT / rel).read_text()
        for rel in ("enterprise/docker-compose.yml", "config/container-images.txt")
    )
    assert "minio/minio:latest" not in combined
    assert "quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:" in combined


def test_verifier_rejects_unpinned_image(tmp_path: Path):
    (tmp_path / "config").mkdir()
    (tmp_path / "enterprise" / "ha").mkdir(parents=True)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "config/container-images.txt").write_text("postgres:latest\n")
    (tmp_path / "enterprise/docker-compose.yml").write_text(
        "services:\n  db:\n    image: postgres:latest\n"
    )
    (tmp_path / "enterprise/ha/docker-compose.yml").write_text("services: {}\n")
    (tmp_path / "enterprise/ha/Dockerfile.patroni").write_text("FROM postgres:16\n")
    (tmp_path / ".github/workflows/enterprise-postgres.yml").write_text("")

    problems = verify.check_images(tmp_path)
    assert any("not digest-pinned" in p for p in problems)
    assert any("floating ':latest'" in p for p in problems)


def test_verifier_rejects_external_web_asset(tmp_path: Path):
    web = tmp_path / "ocelli" / "web"
    web.mkdir(parents=True)
    (web / "app.js").write_text("fetch('https://cdn.example/x.js')\n")
    problems = verify.check_web_assets(tmp_path)
    assert any("external URL" in p for p in problems)


def test_verifier_rejects_hardcoded_runtime_url(tmp_path: Path):
    pkg = tmp_path / "ocelli"
    pkg.mkdir()
    (pkg / "net.py").write_text('API_BASE = "https://api.example.invalid/v1"\n')
    problems = verify.check_python_runtime_urls(tmp_path)
    assert any("hard-coded runtime URL" in p for p in problems)


def test_verifier_rejects_unhashed_lock(tmp_path: Path):
    (tmp_path / "requirements").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="x"\nversion="0"\ndependencies=["jsonschema>=4"]\n'
        '[build-system]\nrequires=["hatchling==1.33.0"]\n'
        'build-backend="hatchling.build"\n'
    )
    for base in ("runtime", "dev", "build"):
        (tmp_path / f"requirements/{base}.in").write_text("jsonschema>=4\n")
        (tmp_path / f"requirements/{base}.txt").write_text("jsonschema==4.26.0\n")
    problems = verify.check_requirements(tmp_path)
    assert any("no sha256 hash" in p for p in problems)


def test_verifier_scripts_are_shell_valid():
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash is not available")
    for rel in ("scripts/offline-bundle.sh", "scripts/update-locks.sh",
                "scripts/verify-release.sh"):
        proc = subprocess.run(
            [bash, "-n", str(ROOT / rel)],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 0, f"{rel}: {proc.stderr}"
