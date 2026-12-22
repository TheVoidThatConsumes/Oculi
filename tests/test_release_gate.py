"""Release verification must fail closed on unsigned or tampered artifacts."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify-release.sh"


def _run(dist: Path, *args: str, env: dict | None = None):
    return subprocess.run(
        ["bash", str(SCRIPT), *args, str(dist)],
        capture_output=True, text=True, check=False, env=env,
    )


def _make_dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "oculi-0.3.0-py3-none-any.whl"
    wheel.write_bytes(b"fake wheel bytes")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (dist / "SHA256SUMS").write_text(f"{digest}  {wheel.name}\n")
    return dist


def test_unsigned_release_fails_closed(tmp_path: Path):
    if not shutil.which("bash"):
        pytest.skip("bash is not available")
    dist = _make_dist(tmp_path)
    proc = _run(dist)
    assert proc.returncode != 0
    assert "unsigned" in proc.stderr.lower()


def test_missing_checksums_fails_closed(tmp_path: Path):
    if not shutil.which("bash"):
        pytest.skip("bash is not available")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "oculi-0.3.0-py3-none-any.whl").write_bytes(b"x")
    proc = _run(dist)
    assert proc.returncode != 0
    assert "sha256sums is missing" in proc.stderr.lower()


def test_tampered_checksum_fails_closed(tmp_path: Path):
    if not shutil.which("bash"):
        pytest.skip("bash is not available")
    dist = _make_dist(tmp_path)
    (dist / "oculi-0.3.0-py3-none-any.whl").write_bytes(b"tampered")
    proc = _run(dist, "--checksums-only")
    assert proc.returncode != 0
    assert "checksum" in proc.stderr.lower()


def test_valid_checksums_pass_checksums_only(tmp_path: Path):
    if not shutil.which("bash"):
        pytest.skip("bash is not available")
    dist = _make_dist(tmp_path)
    proc = _run(dist, "--checksums-only")
    assert proc.returncode == 0, proc.stderr
    assert "checksums ok" in proc.stdout.lower()


@pytest.mark.skipif(not shutil.which("gpg"), reason="gpg is not available")
def test_signed_release_passes_and_wrong_key_fails(tmp_path: Path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        pytest.skip("bash/sha256sum is not available")
    dist = _make_dist(tmp_path)
    gpg_home = tmp_path / "gnupg"
    gpg_home.mkdir(mode=0o700)
    env = {
        **os.environ,
        "GNUPGHOME": str(gpg_home),
    }

    def gpg(*args: str):
        return subprocess.run(
            ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             *args],
            capture_output=True, text=True, check=False, env=env,
        )

    generated = gpg("--quick-generate-key",
                    "Oculi Test <test@example.invalid>", "ed25519", "sign", "0")
    if generated.returncode != 0:
        pytest.skip(f"cannot generate test GPG key: {generated.stderr}")
    exported = subprocess.run(
        ["gpg", "--armor", "--export"], capture_output=True, text=True,
        check=False, env=env,
    )
    assert exported.returncode == 0 and exported.stdout
    pubkey = tmp_path / "pub.asc"
    pubkey.write_text(exported.stdout)

    for artifact in (dist / "oculi-0.3.0-py3-none-any.whl", dist / "SHA256SUMS"):
        signed = gpg("--yes", "--armor", "--detach-sign", str(artifact))
        assert signed.returncode == 0, signed.stderr

    listed = gpg("--with-colons", "--list-secret-keys")
    fingerprint = next(
        line.split(":")[9] for line in listed.stdout.splitlines()
        if line.startswith("fpr:"))
    signed_env = {
        **env,
        "OCULI_RELEASE_PUBKEY": str(pubkey),
        "OCULI_RELEASE_FINGERPRINT": fingerprint,
    }
    proc = _run(dist, env=signed_env)
    assert proc.returncode == 0, proc.stderr
    assert "release verification ok" in proc.stdout.lower()

    # A different key must not satisfy the gate.
    other_home = tmp_path / "gnupg-other"
    other_home.mkdir(mode=0o700)
    other_env = {**env, "GNUPGHOME": str(other_home)}
    subprocess.run(
        ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
         "--quick-generate-key", "Other <other@example.invalid>",
         "ed25519", "sign", "0"],
        capture_output=True, text=True, check=False, env=other_env,
    )
    other_pub = subprocess.run(
        ["gpg", "--armor", "--export"], capture_output=True, text=True,
        check=False, env=other_env,
    ).stdout
    other_key = tmp_path / "other.asc"
    other_key.write_text(other_pub)
    bad_env = {**signed_env, "OCULI_RELEASE_PUBKEY": str(other_key)}
    bad = _run(dist, env=bad_env)
    assert bad.returncode != 0
