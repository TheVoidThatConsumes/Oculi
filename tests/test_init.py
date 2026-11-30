"""Tests for `ocelli init` TLS certificate generation."""
from __future__ import annotations

from pathlib import Path

from cryptography import x509

from ocelli.init import init, _load_or_create_ca


def test_init_generates_ca_and_role_cert(tmp_path: Path):
    out = init("server", config_dir=tmp_path, out=tmp_path / "server.json")
    assert out.exists()
    for f in ("ca.crt", "ca.key", "server.crt", "server.key"):
        assert (tmp_path / f).exists()


def test_init_reuses_ca_across_roles(tmp_path: Path):
    init("server", config_dir=tmp_path, out=tmp_path / "server.json")
    ca_before = (tmp_path / "ca.crt").read_bytes()
    init("agent", config_dir=tmp_path, out=tmp_path / "agent.json")
    assert (tmp_path / "ca.crt").read_bytes() == ca_before  # CA not regenerated

    agent = x509.load_pem_x509_certificate((tmp_path / "agent.crt").read_bytes())
    ca = x509.load_pem_x509_certificate(ca_before)
    assert agent.issuer == ca.subject


def test_server_cert_has_loopback_san(tmp_path: Path):
    init("server", config_dir=tmp_path, out=tmp_path / "server.json")
    cert = x509.load_pem_x509_certificate((tmp_path / "server.crt").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    ips = {str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)}
    assert "127.0.0.1" in ips
    assert "::1" in ips
