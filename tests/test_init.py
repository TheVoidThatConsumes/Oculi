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


def test_cert_chain_has_ski_and_full_aki(tmp_path: Path):
    """Regression: Python 3.14's strict OpenSSL rejects certs without a SKI and
    a complete AuthorityKeyIdentifier (issuer + serial). `openssl verify`
    passes, but the ssl module's X509_V_FLAG_X509_STRICT does not — this is what
    broke the agent -> server TLS handshake."""
    init("server", config_dir=tmp_path, out=tmp_path / "server.json")

    ca = x509.load_pem_x509_certificate((tmp_path / "ca.crt").read_bytes())
    server = x509.load_pem_x509_certificate((tmp_path / "server.crt").read_bytes())

    # CA must expose a SubjectKeyIdentifier.
    ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)

    # Leaf must expose a SubjectKeyIdentifier and a complete AKI.
    server.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    aki = server.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier is not None
    assert aki.authority_cert_issuer is not None
    assert aki.authority_cert_serial_number == ca.serial_number
