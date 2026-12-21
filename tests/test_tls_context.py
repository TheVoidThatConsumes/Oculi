"""The server's TLS context: the settings a regression would silently drop."""
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from oculi.server import _tls_context


@pytest.fixture()
def material(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return {"cert": str(cert_path), "key": str(key_path), "ca": str(cert_path)}


def test_context_is_tls12_without_client_auth(material):
    ctx = _tls_context(material)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_NONE


def test_client_auth_requires_a_trusted_ca(material):
    ctx = _tls_context({**material, "client_auth": True})
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_client_auth_without_ca_is_a_no_op(material):
    no_ca = {k: v for k, v in material.items() if k != "ca"}
    ctx = _tls_context({**no_ca, "client_auth": True})
    assert ctx.verify_mode == ssl.CERT_NONE
