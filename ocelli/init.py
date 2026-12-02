"""``ocelli init`` — scaffold config files and TLS certificates.

Certificate generation uses the pure-Python ``cryptography`` library (not the
``openssl`` CLI), so ``ocelli init`` behaves identically on Linux, macOS, and
Windows. Default paths are user-local (XDG / AppData), so a non-root user can
scaffold a working install without sudo.
"""
from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from . import config


def default_config_dir() -> Path:
    """User-local config dir: XDG config on Unix, %AppData% on Windows."""
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / "ocelli"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "ocelli"


def default_data_dir() -> Path:
    """User-local state dir: XDG state on Unix, %LocalAppData% on Windows."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / "ocelli"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "ocelli"


def _server_example(config_dir: Path, data_dir: Path) -> dict:
    return {
        "role": "server",
        "listen": "127.0.0.1:8443",
        "data_dir": str(data_dir),
        "tls": {
            "ca": str(config_dir / "ca.crt"),
            "cert": str(config_dir / "server.crt"),
            "key": str(config_dir / "server.key"),
            "client_auth": False,
        },
        "storage": {
            "backend": "sqlite",
            "path": str(data_dir / "events.db"),
            "retention_days": 90,
            "vacuum_interval_days": 30,
            "wal": True,
        },
        "auth": {"rbac": False, "users_file": str(config_dir / "users.json")},
        # Alerts with the same signature + host inside this window form one
        # case. 0 groups across all retained alerts.
        "cases": {"window_seconds": 86400},
        "health": {"stale_after_seconds": 900},
        "rules": {"sigma_dir": str(config_dir / "sigma")},
        "enrichment": {"geoip_db": str(config_dir / "GeoLite2-Country.mmdb")},
        "correlation": {"sagan": False, "sagan_config": "/etc/sagan/sagan.conf"},
        "alerting": {"enabled": True, "outputs": ["file"],
                     "max_bytes": 67108864},
        "web": {"enabled": True, "bind": "127.0.0.1:8443"},
    }


def _agent_example(config_dir: Path) -> dict:
    # Collector paths point at where the data lives on a typical Linux host;
    # they are examples and are overridden per-endpoint (and on Windows).
    return {
        "role": "agent",
        "server_url": "https://127.0.0.1:8443",
        "host": socket.gethostname() or "localhost",
        "tls": {
            "ca": str(config_dir / "ca.crt"),
            "cert": str(config_dir / "agent.crt"),
            "key": str(config_dir / "agent.key"),
        },
        # Batches are spooled here while the server is unreachable, then
        # replayed oldest-first.  Keep this on a partition with headroom.
        "spool_dir": str(config_dir / "spool"),
        "spool_max_bytes": 268435456,
        "tail_state_dir": str(config_dir / "tail-state"),
        "heartbeat_interval": 60,
        "collectors": {
            "suricata_eve": "/var/log/suricata/eve.json",
            "zeek": False,
            "rsyslog": "/var/log/syslog",
            "journald": True,
            "auditd": False,
            "nft": False,
            "fim": {"paths": ["/etc"], "interval": 3600},
            "sca": False,
            "inventory": True,
            "malware": False,
        },
    }


def _write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path, 0o600)
    return path


def secure_tls_permissions(tls: dict | None) -> None:
    """Repair permissions for existing TLS material.

    Certificates are public; private keys must never be group/world readable.
    Called by both server and agent at startup so old installs are repaired
    without requiring a re-init.
    """
    if not isinstance(tls, dict):
        return
    for field, mode in (
        ("key", 0o600), ("ca_key", 0o600),
        ("cert", 0o644), ("ca", 0o644),
    ):
        value = tls.get(field)
        if not value:
            continue
        try:
            os.chmod(Path(value).expanduser(), mode)
        except OSError:
            pass


def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _key_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _cert_pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _load_or_create_ca(config_dir: Path):
    """Return the CA cert + key, creating a self-signed CA if absent.

    A CA is generated once and reused across server/agent ``init`` runs so both
    roles trust the same issuer.
    """
    cert_path = config_dir / "ca.crt"
    key_path = config_dir / "ca.key"
    if cert_path.exists() and key_path.exists():
        # Repair permissions on installs created before the hardening pass.
        for p, mode in ((cert_path, 0o644), (key_path, 0o600)):
            try:
                os.chmod(p, mode)
            except OSError:
                pass
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        return cert, key, cert_path, key_path

    key = _new_key()
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Ocelli Local CA")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    _write_bytes(cert_path, _cert_pem(cert))
    _write_bytes(key_path, _key_pem(key))
    try:
        os.chmod(cert_path, 0o644)
    except OSError:
        pass
    return cert, key, cert_path, key_path


def _issue_cert(ca_cert, ca_key, cn: str, config_dir: Path, name: str, is_server: bool):
    key = _new_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=x509.SubjectKeyIdentifier.from_public_key(
                    ca_key.public_key()
                ).digest,
                authority_cert_issuer=[x509.DirectoryName(ca_cert.subject)],
                authority_cert_serial_number=ca_cert.serial_number,
            ),
            critical=False,
        )
    )

    if is_server:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        ).add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.IPAddress(ipaddress.ip_address("::1")),
                ]
            ),
            critical=False,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )

    cert = builder.sign(ca_key, hashes.SHA256())
    cert_path = _write_bytes(config_dir / f"{name}.crt", _cert_pem(cert))
    key_path = _write_bytes(config_dir / f"{name}.key", _key_pem(key))
    try:
        os.chmod(cert_path, 0o644)
    except OSError:
        pass
    return cert_path, key_path


def init(role: str, config_dir: Path | None = None, out: Path | None = None) -> Path:
    """Scaffold a role config + TLS material. Returns the written config path."""
    config_dir = Path(config_dir) if config_dir else default_config_dir()
    existed = config_dir.exists()
    config_dir.mkdir(parents=True, exist_ok=True)
    if not existed:
        try:
            os.chmod(config_dir, 0o700)
        except OSError:
            pass
    data_dir = default_data_dir() if role == "server" else None

    example = (
        _server_example(config_dir, data_dir) if role == "server"
        else _agent_example(config_dir)
    )
    is_server = role == "server"

    ca_cert, ca_key, ca_path, _ = _load_or_create_ca(config_dir)
    cert_path, key_path = _issue_cert(
        ca_cert, ca_key,
        cn=f"Ocelli {role}",
        config_dir=config_dir,
        name=role,
        is_server=is_server,
    )

    example["tls"]["ca"] = str(ca_path)
    example["tls"]["cert"] = str(cert_path)
    example["tls"]["key"] = str(key_path)

    out = Path(out) if out else Path.cwd() / f"{role}.json"
    config.dump(out, example)
    print(f"generated CA + {role} cert in {config_dir}", file=sys.stderr)
    return out
