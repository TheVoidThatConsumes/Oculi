"""``ocelli init`` — scaffold config files and TLS certificates.

Certificate generation uses the pure-Python ``cryptography`` library (not the
``openssl`` CLI), so ``ocelli init`` behaves identically on Linux, macOS, and
Windows. Default paths are user-local (XDG / AppData), so a non-root user can
scaffold a working install without sudo.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import os
import secrets
import shutil
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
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
        "listen": "127.0.0.1:6969",
        # Local Web is loopback TLS with the same private CA. Agents and
        # remote clients use `listen` over TLS. Set web.tls=false only for an
        # explicitly accepted local HTTP deployment.
        "http_listen": "127.0.0.1:7777",
        "data_dir": str(data_dir),
        "tls": {
            "ca": str(config_dir / "ca.crt"),
            "cert": str(config_dir / "server.crt"),
            "key": str(config_dir / "server.key"),
            "ca_sha256": "",
            # Do not enable HSTS while local Web uses loopback HTTP: HSTS is
            # host-scoped and ignores ports, so it would force 7777 to HTTPS.
            "hsts": False,
            "client_auth": False,
        },
        "storage": {
            "backend": "sqlite",
            "path": str(data_dir / "events.db"),
            "retention_days": 90,
            "vacuum_interval_days": 30,
            "wal": True,
            # Per-tenant envelope encryption for sensitive payloads. Disabled
            # by default so existing deployments keep their current format.
            "encryption": {
                "enabled": False,
                "provider": "local",
                "key_file": str(data_dir / "encryption-kek.bin"),
                "key_store": str(data_dir / "tenant-keys.json"),
            },
        },
        "auth": {
            "rbac": False,
            "users_file": str(config_dir / "users.json"),
            "scim": {
                "enabled": False,
                "token_env": "OCELLI_SCIM_TOKEN",
                "default_role": "viewer",
                "default_tenant": "default",
                "group_roles": {},
            },
        },
        # Alerts with the same signature + host inside this window form one
        # case. 0 groups across all retained alerts.
        "cases": {"window_seconds": 86400},
        "health": {"stale_after_seconds": 900},
        "rules": {"sigma_dir": str(config_dir / "sigma")},
        "enrichment": {"geoip_db": str(config_dir / "GeoLite2-Country.mmdb")},
        "correlation": {"sagan": False, "sagan_config": "/etc/sagan/sagan.conf"},
        "alerting": {"enabled": True, "outputs": ["file"],
                     "max_bytes": 67108864},
        "web": {"enabled": True, "bind": "127.0.0.1:6969",
                "tls": True, "canonical_host": "localhost"},
    }


def _agent_example(config_dir: Path) -> dict:
    # Collector paths point at where the data lives on a typical Linux host;
    # they are examples and are overridden per-endpoint (and on Windows).
    return {
        "role": "agent",
        "server_url": "https://127.0.0.1:6969",
        "host": socket.gethostname() or "localhost",
        # Optional capture-point identity; use a distinct value per sensor
        # role on the same host (for example sensor-core-span).
        "sensor_id": None,
        "tls": {
            "ca": str(config_dir / "ca.crt"),
            "cert": str(config_dir / "agent.crt"),
            "key": str(config_dir / "agent.key"),
            "ca_sha256": "",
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


def ca_fingerprint(cert: x509.Certificate) -> str:
    """Uppercase SHA-256 fingerprint of a certificate's DER bytes."""
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def _generate_ca(config_dir: Path):
    """Generate a fresh CA. Only used by init when no CA exists or by rotate."""
    cert_path = config_dir / "ca.crt"
    key_path = config_dir / "ca.key"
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


def _load_or_create_ca(config_dir: Path):
    """Return the CA cert + key, creating a self-signed CA if absent.

    A CA is generated once and reused across server/agent ``init`` runs so both
    roles trust the same issuer.  Incomplete CA material is a hard error: the
    old behaviour silently generated a replacement CA when only the private key
    was missing, which invalidated every browser/system trust anchor.
    """
    cert_path = config_dir / "ca.crt"
    key_path = config_dir / "ca.key"
    has_cert, has_key = cert_path.exists(), key_path.exists()
    if has_cert != has_key:
        missing = key_path if has_cert else cert_path
        raise RuntimeError(
            "refusing to generate a new Ocelli CA: CA material is incomplete "
            f"({missing} is missing). Restore the missing file or perform an "
            "explicit rotation; existing browser/server trust must not be "
            "replaced implicitly."
        )
    if has_cert and has_key:
        # Repair permissions on installs created before the hardening pass.
        for p, mode in ((cert_path, 0o644), (key_path, 0o600)):
            try:
                os.chmod(p, mode)
            except OSError:
                pass
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=None
            )
            if key.public_key().public_numbers() != cert.public_key().public_numbers():
                raise ValueError("CA certificate and private key do not match")
            expiry = getattr(cert, "not_valid_after_utc", None)
            if expiry is None:
                expiry = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
            if expiry <= datetime.datetime.now(datetime.timezone.utc):
                raise ValueError("CA certificate has expired; rotate explicitly")
        except Exception as exc:
            raise RuntimeError(
                f"cannot use Ocelli CA in {config_dir}: {exc}"
            ) from exc
        return cert, key, cert_path, key_path

    return _generate_ca(config_dir)


    return cert, key, cert_path, key_path


def _role_cert_usable(cert_path: Path, key_path: Path, ca_cert,
                      is_server: bool) -> bool:
    """True when an existing role cert/key is valid under the current CA.

    Re-running ``ocelli init`` must not rotate the server/agent certificate
    unnecessarily; doing so churns browser exceptions and pinned client
    configurations even though the CA is unchanged.
    """
    if not (cert_path.exists() and key_path.exists()):
        return False
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        key = serialization.load_pem_private_key(
            key_path.read_bytes(), password=None
        )
        if key.public_key().public_numbers() != cert.public_key().public_numbers():
            return False
        if cert.issuer != ca_cert.subject:
            return False
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        expiry = getattr(cert, "not_valid_after_utc", None)
        if expiry is None:
            expiry = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        if expiry <= now + datetime.timedelta(days=7):
            return False
        eku = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        want = (x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if is_server
                else x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
        if want not in eku:
            return False
        if is_server:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            dns = set(san.get_values_for_type(x509.DNSName))
            ips = set(san.get_values_for_type(x509.IPAddress))
            if ("localhost" not in dns
                    or ipaddress.ip_address("127.0.0.1") not in ips
                    or ipaddress.ip_address("::1") not in ips):
                return False
        return True
    except Exception:
        return False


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


def _ensure_admin(role: str, cfg: dict) -> None:
    """Create a one-time admin on first server install, so auth is never open."""
    if role != "server":
        return
    users_file = (cfg.get("auth") or {}).get("users_file")
    if not users_file:
        return
    from .auth import Auth

    auth = Auth(users_file)
    if auth.startup_error:
        raise RuntimeError(f"cannot prepare users file: {auth.startup_error}")
    if auth.has_users:
        return
    password = secrets.token_urlsafe(18)
    auth.add_user("admin", password, role="admin")
    auth.save_users()
    cfg.setdefault("auth", {})["rbac"] = True
    print("generated first admin user (change this password):", file=sys.stderr)
    print(f"  username: admin", file=sys.stderr)
    print(f"  password: {password}", file=sys.stderr)


def rotate(config_dir: Path, out: Path,
           agent_config: Path | None = None,
           system_trust: bool = False,
           deploy_trust: bool = False) -> dict:
    """Explicit CA rotation. Backs up public certs, replaces keys, updates pins."""
    out = Path(out)
    if not out.exists():
        raise RuntimeError(f"server config not found: {out}")
    try:
        cfg = json.loads(out.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"cannot read server config {out}: {exc}") from exc
    if cfg.get("role") not in (None, "server"):
        raise RuntimeError(f"{out} is not a server config")
    old_ca = config_dir / "ca.crt"
    if not old_ca.exists():
        raise RuntimeError(f"no CA to rotate in {config_dir}")
    old_fp = ca_fingerprint(x509.load_pem_x509_certificate(old_ca.read_bytes()))

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = config_dir / f"rotation-{stamp}"
    n = 1
    while backup.exists():
        n += 1
        backup = config_dir / f"rotation-{stamp}-{n}"
    backup.mkdir(mode=0o700)
    for name in ("ca.crt", "server.crt", "agent.crt"):
        src = config_dir / name
        if src.exists():
            shutil.copy2(src, backup / name)
            os.chmod(backup / name, 0o644)

    ca_cert, ca_key, ca_path, _ = _generate_ca(config_dir)
    cert_path, key_path = _issue_cert(
        ca_cert, ca_key, cn="Ocelli server", config_dir=config_dir,
        name="server", is_server=True,
    )
    agent_cert, agent_key = _issue_cert(
        ca_cert, ca_key, cn="Ocelli agent", config_dir=config_dir,
        name="agent", is_server=False,
    )
    new_fp = ca_fingerprint(ca_cert)
    tls = cfg.setdefault("tls", {})
    tls.update({
        "ca": str(ca_path), "cert": str(cert_path), "key": str(key_path),
        "ca_sha256": new_fp,
    })
    tls.setdefault("hsts", False)
    config.dump(out, cfg)

    if agent_config:
        ap = Path(agent_config)
        try:
            acfg = json.loads(ap.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"cannot read agent config {ap}: {exc}") from exc
        acfg.setdefault("tls", {})["ca_sha256"] = new_fp
        config.dump(ap, acfg)

    if system_trust:
        from . import trust as trust_mod
        if not trust_mod.is_admin():
            raise RuntimeError("system trust refresh requires administrator/root")
        trust_mod.install_system(ca_path)
    elif deploy_trust:
        from . import trust as trust_mod
        trust_mod.trust_user(ca_path)

    return {
        "old_ca_sha256": old_fp,
        "new_ca_sha256": new_fp,
        "backup": str(backup),
        "server_cert": str(cert_path),
        "agent_cert": str(agent_cert),
    }


def init(role: str, config_dir: Path | None = None, out: Path | None = None,
         shared: bool = False, system_trust: bool = False,
         deploy_trust: bool = False) -> Path:
    """Scaffold a role config + TLS material. Returns the written config path.

    ``shared`` configures a multi-user host: the dashboard is TLS-only and the
    CA is deployed into system/browser policies, which requires root.
    """
    from . import trust as trust_mod
    if (shared or system_trust) and not trust_mod.is_admin():
        raise RuntimeError(
            "shared/system trust installation requires administrator/root "
            "privileges"
        )
    if shared:
        system_trust = True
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
    cert_path = config_dir / f"{role}.crt"
    key_path = config_dir / f"{role}.key"
    if not _role_cert_usable(cert_path, key_path, ca_cert, is_server):
        cert_path, key_path = _issue_cert(
            ca_cert, ca_key,
            cn=f"Ocelli {role}",
            config_dir=config_dir,
            name=role,
            is_server=is_server,
        )

    tls_update = {
        "ca": str(ca_path),
        "cert": str(cert_path),
        "key": str(key_path),
        "ca_sha256": ca_fingerprint(ca_cert),
    }

    out = Path(out) if out else config_dir / f"{role}.json"
    if out.exists():
        # Re-running init must not wipe auth, storage, rules, or other
        # operator settings. Preserve the config and update TLS material only.
        try:
            existing = json.loads(out.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"refusing to overwrite unreadable config {out}: {exc}"
            ) from exc
        if not isinstance(existing, dict):
            raise RuntimeError(f"refusing to overwrite non-object config {out}")
        old_role = existing.get("role")
        if old_role and old_role != role:
            raise RuntimeError(
                f"refusing to overwrite {out}: it is a {old_role} config, "
                f"not {role}"
            )
        existing.setdefault("role", role)
        existing.setdefault("tls", {})
        existing["tls"].update(tls_update)
        if shared:
            existing.setdefault("web", {})["tls"] = True
            existing["web"]["canonical_host"] = "localhost"
        final_cfg = existing
        print(f"kept existing config; updated TLS material in {out}",
              file=sys.stderr)
    else:
        example["tls"].update(tls_update)
        final_cfg = example
        print(f"generated CA + {role} cert in {config_dir}", file=sys.stderr)

    _ensure_admin(role, final_cfg)
    config.dump(out, final_cfg)

    if role == "server" and deploy_trust:
        try:
            if system_trust:
                installed = trust_mod.install_system(ca_path)
                print("system/browser trust installed:", file=sys.stderr)
                for item in installed:
                    print(f"  {item}", file=sys.stderr)
            else:
                stores = trust_mod.trust_user(ca_path)
                if not stores:
                    raise RuntimeError(
                        "no user NSS browser store found; install the CA "
                        "manually, use --no-browser-trust for a headless "
                        "server, or use --system-trust with root"
                    )
                print("browser trust installed for this user; fully quit "
                      "and reopen Firefox/Chromium", file=sys.stderr)
        except Exception as exc:
            if system_trust:
                raise RuntimeError(
                    f"system CA trust deployment failed: {exc}"
                ) from exc
            # Local browser trust is a convenience, not a prerequisite for a
            # working server. Headless hosts and minimal images often have no
            # NSS store; warn and continue so first run is not aborted.
            print(f"warning: browser trust not installed: {exc}",
                  file=sys.stderr)
            deploy_trust = False

    print(f"CA SHA-256: {tls_update['ca_sha256']}", file=sys.stderr)
    if role == "server":
        print("Local Web: https://localhost:7777/ (loopback TLS)",
              file=sys.stderr)
        if not deploy_trust:
            print("Browser trust not installed; run "
                  f"`ocelli tls trust --config {out}`", file=sys.stderr)
    return out
