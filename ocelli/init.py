"""``ocelli init`` — scaffold config files and TLS certificates."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from . import config

SERVER_EXAMPLE = {
    "role": "server",
    "listen": "127.0.0.1:8443",
    "data_dir": "/var/lib/ocelli",
    "tls": {
        "ca": "/etc/ocelli/ca.crt",
        "cert": "/etc/ocelli/server.crt",
        "key": "/etc/ocelli/server.key",
    },
    "storage": {
        "backend": "sqlite",
        "path": "/var/lib/ocelli/events.db",
        "retention_days": 90,
        "wal": True,
    },
    "auth": {"rbac": True, "users_file": "/etc/ocelli/users.json"},
    "rules": {"sigma_dir": "/etc/ocelli/sigma"},
    "enrichment": {"geoip_db": "/etc/ocelli/GeoLite2.mmdb"},
    "correlation": {"sagan": False, "sagan_config": "/etc/sagan/sagan.conf"},
    "alerting": {"enabled": True, "outputs": ["file"]},
    "web": {"enabled": True, "bind": "127.0.0.1:8443"},
}

AGENT_EXAMPLE = {
    "role": "agent",
    "server_url": "https://127.0.0.1:8443",
    "host": "localhost",
    "tls": {
        "ca": "/etc/ocelli/ca.crt",
        "cert": "/etc/ocelli/agent.crt",
        "key": "/etc/ocelli/agent.key",
    },
    "collectors": {
        "suricata_eve": "/var/log/suricata/eve.json",
        "zeek": False,
        "rsyslog": "/var/log/syslog",
        "journald": True,
        "auditd": False,
        "nft": False,
        "fim": {"paths": ["/etc"]},
        "sca": False,
        "inventory": False,
        "malware": {"yara_rules": "/etc/ocelli/yara"},
        "gossamer": {"enabled": True, "repo": ".", "interval": 3600},
    },
}

DEFAULT_CONFIG_DIR = Path("/etc/ocelli")


def _openssl_available() -> bool:
    return shutil.which("openssl") is not None


def _gen_ca(config_dir: Path) -> tuple[Path, Path]:
    ca = config_dir / "ca.crt"
    key = config_dir / "ca.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(ca), "-days", "3650",
            "-subj", "/CN=Ocelli Local CA",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return ca, key


def _gen_cert(config_dir: Path, ca: Path, ca_key: Path, name: str) -> tuple[Path, Path]:
    cert = config_dir / f"{name}.crt"
    key = config_dir / f"{name}.key"
    csr = config_dir / f"{name}.csr"
    subprocess.run(
        [
            "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(csr),
            "-subj", f"/CN=Ocelli {name}",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
            "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert),
            "-days", "825",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    csr.unlink(missing_ok=True)
    return cert, key


def init(role: str, config_dir: Path | None = None, out: Path | None = None) -> Path:
    """Scaffold a role config + TLS material. Returns the written config path."""
    config_dir = config_dir or DEFAULT_CONFIG_DIR
    config_dir.mkdir(parents=True, exist_ok=True)

    example = SERVER_EXAMPLE if role == "server" else AGENT_EXAMPLE

    if not _openssl_available():
        print(
            "openssl not found — skipping TLS certificate generation. "
            "Install openssl or point config at existing certs.",
            file=sys.stderr,
        )
    else:
        ca, ca_key = _gen_ca(config_dir)
        _gen_cert(config_dir, ca, ca_key, role)
        if role == "server":
            example["tls"]["ca"] = str(ca)
            example["tls"]["cert"] = str(config_dir / "server.crt")
            example["tls"]["key"] = str(config_dir / "server.key")
        else:
            example["tls"]["ca"] = str(ca)
            example["tls"]["cert"] = str(config_dir / "agent.crt")
            example["tls"]["key"] = str(config_dir / "agent.key")

    out = out or Path.cwd() / f"{role}.json"
    config.dump(out, example)
    return out
