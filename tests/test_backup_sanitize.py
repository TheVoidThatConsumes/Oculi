"""Routine backup config sanitization."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "enterprise" / "free" / "backup" / "oculi-sanitize-config.py"


def _load():
    spec = importlib.util.spec_from_file_location("oculi_backup_sanitize", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_backup_config_is_sanitized(tmp_path: Path):
    module = _load()
    source = tmp_path / "config"
    target = tmp_path / "staging" / "config"
    source.mkdir()
    (source / "server.json").write_text(json.dumps({
        "storage": {"dsn": "postgresql://user:leaked-password@127.0.0.1/db"},
        "auth": {"oidc": {"client_secret": "leaked-secret"}},
        "vault": {"token_file": "/state/token"},
        "tls": {"key": "/config/server.key", "cert": "/config/server.crt"},
    }))
    (source / "users.json").write_text(json.dumps([
        {"username": "admin", "hash": "pbkdf2", "tokens": ["sha256:token"],
         "mfa": {"enabled": True, "secret": "TOTPSECRET", "recovery": ["hash"]}},
    ]))
    (source / "server.key").write_text("-----BEGIN PRIVATE KEY-----")
    (source / "backup.env").write_text("OCULI_BACKUP_REMOTE=s3:secret")
    (source / "recovery-passphrase").write_text("SUPER-SECRET-PASSPHRASE")
    (source / "admin-credentials.txt").write_text("admin password")
    (source / "server.json.pre-postgres-cutover").write_text(
        '{"storage":{"dsn":"postgresql://u:old-secret@h/db"}}')
    (source / "up.log").write_text("setup token")
    (source / "agent.json").write_text(
        '{"username":"agent","token":"agent-secret","url":"https://localhost"}')
    (source / "tail-state").mkdir()
    (source / "tail-state" / "state.json").write_text('{"offset":1}')
    (source / "free").mkdir()
    (source / "free" / "tls").mkdir()
    (source / "free" / "tls" / "ca.crt").write_text("public cert")
    (source / "free" / "tls" / "tls.key").write_text("private")
    (source / "free" / "openbao.hcl").write_text(
        'seal "pkcs11" {\n  pin = "TPM-PIN-SECRET"\n}\n')
    (source / "agent.conf").write_text("password = SERVICE-CONF-SECRET\n")
    (source / ".env").write_text("TOKEN=ENV-SECRET\n")

    module.sanitize_dir(source, target)

    server = json.loads((target / "server.json").read_text())
    assert "leaked-password" not in json.dumps(server)
    assert "__REDACTED__" in server["storage"]["dsn"]
    assert server["auth"]["oidc"]["client_secret"] == ""
    assert server["vault"]["token_file"] == ""
    assert server["tls"]["key"] == ""
    assert server["tls"]["cert"] == "/config/server.crt"

    users = json.loads((target / "users.json").read_text())
    assert users[0]["tokens"] == []
    assert "mfa" not in users[0]
    assert users[0]["hash"] == "pbkdf2"

    assert not (target / "server.key").exists()
    assert not (target / "backup.env").exists()
    assert not (target / "recovery-passphrase").exists()
    assert not (target / "admin-credentials.txt").exists()
    assert not (target / "server.json.pre-postgres-cutover").exists()
    assert not (target / "up.log").exists()
    assert not (target / "tail-state").exists()
    assert not (target / "free" / "tls" / "tls.key").exists()
    assert not (target / "free" / "openbao.hcl").exists()
    assert not (target / "agent.conf").exists()
    assert not (target / ".env").exists()
    agent = json.loads((target / "agent.json").read_text())
    assert agent["token"] == ""
    assert agent["url"] == "https://localhost"
    assert (target / "free" / "tls" / "ca.crt").read_text() == "public cert"
    text = "\n".join(path.read_text(errors="ignore")
                     for path in target.rglob("*") if path.is_file())
    for secret in ("leaked-password", "leaked-secret", "TOTPSECRET",
                   "SUPER-SECRET-PASSPHRASE", "old-secret", "agent-secret",
                   "admin password", "BEGIN PRIVATE KEY", "TPM-PIN-SECRET",
                   "SERVICE-CONF-SECRET", "ENV-SECRET"):
        assert secret not in text
    assert stat.S_IMODE((target / "server.json").stat().st_mode) == 0o600
    assert (target / "BACKUP-SANITIZED.txt").exists()


def test_backup_dsn_keyword_value_password_is_redacted(tmp_path: Path):
    """libpq keyword/value DSNs and compound *_dsn keys must not leak."""
    module = _load()
    # Compound key: "storage.backup_dsn" (privileged backup/admin DSN).
    assert "__REDACTED__" in module._scrub(
        "postgresql://user:secret@127.0.0.1/db", "backup_dsn")
    # Keyword/value form (no netloc password): password=... is redacted.
    out = module._redact_dsn(
        "dbname=oculi user=oculi password=secret host=127.0.0.1")
    assert "password=secret" not in out
    assert "password=__REDACTED__" in out
    # URI query form.
    out = module._redact_dsn("postgresql://user@127.0.0.1/db?password=secret")
    assert "password=secret" not in out
    assert "password=__REDACTED__" in out
    # URL netloc form still redacts (regression).
    assert "secret" not in module._redact_dsn(
        "postgresql://user:secret@127.0.0.1/db")
    # A value with no password token is left unchanged.
    assert module._redact_dsn("dbname=oculi host=127.0.0.1") == \
        "dbname=oculi host=127.0.0.1"
