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


def test_init_defaults_output_to_config_dir(tmp_path: Path):
    out = init("agent", config_dir=tmp_path / "cfg")
    assert out == tmp_path / "cfg" / "agent.json"
    assert out.exists()


def test_init_warns_when_no_browser_trust_store(tmp_path: Path, monkeypatch,
                                                capsys):
    monkeypatch.setattr("ocelli.trust.trust_user", lambda path: [])
    out = init("server", config_dir=tmp_path, out=tmp_path / "server.json",
               deploy_trust=True)
    assert out.exists()
    assert "browser trust not installed" in capsys.readouterr().err


def test_cli_config_path_uses_xdg(tmp_path: Path, monkeypatch):
    from ocelli import cli
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    target = tmp_path / "ocelli" / "server.json"
    target.parent.mkdir(parents=True)
    target.write_text("{}")
    assert cli._config_path("server.json") == str(target)


def test_cli_users_path_prefers_config_users_file(tmp_path: Path):
    from types import SimpleNamespace
    from ocelli import cli
    config = tmp_path / "server.json"
    users = tmp_path / "custom-users.json"
    config.write_text('{"auth": {"users_file": "%s"}}' % users)
    args = SimpleNamespace(users_file=None, config=str(config))
    assert cli._users_path(args) == users


def test_ensure_agent_access_creates_and_reuses_a_valid_token(tmp_path: Path):
    from ocelli import cli
    from ocelli.auth import Auth
    users = tmp_path / "users.json"
    agent = {}
    cli._ensure_agent_access(users, agent)
    token = agent["auth_token"]
    assert token
    session = Auth(users).session(token)
    assert session and session["role"] == "agent"
    again = {"auth_token": token}
    cli._ensure_agent_access(users, again)
    assert again["auth_token"] == token


def test_doctor_reports_missing_config(tmp_path: Path, capsys):
    from types import SimpleNamespace
    from ocelli.cli import _cmd_doctor
    rc = _cmd_doctor(SimpleNamespace(config=str(tmp_path / "missing.json")))
    captured = capsys.readouterr()
    assert rc == 1
    assert "config: not found" in captured.out
    assert "next: ocelli up" in captured.out
