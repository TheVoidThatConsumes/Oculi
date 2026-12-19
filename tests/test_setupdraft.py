"""Setup draft storage: validation, secrecy, atomic private writes."""
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from oculi import setupdraft


def _path(tmp_path: Path) -> Path:
    return tmp_path / "state" / "control" / "setup-draft.json"


def test_round_trip_and_schema_version(tmp_path: Path):
    path = _path(tmp_path)
    empty = setupdraft.load(path)
    assert empty["version"] == setupdraft.SCHEMA_VERSION == 1
    assert empty["configured"] is False
    assert empty["hostname"] == ""
    assert empty["retention_days"] == 30
    assert empty["updated"] is None

    saved = setupdraft.save({
        "hostname": "Oculi.Example.COM.",
        "timezone": "Europe/Berlin",
        "network_mode": "static",
        "tls_mode": "external",
        "retention_days": 45,
        "backup_target": "s3",
    }, path)
    assert saved["version"] == 1
    assert saved["configured"] is True
    assert saved["hostname"] == "oculi.example.com"
    assert saved["timezone"] == "Europe/Berlin"
    assert saved["network_mode"] == "static"
    assert saved["tls_mode"] == "external"
    assert saved["retention_days"] == 45
    assert saved["backup_target"] == "s3"
    assert isinstance(saved["updated"], float)

    loaded = setupdraft.load(path)
    for key in ("version", "configured", "hostname", "timezone",
                "network_mode", "tls_mode", "retention_days",
                "backup_target", "updated"):
        assert loaded[key] == saved[key]

    # A loaded document can be passed straight back to save().
    again = setupdraft.save(loaded, path)
    assert again["hostname"] == "oculi.example.com"


def test_partial_saves_merge_previous_stages(tmp_path: Path):
    path = _path(tmp_path)
    setupdraft.save({"hostname": "siem.internal", "timezone": "UTC"}, path)
    setupdraft.save({"retention_days": 14, "backup_target": "usb"}, path)
    loaded = setupdraft.load(path)
    assert loaded["hostname"] == "siem.internal"
    assert loaded["timezone"] == "UTC"
    assert loaded["retention_days"] == 14
    assert loaded["backup_target"] == "usb"

    # An empty save preserves the current draft instead of resetting fields.
    setupdraft.save({}, path)
    assert setupdraft.load(path)["hostname"] == "siem.internal"


@pytest.mark.parametrize("payload", [
    {"hostname": "-bad.example"},
    {"hostname": "bad_name.example"},
    {"hostname": "bad..example"},
    {"hostname": "..."},
    {"hostname": "a" * 254},
    {"retention_days": 0},
    {"retention_days": 3651},
    {"retention_days": "30"},
    {"retention_days": True},
    {"tls_mode": "plain"},
    {"network_mode": "magic"},
    {"backup_target": "ftp"},
    {"timezone": "Not/AZone"},
    {"unknown": 1},
    {"version": 2},
])
def test_validation_rejects_unsafe_or_unknown_values(tmp_path: Path, payload):
    with pytest.raises(ValueError):
        setupdraft.validate(payload)
    with pytest.raises(ValueError):
        setupdraft.save(payload, _path(tmp_path))
    assert not _path(tmp_path).exists()


def test_validate_defaults_and_explicit_modes():
    draft = setupdraft.validate({})
    assert draft["network_mode"] == "dhcp"
    assert draft["tls_mode"] == "self-signed"
    assert draft["backup_target"] == "local"
    assert draft["timezone"] == "UTC"

    assert setupdraft.validate({"tls_mode": "self-signed"})["tls_mode"] \
        == "self-signed"
    assert setupdraft.validate({"tls_mode": "external"})["tls_mode"] \
        == "external"
    assert setupdraft.validate({"tls_mode": "manual"})["tls_mode"] \
        == "manual"
    assert setupdraft.validate({"backup_target": "none"})["backup_target"] \
        == "none"


@pytest.mark.parametrize("payload", [
    {"password": "hunter2"},
    {"token": "abc"},
    {"api-token": "abc"},
    {"apiKey": "abc"},
    {"private_key": "-----BEGIN PRIVATE KEY-----"},
    {"client_secret": "abc"},
    {"hostname": "ok.example", "tls": {"private_key": "abc"}},
    {"hostname": "ok.example", "nested": [{"password": "abc"}]},
])
def test_secret_payloads_are_rejected_and_never_written(tmp_path: Path,
                                                        payload):
    path = _path(tmp_path)
    with pytest.raises(ValueError, match="secret"):
        setupdraft.save(payload, path)
    assert not path.exists()


def test_saved_file_is_private_and_contains_only_whitelisted_fields(
        tmp_path: Path):
    path = _path(tmp_path)
    setupdraft.save({
        "hostname": "oculi.example.com",
        "timezone": "UTC",
        "network_mode": "dhcp",
        "tls_mode": "self-signed",
        "retention_days": 30,
        "backup_target": "local",
    }, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    raw = json.loads(path.read_text())
    assert set(raw) == {
        "version", "configured", "updated", "hostname", "timezone",
        "network_mode", "tls_mode", "retention_days", "backup_target",
        "tls", "data", "protection",
    }
    assert set(raw["tls"]) == {
        "enabled", "mode", "hostname", "listen_host", "port", "cert_path",
    }
    assert set(raw["data"]) == {"retention_days", "storage_backend"}
    assert set(raw["protection"]) == {
        "enabled", "offsite_kind", "offsite_endpoint", "offsite_bucket",
        "offsite_region", "offsite_path",
    }
    text = path.read_text().lower()
    for forbidden in ("password", "token", "private_key", "secret"):
        assert forbidden not in text


def test_nested_stage_draft_round_trip(tmp_path: Path):
    path = _path(tmp_path)
    saved = setupdraft.save({
        "tls": {
            "enabled": True,
            "mode": "existing",
            "hostname": "Oculi.Example.COM.",
            "listen_host": "0.0.0.0",
            "port": 8443,
            "cert_path": "/etc/oculi/server.crt",
        },
        "data": {"retention_days": 120, "storage_backend": "postgres"},
        "protection": {
            "enabled": True,
            "offsite_kind": "s3",
            "offsite_endpoint": "https://s3.example.invalid",
            "offsite_bucket": "oculi-backups",
            "offsite_region": "us-east-1",
            "offsite_path": "siem/",
        },
    }, path)
    assert saved["tls"]["hostname"] == "oculi.example.com"
    assert saved["tls"]["port"] == 8443
    assert saved["hostname"] == "oculi.example.com"
    assert saved["retention_days"] == 120
    assert saved["backup_target"] == "s3"
    assert saved["protection"]["offsite_bucket"] == "oculi-backups"

    # Saving only the TLS stage preserves data/protection fields.
    setupdraft.save({"tls": {"enabled": True, "mode": "self-signed",
                             "hostname": "siem.internal", "port": 443}},
                   path)
    loaded = setupdraft.load(path)
    assert loaded["tls"]["hostname"] == "siem.internal"
    assert loaded["data"]["retention_days"] == 120
    assert loaded["protection"]["offsite_bucket"] == "oculi-backups"
    assert loaded["protection"]["offsite_kind"] == "s3"


@pytest.mark.parametrize("payload", [
    {"tls": {"unknown": True}},
    {"data": {"unknown": True}},
    {"protection": {"unknown": True}},
    {"tls": {"enabled": True, "mode": "disabled"}},
    {"tls": {"port": 0}},
    {"tls": {"port": 70000}},
    {"tls": {"cert_path": "-----BEGIN PRIVATE KEY-----"}},
    {"data": {"retention_days": 0}},
    {"data": {"storage_backend": "bad backend"}},
    {"protection": {"enabled": False, "offsite_kind": "s3",
                    "offsite_endpoint": "s3.example.invalid",
                    "offsite_bucket": "b"}},
    {"protection": {"enabled": True, "offsite_kind": "s3",
                    "offsite_endpoint": "https://user:pass@s3.example.invalid",
                    "offsite_bucket": "b"}},
    {"protection": {"enabled": True, "offsite_kind": "smb",
                    "offsite_endpoint": "smb://nas/share",
                    "offsite_bucket": "share"}},
    {"protection": {"enabled": True, "offsite_kind": "s3",
                    "offsite_endpoint": "https://s3.example.invalid",
                    "offsite_bucket": "b", "offsite_path": "../escape"}},
])
def test_nested_stage_validation_rejects_unsafe_values(tmp_path: Path, payload):
    with pytest.raises(ValueError):
        setupdraft.save(payload, _path(tmp_path))


def test_clear_removes_draft_without_touching_other_state(tmp_path: Path):
    path = _path(tmp_path)
    other = path.parent / "protection.json"
    setupdraft.save({"hostname": "oculi.example.com"}, path)
    other.write_text("{}")
    assert setupdraft.clear(path) is True
    assert not path.exists()
    assert other.exists()
    assert setupdraft.load(path)["configured"] is False
    assert setupdraft.clear(path) is False


def test_corrupt_draft_is_reported_but_can_be_replaced(tmp_path: Path):
    path = _path(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("{not json")
    with pytest.raises(ValueError, match="cannot read"):
        setupdraft.load(path)
    saved = setupdraft.save({"hostname": "fresh.example"}, path)
    assert saved["hostname"] == "fresh.example"
    assert setupdraft.load(path)["hostname"] == "fresh.example"


def test_apply_merges_safe_fields_and_skips_the_listener(tmp_path, monkeypatch):
    import json
    from pathlib import Path

    from oculi import setupdraft

    monkeypatch.setattr(setupdraft, "DRAFT_FILE", tmp_path / "draft.json")
    setupdraft.save({"retention_days": 21})
    cfg = tmp_path / "server.json"
    cfg.write_text(json.dumps({
        "listen": "127.0.0.1:6969",
        "http_listen": "127.0.0.1:7777",
        "storage": {"path": str(tmp_path / "events.db")},
    }))
    draft = {"configured": True,
             "tls": {"hostname": "oculi.lan", "listen_host": "0.0.0.0",
                     "port": 443},
             "data": {"retention_days": 21, "storage_backend": "sqlite"}}

    report = setupdraft.apply_to_config(draft, cfg)
    merged = json.loads(cfg.read_text())
    assert merged["storage"]["retention_days"] == 21
    assert merged["storage"]["backend"] == "sqlite"
    assert merged["web"]["canonical_host"] == "oculi.lan"
    # A non-loopback listener and a privileged port are never applied.
    assert merged["http_listen"] == "127.0.0.1:7777"
    assert any("listener" in item for item in report["skipped"])
    assert report["restart_required"] is True
    assert Path(report["backup"]).stat().st_mode & 0o777 == 0o600
    assert setupdraft.load()["configured"] is False
