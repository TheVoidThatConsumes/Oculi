"""Tests for per-tenant envelope encryption."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from ocelli.envelope import (
    EnvelopeCipher,
    EnvelopeError,
    FileKeyStore,
    LocalKeyProvider,
    VaultTransitProvider,
)


def _cipher(tmp_path: Path) -> EnvelopeCipher:
    provider = LocalKeyProvider(tmp_path / "kek.bin")
    store = FileKeyStore(tmp_path / "keys.json")
    return EnvelopeCipher(provider, store)


def test_event_roundtrip_and_clear_metadata(tmp_path: Path):
    cipher = _cipher(tmp_path)
    event = {
        "event_type": "flow", "source": "suricata", "host": "sensor",
        "ts": "2026-12-03T12:00:00Z", "tenant": "tenant-a",
        "data": {
            "src_ip": "203.0.113.9", "dst_ip": "10.0.0.5",
            "password": "do-not-leak", "payload": "secret body",
            "alert": {"signature": "ET SCAN", "severity": 2},
        },
    }
    blob, meta = cipher.encrypt_event(event, "tenant-a")
    assert blob.startswith(b"OCL1")
    assert b"do-not-leak" not in blob
    assert b"secret body" not in blob
    assert meta["src_ip"] == "203.0.113.9"
    assert meta["signature"] == "ET SCAN"
    assert "password" not in meta
    assert "payload" not in meta
    assert cipher.decrypt_event(blob, "tenant-a") == event


def test_geoip_metadata_is_available_for_dashboard_dimensions(tmp_path: Path):
    cipher = _cipher(tmp_path)
    event = {
        "event_type": "flow", "source": "suricata", "host": "sensor",
        "ts": "2026-12-03T12:00:00Z", "tenant": "tenant-a",
        "data": {
            "src_ip": "203.0.113.9", "dest_ip": "198.51.100.7",
            "geoip": {
                "src_ip": {"iso": "US", "country": "United States"},
                "dest_ip": {"iso": "DE", "country": "Germany"},
            },
        },
    }
    _, meta = cipher.encrypt_event(event, "tenant-a")
    assert meta["geoip_src_iso"] == "US"
    assert meta["geoip_src_country"] == "United States"
    assert meta["geoip_dst_iso"] == "DE"
    assert meta["geoip_dst_country"] == "Germany"


def test_tenant_cannot_decrypt_another_tenants_event(tmp_path: Path):
    cipher = _cipher(tmp_path)
    blob, _ = cipher.encrypt_event(
        {"event_type": "flow", "source": "x", "host": "h",
         "ts": "2026-12-03T12:00:00Z", "data": {"src_ip": "1.1.1.1"}},
        "tenant-a")
    with pytest.raises(EnvelopeError):
        cipher.decrypt_event(blob, "tenant-b")


def test_key_store_survives_reopen(tmp_path: Path):
    cipher = _cipher(tmp_path)
    blob, _ = cipher.encrypt_event({"event_type": "x"}, "tenant-a")
    reopened = _cipher(tmp_path)
    assert reopened.decrypt_event(blob, "tenant-a")["event_type"] == "x"


def test_rotation_keeps_old_payloads_readable(tmp_path: Path):
    cipher = _cipher(tmp_path)
    old, _ = cipher.encrypt_event({"event_type": "old"}, "tenant-a")
    old_key = cipher.ensure_key("tenant-a").key_id
    new_key = cipher.rotate("tenant-a")
    assert new_key != old_key
    new, _ = cipher.encrypt_event({"event_type": "new"}, "tenant-a")
    assert cipher.decrypt_event(old, "tenant-a")["event_type"] == "old"
    assert cipher.decrypt_event(new, "tenant-a")["event_type"] == "new"
    assert old_key in cipher.store.key_ids("tenant-a")
    assert new_key in cipher.store.key_ids("tenant-a")


def test_tamper_is_rejected(tmp_path: Path):
    cipher = _cipher(tmp_path)
    blob, _ = cipher.encrypt_event({"event_type": "x"}, "tenant-a")
    bad = bytearray(blob)
    bad[-1] ^= 1
    with pytest.raises(EnvelopeError):
        cipher.decrypt_event(bytes(bad), "tenant-a")


def test_existing_key_store_is_not_wiped(tmp_path: Path):
    path = tmp_path / "keys.json"
    store = FileKeyStore(path)
    provider = LocalKeyProvider(tmp_path / "kek.bin")
    key = provider.wrap("tenant-a", b"x" * 32)
    store.put("tenant-a", key)
    reopened = FileKeyStore(path)
    assert reopened.get("tenant-a") is not None


class _VaultHandler(BaseHTTPRequestHandler):
    blobs: dict[str, tuple[bytes, str]] = {}
    version = 1
    token = "test-token"

    def log_message(self, *args):  # noqa: D401 - silence test server
        pass

    def _json(self, code: int, body: dict):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        if self.headers.get("X-Vault-Token") != self.token:
            self._json(403, {"errors": ["permission denied"]})
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path.endswith("/encrypt/ocelli-dek"):
            plain = base64.b64decode(body["plaintext"])
            cid = f"c{len(self.blobs) + 1}"
            self.blobs[cid] = (plain, body["context"])
            self._json(200, {"data": {"ciphertext": f"vault:v{self.version}:{cid}"}})
        elif self.path.endswith("/decrypt/ocelli-dek"):
            try:
                cid = body["ciphertext"].split(":", 2)[2]
                plain, context = self.blobs[cid]
            except (KeyError, IndexError):
                self._json(400, {"errors": ["bad ciphertext"]})
                return
            if body.get("context") != context:
                self._json(400, {"errors": ["invalid context"]})
                return
            self._json(200, {"data": {"plaintext": base64.b64encode(plain).decode()}})
        elif self.path.endswith("/keys/ocelli-dek/rotate"):
            type(self).version += 1
            self._json(204, {})
        else:
            self._json(404, {"errors": ["not found"]})


@pytest.fixture()
def vault_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VaultHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def test_vault_transit_roundtrip(vault_server: str, tmp_path: Path):
    provider = VaultTransitProvider(vault_server, "test-token")
    store = FileKeyStore(tmp_path / "keys.json")
    cipher = EnvelopeCipher(provider, store)
    blob, _ = cipher.encrypt_event({"event_type": "flow", "host": "h"}, "tenant-a")
    assert cipher.decrypt_event(blob, "tenant-a") == {"event_type": "flow", "host": "h"}
    key = cipher.ensure_key("tenant-a")
    assert key.key_id.startswith("vault:v")
    provider.rotate()
    blob2, _ = cipher.encrypt_event({"event_type": "flow2"}, "tenant-a")
    assert cipher.decrypt_event(blob2, "tenant-a")["event_type"] == "flow2"
    # Tenant is part of Vault's context; a different tenant must not unwrap.
    with pytest.raises(EnvelopeError):
        provider.unwrap("tenant-b", key.key_id, key.wrapped)


def test_vault_bad_token_is_rejected(vault_server: str):
    provider = VaultTransitProvider(vault_server, "wrong")
    with pytest.raises(EnvelopeError):
        provider.wrap("tenant-a", b"x" * 32)


def test_local_kek_rejects_permissive_or_symlinked_files(tmp_path: Path):
    permissive = tmp_path / "kek-permissive.bin"
    permissive.write_bytes(b"k" * 32)
    permissive.chmod(0o644)
    with pytest.raises(EnvelopeError, match="group/world"):
        LocalKeyProvider(permissive)

    target = tmp_path / "kek-real.bin"
    target.write_bytes(b"k" * 32)
    target.chmod(0o600)
    link = tmp_path / "kek-link.bin"
    link.symlink_to(target)
    with pytest.raises(EnvelopeError, match="regular file"):
        LocalKeyProvider(link)


def test_vault_requires_https_off_loopback(tmp_path: Path):
    with pytest.raises(ValueError, match="https"):
        VaultTransitProvider("http://vault.example:8200", "t")
    assert VaultTransitProvider("http://127.0.0.1:8200", "t").addr.endswith("8200")
    assert VaultTransitProvider("https://vault.example:8200", "t").addr


def test_vault_token_file_permissions_are_enforced(tmp_path: Path):
    token = tmp_path / "vault.token"
    token.write_text("secret-token")
    token.chmod(0o644)
    cfg = {
        "provider": "vault",
        "vault": {"addr": "https://vault.example:8200",
                  "token_file": str(token)},
        "key_store": str(tmp_path / "keys.json"),
    }
    with pytest.raises(EnvelopeError, match="group/world"):
        EnvelopeCipher.from_config(cfg)


def test_key_store_save_leaves_no_fixed_temp_and_is_private(tmp_path: Path):
    path = tmp_path / "keys.json"
    store = FileKeyStore(path)
    provider = LocalKeyProvider(tmp_path / "kek.bin")
    store.put("tenant-a", provider.wrap("tenant-a", b"x" * 32))
    assert path.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.glob("keys.json.*.tmp")) == []
