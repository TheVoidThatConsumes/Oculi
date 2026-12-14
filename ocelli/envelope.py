"""Per-tenant envelope encryption for Ocelli.

Design:
  * every tenant has a random 256-bit data-encryption key (DEK);
  * the DEK is wrapped by a key provider (Vault Transit + HSM in production,
    a local 0600 key file for air-gapped/test deployments);
  * payload bytes are encrypted with AES-256-GCM and bound to the tenant and
    key id through the AEAD associated data;
  * searchable metadata is extracted separately and remains clear.

The module is deliberately storage-agnostic.  ``FileKeyStore`` is suitable for
a single node; the enterprise Postgres schema stores the same wrapped keys in
``tenant_keys`` and can use the same provider interface.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import ssl
import stat
import tempfile
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"OCL1"
_VERSION = 1
_NONCE = 12
_MAX_KEY_ID = 255


class EnvelopeError(Exception):
    """Raised for malformed ciphertext, unknown keys, or failed unwraps."""


class KeyProviderError(EnvelopeError):
    """Raised when a wrapping provider cannot be reached or rejects a key."""


@dataclass(frozen=True)
class WrappedKey:
    key_id: str
    wrapped: bytes


class KeyProvider(Protocol):
    def wrap(self, tenant: str, dek: bytes) -> WrappedKey: ...

    def unwrap(self, tenant: str, key_id: str, wrapped: bytes) -> bytes: ...


def _aad(tenant: str, key_id: str, purpose: bytes) -> bytes:
    return b"ocelli:" + purpose + b":" + tenant.encode() + b":" + key_id.encode()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _check_secret_file(path: Path, *, label: str) -> None:
    """Refuse a symlinked or group/world-readable secret file."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise EnvelopeError(f"{label} must be a regular file: {path}")
    if info.st_mode & 0o077:
        raise EnvelopeError(
            f"{label} must not be group/world accessible (chmod 600): {path}")


class LocalKeyProvider:
    """Air-gapped provider: a 32-byte root KEK in a 0600 file.

    This protects wrapped DEKs at rest.  It is not an HSM; use
    :class:`VaultTransitProvider` with a PKCS#11-backed Vault for production.
    """

    def __init__(self, key_file: str | Path):
        self.path = Path(key_file)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _check_secret_file(self.path, label="local KEK")
        if self.path.exists():
            raw = self.path.read_bytes()
            if len(raw) != 32:
                raise EnvelopeError(
                    f"local KEK must be exactly 32 bytes: {self.path}")
            self._kek = raw
        else:
            self._kek = secrets.token_bytes(32)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, self._kek)
            finally:
                os.close(fd)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        # Stable, non-secret prefix for this KEK.  Each wrapped DEK gets its
        # own id so rotation never overwrites an older wrapped key.
        import hashlib
        self.key_prefix = "local:" + hashlib.sha256(self._kek).hexdigest()[:16] + ":"

    def wrap(self, tenant: str, dek: bytes) -> WrappedKey:
        if len(dek) != 32:
            raise EnvelopeError("DEK must be 32 bytes")
        key_id = self.key_prefix + secrets.token_hex(8)
        nonce = os.urandom(_NONCE)
        ct = AESGCM(self._kek).encrypt(
            nonce, dek, _aad(tenant, key_id, b"dek"))
        return WrappedKey(key_id, nonce + ct)

    def unwrap(self, tenant: str, key_id: str, wrapped: bytes) -> bytes:
        if not key_id.startswith(self.key_prefix):
            raise EnvelopeError(
                f"wrapped key {key_id} does not belong to this local provider")
        if len(wrapped) <= _NONCE:
            raise EnvelopeError("truncated wrapped DEK")
        try:
            return AESGCM(self._kek).decrypt(
                wrapped[:_NONCE], wrapped[_NONCE:],
                _aad(tenant, key_id, b"dek"))
        except InvalidTag as exc:
            raise EnvelopeError("wrapped DEK authentication failed") from exc


class VaultTransitProvider:
    """Vault Transit provider; Vault holds the KEK in an HSM/PKCS#11 backend.

    The DEK is sent to Vault only inside the wrap/unwrap call.  ``context``
    binds the wrapped value to the tenant so a ciphertext cannot be moved
    between tenants even with database access.
    """

    def __init__(self, addr: str, token: str, *, mount: str = "transit",
                 key_name: str = "ocelli-dek", namespace: str | None = None,
                 cafile: str | None = None, timeout: float = 10.0):
        if not addr.startswith(("https://", "http://")):
            raise ValueError("Vault addr must be an http(s) URL")
        parts = urlsplit(addr)
        if parts.scheme == "http" and (parts.hostname or "").lower() not in (
                "127.0.0.1", "::1", "localhost"):
            raise ValueError(
                "Vault addr must use https for non-loopback hosts")
        if not token:
            raise ValueError("Vault token is required")
        self.addr = addr.rstrip("/")
        self._token = token
        self.mount = mount.strip("/")
        self.key_name = key_name.strip("/")
        self.namespace = namespace
        self.timeout = float(timeout)
        self._ssl = ssl.create_default_context(cafile=cafile) if cafile else None

    def _request(self, path: str, payload: dict[str, Any] | None = None,
                 method: str = "POST") -> dict[str, Any]:
        url = f"{self.addr}/v1/{self.mount}/{path.lstrip('/')}"
        body = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("X-Vault-Token", self._token)
        req.add_header("Content-Type", "application/json")
        if self.namespace:
            req.add_header("X-Vault-Namespace", self.namespace)
        try:
            with urllib.request.urlopen(
                    req, timeout=self.timeout, context=self._ssl) as resp:
                data = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            # Do not include the response body: it can contain key material or
            # tenant identifiers.
            raise KeyProviderError(
                f"Vault Transit {path} failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise KeyProviderError(
                f"Vault Transit {path} unavailable: {exc.__class__.__name__}") from exc
        except json.JSONDecodeError as exc:
            raise KeyProviderError("Vault Transit returned invalid JSON") from exc
        return data

    def wrap(self, tenant: str, dek: bytes) -> WrappedKey:
        if len(dek) != 32:
            raise EnvelopeError("DEK must be 32 bytes")
        data = self._request(
            f"encrypt/{self.key_name}",
            {"plaintext": _b64(dek), "context": _b64(tenant.encode())},
        )
        try:
            ciphertext = str(data["data"]["ciphertext"])
        except (KeyError, TypeError) as exc:
            raise KeyProviderError("Vault Transit encrypt response missing ciphertext") from exc
        # vault:vN:...
        parts = ciphertext.split(":", 2)
        version = parts[1] if len(parts) >= 2 and parts[0] == "vault" else "v1"
        # Unique per wrapped DEK: two DEKs wrapped under the same Transit key
        # version must not collide in the key store.
        return WrappedKey(
            f"vault:{version}:{secrets.token_hex(8)}", ciphertext.encode())

    def unwrap(self, tenant: str, key_id: str, wrapped: bytes) -> bytes:
        try:
            ciphertext = wrapped.decode()
        except UnicodeDecodeError as exc:
            raise EnvelopeError("wrapped Vault key is not text") from exc
        data = self._request(
            f"decrypt/{self.key_name}",
            {"ciphertext": ciphertext, "context": _b64(tenant.encode())},
        )
        try:
            return base64.b64decode(data["data"]["plaintext"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise KeyProviderError("Vault Transit decrypt response missing plaintext") from exc

    def rotate(self) -> None:
        """Rotate the Transit key. Existing ciphertexts remain decryptable."""
        self._request(f"keys/{self.key_name}/rotate", {})

    def health(self) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.addr}/v1/sys/health",
                                     method="GET")
        with urllib.request.urlopen(
                req, timeout=self.timeout, context=self._ssl) as resp:
            return json.loads(resp.read().decode() or "{}")


class FileKeyStore:
    """Wrapped tenant DEKs in a 0600 JSON file (single-node / air-gapped)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        if not self.path.exists():
            self._save({})
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise EnvelopeError(f"cannot read key store {self.path}: {exc}") from exc
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict[str, Any]) -> None:
        fd, name = tempfile.mkstemp(
            prefix=self.path.name + ".", suffix=".tmp",
            dir=str(self.path.parent))
        tmp = Path(name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps(data, sort_keys=True).encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass

    def get(self, tenant: str, key_id: str | None = None) -> WrappedKey | None:
        with self._lock:
            entry = self._load().get(tenant)
        if not isinstance(entry, dict):
            return None
        keys = entry.get("keys")
        if not isinstance(keys, dict):
            return None
        kid = key_id or entry.get("active")
        item = keys.get(kid) if kid else None
        if not isinstance(item, dict) or "wrapped" not in item:
            return None
        try:
            raw = base64.b64decode(item["wrapped"], validate=True)
        except (ValueError, TypeError) as exc:
            raise EnvelopeError("corrupt wrapped key in key store") from exc
        return WrappedKey(str(kid), raw)

    def put(self, tenant: str, key: WrappedKey, *, activate: bool = True) -> None:
        with self._lock:
            data = self._load()
            entry = data.get(tenant)
            if not isinstance(entry, dict):
                entry = {"keys": {}, "active": None}
            keys = entry.setdefault("keys", {})
            keys[key.key_id] = {"wrapped": _b64(key.wrapped)}
            if activate or not entry.get("active"):
                entry["active"] = key.key_id
            data[tenant] = entry
            self._save(data)

    def activate(self, tenant: str, key_id: str) -> None:
        with self._lock:
            data = self._load()
            entry = data.get(tenant) or {}
            if key_id not in (entry.get("keys") or {}):
                raise EnvelopeError(f"unknown key {key_id} for tenant {tenant}")
            entry["active"] = key_id
            data[tenant] = entry
            self._save(data)

    def key_ids(self, tenant: str) -> list[str]:
        with self._lock:
            entry = self._load().get(tenant)
        if not isinstance(entry, dict):
            return []
        return sorted((entry.get("keys") or {}).keys())

    def tenants(self) -> list[str]:
        with self._lock:
            return sorted(self._load().keys())

    def active_key_id(self, tenant: str) -> str | None:
        with self._lock:
            entry = self._load().get(tenant)
        return entry.get("active") if isinstance(entry, dict) else None


# Metadata fields that stay clear for indexing.  Keep this list explicit: an
# allowlist prevents a new event field from silently leaking to plaintext.
_META_PATHS: tuple[tuple[str, str], ...] = (
    ("event_id", "event_id"),
    ("event_type", "event_type"),
    ("source", "source"),
    ("host", "host"),
    ("sensor_id", "sensor_id"),
    ("ts", "ts"),
    ("severity", "severity"),
    ("data.src_ip", "src_ip"),
    ("data.dest_ip", "dst_ip"),
    ("data.dst_ip", "dst_ip"),
    ("data.src_port", "src_port"),
    ("data.dest_port", "dst_port"),
    ("data.dst_port", "dst_port"),
    ("data.proto", "proto"),
    ("data.app", "app"),
    ("data.message", "message"),
    ("data.dns.query", "dns_query"),
    ("data.dns_query", "dns_query"),
    ("data.http.host", "http_host"),
    ("data.http.url", "http_url"),
    ("data.http.method", "http_method"),
    ("data.http_host", "http_host"),
    ("data.tls.sni", "tls_sni"),
    ("data.tls_sni", "tls_sni"),
    ("data.ja3", "ja3"),
    ("data.file.path", "file_path"),
    ("data.path", "file_path"),
    ("data.user", "user"),
    ("data.process", "process"),
    ("data.parent_process", "parent_process"),
    ("data.file_hash", "file_hash"),
    ("data.hash", "hash"),
    ("data.country", "country"),
    ("data.country_dst", "country_dst"),
    # GeoIP enrichment writes a nested object. Keep the country dimensions
    # clear so the dashboard map can aggregate them without decrypting events.
    ("data.geoip.src_ip.iso", "geoip_src_iso"),
    ("data.geoip.src_ip.country", "geoip_src_country"),
    ("data.geoip.dest_ip.iso", "geoip_dst_iso"),
    ("data.geoip.dest_ip.country", "geoip_dst_country"),
    ("data.community_id", "community_id"),
    ("data.alert.signature", "signature"),
    ("data.alert.signature_id", "signature_id"),
    ("data.alert.category", "category"),
    ("data.alert.severity", "alert_severity"),
    ("data.alert.severity_label", "severity_label"),
    ("data.vpn.event", "vpn_event"),
    ("data.vpn.peer", "vpn_peer"),
    ("data.vpn.remote_gateway", "remote_gateway"),
    ("data.honeypot.outcome", "honeypot_outcome"),
    ("data.honeypot.peer_ip", "peer_ip"),
    ("data.rf.event", "rf_event"),
    ("data.wifi.bssid", "wifi_bssid"),
    ("data.wifi.vendor", "wifi_vendor"),
    ("data.wifi.src_mac", "wifi_src_mac"),
    ("data.wifi.dest_mac", "wifi_dest_mac"),
    ("data.device.mac", "device_mac"),
    ("data.device.kind", "device_kind"),
    ("data.device.vendor", "device_vendor"),
    ("data.device.ssid", "device_ssid"),
    ("data.device.stable", "device_stable"),
    ("data.rule", "rule"),
    ("data.action", "action"),
    ("data.status", "status"),
    ("tenant", "tenant"),
)


def extract_metadata(event: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for path, name in _META_PATHS:
        cur: Any = event
        for part in path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                cur = None
                break
            cur = cur[part]
        if cur is not None and isinstance(cur, (str, int, float, bool)):
            if isinstance(cur, str):
                cur = cur[:1024]
            out[name] = cur
    return out


class EnvelopeCipher:
    """Encrypt/decrypt tenant payloads and manage tenant DEKs."""

    def __init__(self, provider: KeyProvider, store: FileKeyStore):
        self.provider = provider
        self.store = store
        self._cache: dict[tuple[str, str], bytes] = {}
        self._cache_lock = threading.Lock()

    def _cached(self, tenant: str, key_id: str) -> bytes | None:
        with self._cache_lock:
            return self._cache.get((tenant, key_id))

    def _remember(self, tenant: str, key_id: str, dek: bytes) -> None:
        with self._cache_lock:
            self._cache[(tenant, key_id)] = dek

    def _unwrap(self, tenant: str, key_id: str, wrapped: bytes) -> bytes:
        dek = self._cached(tenant, key_id)
        if dek is None:
            dek = self.provider.unwrap(tenant, key_id, wrapped)
            self._remember(tenant, key_id, dek)
        return dek

    def ensure_key(self, tenant: str) -> WrappedKey:
        tenant = str(tenant or "default")[:64]
        key = self.store.get(tenant)
        if key is not None:
            return key
        dek = secrets.token_bytes(32)
        wrapped = self.provider.wrap(tenant, dek)
        self.store.put(tenant, wrapped, activate=True)
        self._remember(tenant, wrapped.key_id, dek)
        return wrapped

    def rotate(self, tenant: str) -> str:
        tenant = str(tenant or "default")[:64]
        dek = secrets.token_bytes(32)
        wrapped = self.provider.wrap(tenant, dek)
        self.store.put(tenant, wrapped, activate=True)
        self._remember(tenant, wrapped.key_id, dek)
        return wrapped.key_id

    @classmethod
    def key_id_for(cls, payload: bytes) -> str:
        return cls._parse(payload)[0]

    @staticmethod
    def _parse(payload: bytes) -> tuple[str, bytes]:
        if not payload.startswith(MAGIC):
            raise EnvelopeError("not an Ocelli envelope")
        off = len(MAGIC)
        if len(payload) < off + 3:
            raise EnvelopeError("truncated envelope header")
        version = payload[off]
        if version != _VERSION:
            raise EnvelopeError(f"unsupported envelope version {version}")
        klen = int.from_bytes(payload[off + 1:off + 3], "big")
        off += 3
        if klen <= 0 or klen > _MAX_KEY_ID:
            raise EnvelopeError("invalid envelope key id length")
        if len(payload) < off + klen + _NONCE:
            raise EnvelopeError("truncated envelope")
        key_id = payload[off:off + klen].decode("utf-8")
        off += klen
        return key_id, payload[off:]

    def encrypt_bytes(self, data: bytes, tenant: str, *,
                      purpose: bytes = b"payload") -> bytes:
        tenant = str(tenant or "default")[:64]
        key = self.ensure_key(tenant)
        key_id = key.key_id
        dek = self._unwrap(tenant, key_id, key.wrapped)
        nonce = os.urandom(_NONCE)
        ct = AESGCM(dek).encrypt(nonce, data, _aad(tenant, key_id, purpose))
        kid = key_id.encode()
        return (MAGIC + bytes([_VERSION]) + len(kid).to_bytes(2, "big")
                + kid + nonce + ct)

    def decrypt_bytes(self, payload: bytes, tenant: str, *,
                      purpose: bytes = b"payload") -> bytes:
        tenant = str(tenant or "default")[:64]
        key_id, body = self._parse(payload)
        key = self.store.get(tenant, key_id)
        if key is None:
            raise EnvelopeError(f"unknown key {key_id} for tenant {tenant}")
        dek = self._unwrap(tenant, key_id, key.wrapped)
        if len(body) <= _NONCE:
            raise EnvelopeError("truncated envelope")
        try:
            return AESGCM(dek).decrypt(
                body[:_NONCE], body[_NONCE:], _aad(tenant, key_id, purpose))
        except InvalidTag as exc:
            raise EnvelopeError("payload authentication failed") from exc

    def encrypt_event(self, event: dict[str, Any], tenant: str) -> tuple[bytes, dict[str, Any]]:
        plaintext = json.dumps(event, separators=(",", ":"),
                               sort_keys=True).encode()
        payload = self.encrypt_bytes(plaintext, tenant, purpose=b"event")
        meta = extract_metadata(event)
        meta.setdefault("tenant", str(tenant or "default")[:64])
        return payload, meta

    def decrypt_event(self, payload: bytes, tenant: str) -> dict[str, Any]:
        raw = self.decrypt_bytes(payload, tenant, purpose=b"event")
        try:
            event = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise EnvelopeError("decrypted event is not JSON") from exc
        if not isinstance(event, dict):
            raise EnvelopeError("decrypted event is not an object")
        return event

    @classmethod
    def from_config(cls, cfg: dict[str, Any], store=None) -> "EnvelopeCipher":
        """Build from ``storage.encryption`` config.

        Local:  {"provider": "local", "key_file": "...", "key_store": "..."}
        Vault:  {"provider": "vault", "vault": {"addr": "...", "token_env":
                 "VAULT_TOKEN", "mount": "transit", "key_name": "ocelli-dek",
                 "namespace": "...", "cafile": "..."}}
        """
        provider_name = str(cfg.get("provider", "local")).lower()
        if provider_name == "local":
            key_file = cfg.get("key_file")
            key_store = cfg.get("key_store")
            if not key_file or not key_store:
                raise EnvelopeError(
                    "local encryption requires key_file and key_store")
            provider: KeyProvider = LocalKeyProvider(key_file)
            if store is None:
                store = FileKeyStore(key_store)
        elif provider_name == "vault":
            vcfg = cfg.get("vault") or {}
            token = vcfg.get("token")
            if not token and vcfg.get("token_env"):
                token = os.environ.get(str(vcfg["token_env"]))
            if not token and vcfg.get("token_file"):
                token_path = Path(str(vcfg["token_file"]))
                _check_secret_file(token_path, label="Vault token file")
                token = token_path.read_text().strip()
            if not token:
                raise EnvelopeError("Vault token not found")
            provider = VaultTransitProvider(
                str(vcfg.get("addr", "")), str(token),
                mount=str(vcfg.get("mount", "transit")),
                key_name=str(vcfg.get("key_name", "ocelli-dek")),
                namespace=vcfg.get("namespace"),
                cafile=vcfg.get("cafile"),
                timeout=float(vcfg.get("timeout", 10)),
            )
            key_store = cfg.get("key_store")
            if store is None:
                if not key_store:
                    raise EnvelopeError("Vault encryption requires key_store")
                store = FileKeyStore(key_store)
        else:
            raise EnvelopeError(f"unknown encryption provider {provider_name!r}")
        return cls(provider, store)
