#!/usr/bin/env python3
"""Validate the Oculi Vault Transit provider against a disposable Vault.

This uses Vault dev mode only to exercise the HTTP contract, key creation,
wrap/unwrap context binding, and key rotation. Production still requires Vault
with a PKCS#11-backed HSM; dev mode is never a production key store.
"""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from oculi.envelope import (  # noqa: E402
    EnvelopeCipher, FileKeyStore, VaultTransitProvider,
)

NAME = "oculi-vault-validate"
ADDR = "http://127.0.0.1:18200"
TOKEN = "dev-" + secrets.token_urlsafe(24)


def wait() -> None:
    for _ in range(60):
        try:
            with urllib.request.urlopen(ADDR + "/v1/sys/health", timeout=2) as r:
                if r.status < 500:
                    return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("Vault dev server did not start")


def main() -> int:
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        print("SKIP: docker unavailable", file=sys.stderr)
        return 2
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    subprocess.run([
        "docker", "run", "-d", "--name", NAME, "--cap-add=IPC_LOCK",
        "-e", "VAULT_DEV_ROOT_TOKEN_ID=" + TOKEN,
        "-p", "127.0.0.1:18200:8200",
        "hashicorp/vault:1.18@sha256:750bb37c1638fa194ab37053a81618c61bb0491ddec6fccac87c07a8e6cd8166", "server", "-dev",
        "-dev-listen-address=0.0.0.0:8200",
    ], check=True, capture_output=True)
    try:
        wait()
        req = urllib.request.Request(
            ADDR + "/v1/sys/mounts/transit",
            data=json.dumps({"type": "transit"}).encode(),
            method="POST",
            headers={"X-Vault-Token": TOKEN,
                     "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5).read()
        except urllib.error.HTTPError as exc:
            if exc.code != 400:  # already mounted
                raise
        req = urllib.request.Request(
            ADDR + "/v1/transit/keys/oculi-dek",
            data=b"{}", method="POST",
            headers={"X-Vault-Token": TOKEN,
                     "Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).read()

        tmp = Path(tempfile.mkdtemp(prefix="oculi-vault-"))
        provider = VaultTransitProvider(ADDR, TOKEN, key_name="oculi-dek")
        cipher = EnvelopeCipher(provider, FileKeyStore(tmp / "keys.json"))
        event = {"event_type": "flow", "host": "sensor",
                 "data": {"src_ip": "203.0.113.5", "password": "hidden"}}
        blob, meta = cipher.encrypt_event(event, "tenant-a")
        assert b"hidden" not in blob
        assert meta["src_ip"] == "203.0.113.5"
        assert cipher.decrypt_event(blob, "tenant-a") == event
        try:
            cipher.decrypt_event(blob, "tenant-b")
        except Exception:
            pass
        else:
            raise AssertionError("cross-tenant decrypt succeeded")
        old = cipher.ensure_key("tenant-a").key_id
        provider.rotate()
        new = cipher.rotate("tenant-a")
        assert new != old, "envelope rotation did not create a new key id"
        new_blob, _ = cipher.encrypt_event({"event_type": "flow2"}, "tenant-a")
        assert cipher.decrypt_event(new_blob, "tenant-a")["event_type"] == "flow2"
        assert cipher.decrypt_event(blob, "tenant-a") == event
        print(json.dumps({
            "result": "PASS",
            "provider": "vault-transit",
            "key": "oculi-dek",
            "old_key_id": old,
            "new_key_id": new,
            "tenant_binding": "PASS",
            "rotation": "PASS",
        }, indent=2))
        return 0
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


if __name__ == "__main__":
    raise SystemExit(main())
