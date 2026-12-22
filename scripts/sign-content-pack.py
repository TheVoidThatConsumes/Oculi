#!/usr/bin/env python3
"""Sign an Oculi content pack manifest with an ed25519 key.

Writes ``pack.json.sig`` next to ``pack.json``. The signature covers the
canonical JSON encoding used by ``oculi.content`` (sorted keys, compact
separators, UTF-8), so it verifies with ``oculi content verify --public-key``.

Usage:
    scripts/sign-content-pack.py PACK_DIR --key release-ed25519.pem

The key is a PEM PKCS#8 ed25519 private key. Generate one with:
    openssl genpkey -algorithm ed25519 -out release-ed25519.pem
    openssl pkey -in release-ed25519.pem -pubout -out release-ed25519.pub
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MANIFEST = "pack.json"
SIGNATURE = "pack.json.sig"


def canonical(manifest: dict) -> bytes:
    return json.dumps(
        manifest, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack_dir", type=Path)
    parser.add_argument("--key", type=Path, required=True,
                        help="PEM ed25519 private key")
    args = parser.parse_args(argv)

    manifest_path = args.pack_dir / MANIFEST
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {manifest_path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        print(f"error: {manifest_path} must contain an object", file=sys.stderr)
        return 1

    try:
        key = serialization.load_pem_private_key(
            args.key.read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load {args.key}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(key, Ed25519PrivateKey):
        print("error: --key must be an ed25519 private key", file=sys.stderr)
        return 1

    payload = canonical(manifest)
    signature = key.sign(payload)
    # Never emit a signature that does not verify against its own public key.
    key.public_key().verify(signature, payload)

    out = args.pack_dir / SIGNATURE
    out.write_text(json.dumps({
        "algorithm": "ed25519",
        "signature": base64.b64encode(signature).decode("ascii"),
    }, indent=2) + "\n", encoding="utf-8")
    print(f"signed {manifest_path} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
