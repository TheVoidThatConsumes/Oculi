"""User-level trust-store helpers for Ocelli's private CA.

Ocelli generates a private CA.  Installing the CA is intentionally explicit:
nothing is written into a browser or system trust store automatically.  This
module makes the browser/NSS half reproducible and, importantly, replaces an
older ``Ocelli Local CA`` entry instead of adding a second anchor with the same
nickname (which causes Firefox ``SEC_ERROR_BAD_SIGNATURE`` after a rotation).
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

NICKNAME = "Ocelli Local CA"


def load_ca(path: str | Path) -> x509.Certificate:
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("trusted certificate has no BasicConstraints") from exc
    if not bc.ca:
        raise ValueError("trusted certificate is not a CA")
    return cert


def fingerprint(cert: x509.Certificate) -> str:
    """Uppercase SHA-256 hex, as stored in config and printed by doctor."""
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def format_fingerprint(value: str) -> str:
    value = value.replace(":", "").upper()
    return ":".join(value[i:i + 2] for i in range(0, len(value), 2))


def verify_pin(ca_path: str | Path, expected: str | None) -> str:
    """Return the current CA fingerprint, or raise if it does not match."""
    actual = fingerprint(load_ca(ca_path))
    pinned = (expected or "").replace(":", "").upper()
    if pinned and actual != pinned:
        raise ValueError(
            "CA fingerprint mismatch: config pins "
            f"{format_fingerprint(pinned)}, file is "
            f"{format_fingerprint(actual)}"
        )
    return actual


def nss_dirs() -> list[Path]:
    """Return existing user NSS databases (Firefox, Chromium, snap, Flatpak)."""
    home = Path.home()
    candidates = [home / ".pki" / "nssdb"]
    roots = [
        home / ".mozilla" / "firefox",
        home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
        home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
    ]
    for root in roots:
        if root.is_dir():
            candidates.extend(root.glob("*"))
    out = []
    seen = set()
    for p in candidates:
        try:
            key = p.resolve()
        except OSError:
            continue
        if key in seen or not (p / "cert9.db").is_file():
            continue
        seen.add(key)
        out.append(p)
    return sorted(out)


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=10)


def trust_nss(ca_path: str | Path) -> list[tuple[Path, str]]:
    """Replace stale Ocelli CA entries in every user NSS DB.

    Returns ``[(db_dir, fingerprint)]`` for stores that were updated.  The
    caller should tell the user to fully quit and reopen Firefox afterwards.
    """
    exe = shutil.which("certutil")
    if not exe:
        raise RuntimeError(
            "certutil is not installed; install libnss3-tools (Linux) or use "
            "the browser's certificate import dialog"
        )
    cert = load_ca(ca_path)
    wanted = fingerprint(cert)
    dbs = nss_dirs()
    if not dbs:
        return []
    updated = []
    for db in dbs:
        # Delete every entry with this nickname, not just one: an old and a
        # current CA can coexist under the same display name.
        for _ in range(10):
            removed = _run([exe, "-D", "-d", f"sql:{db}", "-n", NICKNAME])
            if removed.returncode != 0:
                break
        added = _run([
            exe, "-A", "-d", f"sql:{db}", "-n", NICKNAME, "-t", "C,,",
            "-i", str(ca_path),
        ])
        if added.returncode != 0:
            raise RuntimeError(
                f"could not import CA into {db}: "
                f"{(added.stderr or added.stdout).strip()}"
            )
        exported = _run([exe, "-L", "-d", f"sql:{db}", "-n", NICKNAME, "-a"])
        if exported.returncode != 0:
            raise RuntimeError(f"could not verify CA in {db}")
        try:
            installed = x509.load_pem_x509_certificate(exported.stdout.encode())
        except ValueError as exc:
            raise RuntimeError(f"could not parse CA from {db}") from exc
        if fingerprint(installed) != wanted:
            raise RuntimeError(
                f"{db} still contains a different Ocelli CA after import"
            )
        updated.append((db, wanted))
    return updated


def system_trust_command(ca_path: str | Path) -> str:
    """Return the root-required command for the Debian/Ubuntu system bundle."""
    return (
        f"sudo cp {Path(ca_path)} /usr/local/share/ca-certificates/ocelli.crt "
        "&& sudo update-ca-certificates --fresh"
    )
