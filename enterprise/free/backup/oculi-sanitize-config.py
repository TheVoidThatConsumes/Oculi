#!/usr/bin/env python3
"""Create a non-secret copy of the Oculi configuration for routine backups.

The routine restic repository must remain restorable without carrying the
credentials that protect it.  This helper copies the config tree, removes
private-key/passphrase/remote-credential files, and replaces secret-looking
JSON values with empty strings.  It never contacts the network.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

SKIP_NAMES = {
    "backup.env", "recovery-passphrase", "release-gnupg",
    "admin-credentials.txt", "up.log", "spool",
}
SKIP_SUFFIXES = {
    ".key", ".pem", ".log", ".jsonl", ".txt",
    # Seal/TPM PINs and service credentials commonly live in these files.
    ".hcl", ".conf", ".ini", ".env",
}
SKIP_PREFIXES = ("server.json.", "rotation-", "tail-state", "nss-backup-")
SKIP_MARKERS = (
    "password", "passphrase", "private", "secret", "token", "credential",
)
SECRET_MARKERS = (
    "password", "passwd", "passphrase", "secret", "token", "private",
    "credential", "api_key", "apikey", "connectionstring",
)
MANIFEST = "BACKUP-SANITIZED.txt"


# Password/passwd assignments in keyword/value DSNs (libpq "password=secret")
# and in URI query strings ("?password=secret"). These have no netloc password,
# so they are redacted by token, not by urlsplit.
_PASSWORD_TOKEN = re.compile(r"(?i)\b(password|passwd)\s*=\s*([^&;\s]+)")


def _redact_dsn(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    if parsed.password:
        netloc = parsed.netloc.replace(f":{parsed.password}@", ":__REDACTED__@", 1)
        return urlunsplit((parsed.scheme, netloc, parsed.path,
                           parsed.query, parsed.fragment))
    # libpq keyword/value form ("host=... password=secret") and URI query form
    # ("?password=secret") carry the password outside the netloc. Redact it.
    redacted = _PASSWORD_TOKEN.sub(r"\1=__REDACTED__", value)
    return redacted if redacted != value else value


def _scrub(value, key: str = ""):
    lowered = key.lower()
    if isinstance(value, dict):
        out = {}
        for child_key, child in value.items():
            out[child_key] = _scrub(child, str(child_key))
        return out
    if isinstance(value, list):
        return [_scrub(item, key) for item in value]
    if isinstance(value, str) and (lowered == "dsn" or lowered.endswith("dsn")):
        # "dsn" and compound keys such as "backup_dsn" both carry a database
        # password and must be redacted, not copied verbatim.
        return _redact_dsn(value)
    if lowered == "key":
        return ""
    if any(marker in lowered for marker in SECRET_MARKERS):
        if isinstance(value, str):
            return ""
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return 0
        return None
    if isinstance(value, str) and "-----BEGIN" in value \
            and "PRIVATE KEY" in value.upper():
        return ""
    return value


def sanitize_server_config(path: Path) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        path.unlink(missing_ok=True)
        return
    path.write_text(json.dumps(_scrub(data), indent=2) + "\n",
                    encoding="utf-8")
    os.chmod(path, 0o600)


def sanitize_json(path: Path) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        path.unlink(missing_ok=True)
        return
    path.write_text(json.dumps(_scrub(data), indent=2) + "\n",
                    encoding="utf-8")
    os.chmod(path, 0o600)


def sanitize_users(path: Path) -> None:
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        path.unlink(missing_ok=True)
        return
    if not isinstance(rows, list):
        path.unlink(missing_ok=True)
        return
    clean = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        user = dict(row)
        # API tokens are re-issuable; never carry them in a routine backup.
        user["tokens"] = []
        # TOTP secrets/recovery hashes are credentials.  A restore requires a
        # deliberate re-enrolment instead of silently restoring the second
        # factor from the same backup repository.
        user.pop("mfa", None)
        clean.append(user)
    path.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def _skip(path: Path) -> bool:
    name = path.name.lower()
    if name in SKIP_NAMES:
        return True
    if name == ".env" or name.startswith(".env."):
        return True
    if path.suffix.lower() in SKIP_SUFFIXES:
        return True
    if any(name.startswith(prefix) for prefix in SKIP_PREFIXES):
        return True
    return any(marker in name for marker in SKIP_MARKERS)


def sanitize_dir(source: Path, target: Path) -> None:
    source = Path(source)
    target = Path(target)
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    os.chmod(target, 0o700)
    removed: list[str] = []
    for root, dirs, files in os.walk(source):
        root_path = Path(root)
        relative = root_path.relative_to(source)
        (target / relative).mkdir(parents=True, exist_ok=True)
        dirs[:] = [name for name in dirs
                   if not _skip(root_path / name)
                   and (root_path / name).name != "release-gnupg"]
        for name in files:
            src = root_path / name
            if _skip(src):
                removed.append(str(src.relative_to(source)))
                continue
            dst = target / relative / name
            shutil.copy2(src, dst)
            if dst.name == "server.json":
                sanitize_server_config(dst)
            elif dst.name == "users.json":
                sanitize_users(dst)
            elif dst.suffix.lower() == ".json":
                sanitize_json(dst)
            else:
                try:
                    os.chmod(dst, stat.S_IMODE(src.stat().st_mode) & 0o600)
                except OSError:
                    pass
    manifest = target / MANIFEST
    manifest.write_text(
        "Routine backup config is sanitized.\n"
        "Removed: private keys, remote credentials, recovery passphrase, "
        "signing keyring, API tokens, TOTP secrets, and recovery codes.\n"
        "The server.json database password and client secrets are redacted; "
        "re-enter them after restore.\n"
        "Removed paths:\n" + "".join(f"- {row}\n" for row in sorted(removed)),
        encoding="utf-8")
    os.chmod(manifest, 0o600)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source")
    parser.add_argument("target")
    args = parser.parse_args()
    sanitize_dir(Path(args.source), Path(args.target))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
