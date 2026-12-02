"""User-level trust-store helpers for Ocelli's private CA.

Ocelli generates a private CA.  ``ocelli init``/``ocelli up`` install it for
the current user automatically; ``--shared`` installs it for every user on a
multi-user host.  This module keeps that reproducible and replaces older
``Ocelli Local CA`` entries instead of adding a second anchor with the same
name (which causes Firefox ``SEC_ERROR_BAD_SIGNATURE`` after a rotation).
"""
from __future__ import annotations

import base64
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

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


def is_admin() -> bool:
    """True when running with OS administrator/root privileges."""
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return getattr(os, "geteuid", lambda: 1)() == 0


def _copy_ca(ca_path: str | Path, dest: Path) -> Path:
    cert = load_ca(ca_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
        f.flush()
        os.fsync(f.fileno())
    os.chmod(dest, 0o644)
    return dest


def firefox_profile_dirs() -> list[Path]:
    """Firefox profile directories on Linux, macOS, and Windows."""
    home = Path.home()
    roots = []
    if sys.platform == "darwin":
        roots.append(home / "Library" / "Application Support" / "Firefox"
                     / "Profiles")
    elif os.name == "nt":
        for env in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env)
            if base:
                roots.append(Path(base) / "Mozilla" / "Firefox" / "Profiles")
    else:
        roots.extend([
            home / ".mozilla" / "firefox",
            home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
            home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
        ])
    profiles = []
    for root in roots:
        if root.is_dir():
            profiles.extend(p for p in root.iterdir()
                            if p.is_dir() and (p / "prefs.js").exists())
    return sorted(set(profiles))


def enable_firefox_enterprise_roots() -> list[Path]:
    """Make Firefox read the OS trust store for this user.

    Firefox on Windows/macOS supports enterprise roots; Linux uses NSS and is
    handled by certutil instead.  ``user.js`` is idempotent and per-profile.
    """
    if sys.platform != "darwin" and os.name != "nt":
        return []
    line = 'user_pref("security.enterprise_roots.enabled", true);\n'
    updated = []
    for profile in firefox_profile_dirs():
        user_js = profile / "user.js"
        try:
            old = user_js.read_text(errors="replace") if user_js.exists() else ""
            if "security.enterprise_roots.enabled" not in old:
                user_js.write_text(old + line, encoding="utf-8")
                os.chmod(user_js, 0o644)
            updated.append(user_js)
        except OSError:
            continue
    return updated


def trust_windows_user(ca_path: str | Path) -> list[tuple[str, str]]:
    """Trust the CA in the Windows CurrentUser Root store (Chrome/Edge/IE)."""
    exe = shutil.which("certutil") or "certutil"
    label = "Windows CurrentUser Root"
    # Remove old Ocelli roots by display name; ignore "not found".
    _run([exe, "-user", "-delstore", "Root", "Ocelli Local CA"])
    result = _run([exe, "-user", "-addstore", "Root", str(Path(ca_path))])
    if result.returncode != 0:
        raise RuntimeError(
            "could not add CA to Windows CurrentUser Root: "
            f"{(result.stderr or result.stdout).strip()}"
        )
    fp = fingerprint(load_ca(ca_path))
    updated = [(label, fp)]
    for path in enable_firefox_enterprise_roots():
        updated.append((f"Firefox profile {path.parent}", fp))
    return updated


def trust_macos_user(ca_path: str | Path) -> list[tuple[str, str]]:
    """Trust the CA in the macOS login keychain (Safari/Chrome/Edge)."""
    security = shutil.which("security") or "/usr/bin/security"
    keychain = Path.home() / "Library" / "Keychains" / "login.keychain-db"
    _run([security, "delete-certificate", "-c", "Ocelli Local CA",
          str(keychain)])
    result = _run([security, "add-trusted-cert", "-r", "trustRoot",
                   "-k", str(keychain), str(Path(ca_path))])
    if result.returncode != 0:
        raise RuntimeError(
            "could not add CA to the macOS login keychain: "
            f"{(result.stderr or result.stdout).strip()}"
        )
    fp = fingerprint(load_ca(ca_path))
    updated = [("macOS login keychain", fp)]
    for path in enable_firefox_enterprise_roots():
        updated.append((f"Firefox profile {path.parent}", fp))
    return updated


def trust_user(ca_path: str | Path) -> list[tuple]:
    """Install the CA for the current user on the current platform."""
    if os.name == "nt":
        return trust_windows_user(ca_path)
    if sys.platform == "darwin":
        return trust_macos_user(ca_path)
    return trust_nss(ca_path)


def nss_dirs() -> list[Path]:
    """Return existing user NSS databases (Firefox, Chromium, snap, Flatpak)."""
    home = Path.home()
    candidates = [home / ".pki" / "nssdb"]
    roots = [
        home / ".mozilla" / "firefox",
        home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
        home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
    ]
    if sys.platform == "darwin":
        roots.append(home / "Library" / "Application Support" / "Firefox"
                     / "Profiles")
    if os.name == "nt":
        for env in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env)
            if base:
                roots.append(Path(base) / "Mozilla" / "Firefox" / "Profiles")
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
    if os.name == "nt":
        raise RuntimeError(
            "automated Firefox/NSS trust is not supported on Windows; use "
            "the system certificate store/browser policy or import the CA "
            "manually"
        )
    if sys.platform not in ("linux", "darwin"):
        raise RuntimeError(
            f"automated browser trust is not supported on {sys.platform}; "
            "import the CA manually or use SSH"
        )
    exe = shutil.which("certutil")
    if not exe:
        package = ("libnss3-tools (Debian/Ubuntu), nss-tools (Fedora), or "
                   "brew install nss (macOS)")
        raise RuntimeError(
            f"certutil is not installed; install {package}, or use the "
            "browser's certificate import dialog"
        )
    cert = load_ca(ca_path)
    wanted = fingerprint(cert)
    dbs = nss_dirs()
    if not dbs:
        return []
    updated = []
    for db in dbs:
        # Remove every Ocelli CA, not just entries with our current nickname:
        # older installs/rotations may have used a different display name.
        listed = _run([exe, "-L", "-d", f"sql:{db}"])
        for line in listed.stdout.splitlines():
            line = line.strip()
            if not line or line.lower().startswith("certificate nickname"):
                continue
            # certutil columns are separated by two or more spaces; trust
            # flags follow the nickname.
            nickname = line.split("  ", 1)[0].strip()
            if not nickname:
                continue
            exported_old = _run(
                [exe, "-L", "-d", f"sql:{db}", "-n", nickname, "-a"]
            )
            if exported_old.returncode != 0:
                continue
            try:
                old = x509.load_pem_x509_certificate(
                    exported_old.stdout.encode()
                )
            except ValueError:
                continue
            if "Ocelli Local CA" in old.subject.rfc4514_string():
                _run([exe, "-D", "-d", f"sql:{db}", "-n", nickname])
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
        f"sudo cp {shlex.quote(str(Path(ca_path)))} "
        "/usr/local/share/ca-certificates/ocelli.crt "
        "&& sudo update-ca-certificates --fresh"
    )


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    os.chmod(path, 0o644)


def check_user_trust(ca_path: str | Path) -> bool:
    """Best-effort check that the current user's OS store has the Ocelli CA."""
    if os.name == "nt":
        exe = shutil.which("certutil") or "certutil"
        out = _run([exe, "-user", "-store", "Root"])
        return out.returncode == 0 and "Ocelli Local CA" in out.stdout
    if sys.platform == "darwin":
        security = shutil.which("security") or "/usr/bin/security"
        keychain = Path.home() / "Library" / "Keychains" / "login.keychain-db"
        out = _run([security, "find-certificate", "-a", "-c",
                    "Ocelli Local CA", str(keychain)])
        return out.returncode == 0
    return False


def install_firefox_policy(ca_path: str | Path,
                           policy_path: str | Path,
                           enterprise_roots: bool = False) -> str:
    """Merge ``Certificates.Install`` into a Firefox policies.json."""
    policy = Path(policy_path)
    data = {}
    if policy.exists():
        try:
            data = json.loads(policy.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"refusing to overwrite unrecognized Firefox policy {policy}: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise RuntimeError(f"refusing to overwrite non-object policy {policy}")
    policies = data.setdefault("policies", {})
    certs = policies.setdefault("Certificates", {})
    install = certs.setdefault("Install", [])
    if not isinstance(install, list):
        raise RuntimeError(f"Firefox policy {policy} has a non-list Certificates.Install")
    target = str(Path(ca_path).resolve())
    if target not in install:
        install.append(target)
    if enterprise_roots:
        certs["ImportEnterpriseRoots"] = True
    _write_json(policy, data)
    return target


def install_chrome_policy(ca_path: str | Path,
                          policy_path: str | Path) -> str:
    """Merge base64 DER into a Chrome/Chromium CACertificates policy."""
    cert = load_ca(ca_path)
    encoded = base64.b64encode(
        cert.public_bytes(serialization.Encoding.DER)
    ).decode("ascii")
    policy = Path(policy_path)
    data = {}
    if policy.exists():
        try:
            data = json.loads(policy.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"refusing to overwrite unrecognized browser policy {policy}: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise RuntimeError(f"refusing to overwrite non-object policy {policy}")
    certs = data.setdefault("CACertificates", [])
    if not isinstance(certs, list):
        raise RuntimeError(f"Chrome policy {policy} has a non-list CACertificates")
    if encoded not in certs:
        certs.append(encoded)
    _write_json(policy, data)
    return encoded


def _install_linux_system(ca_path: str | Path,
                          root: str | Path = "/",
                          update_store: bool = True) -> list[str]:
    """Install the CA and browser policies for every local user.

    Must run as root.  This is the shared/multi-user path: Firefox gets a
    profile policy, Chrome/Chromium get a managed CACertificates policy, and
    CLI clients get the system CA bundle.
    """
    root = Path(root)
    cert = load_ca(ca_path)
    ca_dest = root / "usr/local/share/ca-certificates/ocelli.crt"
    ca_dest.parent.mkdir(parents=True, exist_ok=True)
    # Remove older Ocelli CA files under other names before rebuilding the
    # system bundle; otherwise a previous anchor remains trusted forever.
    for old in ca_dest.parent.glob("*.crt"):
        if old == ca_dest:
            continue
        try:
            old_cert = x509.load_pem_x509_certificate(old.read_bytes())
        except (OSError, ValueError):
            continue
        if "Ocelli Local CA" in old_cert.subject.rfc4514_string():
            try:
                old.unlink()
            except OSError:
                pass
    pem = cert.public_bytes(serialization.Encoding.PEM)
    fd = os.open(ca_dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(ca_dest, 0o644)

    updated = [str(ca_dest)]
    if update_store:
        tool = None
        if shutil.which("update-ca-certificates"):
            tool = ["update-ca-certificates", "--fresh"]
        elif shutil.which("update-ca-trust"):
            tool = ["update-ca-trust", "extract"]
        if not tool:
            raise RuntimeError(
                "no system CA update tool found (update-ca-certificates or "
                "update-ca-trust)"
            )
        result = _run(tool)
        if result.returncode != 0:
            raise RuntimeError(
                f"{tool[0]} failed: {(result.stderr or result.stdout).strip()}"
            )

    firefox_paths = [
        root / "etc/firefox/policies/policies.json",
        root / "etc/firefox-esr/policies/policies.json",
    ]
    for path in firefox_paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        install_firefox_policy(ca_dest, path)
        updated.append(str(path))

    for path in (
        root / "etc/opt/chrome/policies/managed/ocelli.json",
        root / "etc/chromium/policies/managed/ocelli.json",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        install_chrome_policy(ca_dest, path)
        updated.append(str(path))
    return updated


def _install_macos_system(ca_path: str | Path) -> list[str]:
    security = shutil.which("security") or "/usr/bin/security"
    ca_dest = Path("/Library/Application Support/Ocelli/ca.crt")
    _copy_ca(ca_path, ca_dest)
    result = _run([security, "add-trusted-cert", "-d", "-r", "trustRoot",
                   "-k", "/Library/Keychains/System.keychain",
                   str(ca_dest)])
    if result.returncode != 0:
        raise RuntimeError(
            "could not add CA to the macOS System keychain: "
            f"{(result.stderr or result.stdout).strip()}"
        )
    updated = [str(ca_dest), "macOS System keychain"]
    ff = Path("/Applications/Firefox.app/Contents/Resources/distribution/policies.json")
    if ff.parent.parent.exists():
        install_firefox_policy(ca_dest, ff, enterprise_roots=True)
        updated.append(str(ff))
    return updated


def _install_windows_system(ca_path: str | Path) -> list[str]:
    exe = shutil.which("certutil") or "certutil"
    ca_dest = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Ocelli" / "ca.crt"
    _copy_ca(ca_path, ca_dest)
    _run([exe, "-delstore", "Root", "Ocelli Local CA"])
    result = _run([exe, "-addstore", "Root", str(ca_dest)])
    if result.returncode != 0:
        raise RuntimeError(
            "could not add CA to the Windows LocalMachine Root store: "
            f"{(result.stderr or result.stdout).strip()}"
        )
    updated = [str(ca_dest), "Windows LocalMachine Root"]
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    ff = program_files / "Mozilla Firefox" / "distribution" / "policies.json"
    if (program_files / "Mozilla Firefox").exists():
        install_firefox_policy(ca_dest, ff, enterprise_roots=True)
        updated.append(str(ff))
    return updated


def install_system(ca_path: str | Path,
                   root: str | Path = "/",
                   update_store: bool = True) -> list[str]:
    """Install CA and browser policy for every user on this OS."""
    if not is_admin():
        raise PermissionError(
            "system-wide trust requires administrator/root privileges"
        )
    if sys.platform.startswith("linux"):
        return _install_linux_system(ca_path, root, update_store)
    if sys.platform == "darwin":
        return _install_macos_system(ca_path)
    if os.name == "nt":
        return _install_windows_system(ca_path)
    raise RuntimeError(f"unsupported platform: {sys.platform}")
