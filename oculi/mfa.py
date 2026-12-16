"""TOTP multi-factor authentication helpers (stdlib only).

Secrets are 160-bit base32 values.  Codes follow RFC 6238 (HMAC-SHA1,
6 digits, 30-second period).  Recovery codes are random 50-bit values
stored only as SHA-256 hashes.  Both are kept in ``users.json`` (mode 0600).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

PERIOD = 30
DIGITS = 6
DRIFT_STEPS = 1


def new_secret() -> str:
    """Return a fresh 160-bit base32 secret without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _decode_secret(secret: str) -> bytes:
    text = "".join(str(secret).split()).upper()
    padding = "=" * ((8 - len(text) % 8) % 8)
    return base64.b32decode(text + padding, casefold=True)


def code_at(secret: str, at: float | None = None,
            period: int = PERIOD, digits: int = DIGITS) -> str:
    """Return the TOTP code for an absolute Unix time."""
    at = time.time() if at is None else at
    counter = int(at // period)
    digest = hmac.new(
        _decode_secret(secret), struct.pack(">Q", counter), hashlib.sha1
    ).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify(secret: str, code: str, at: float | None = None,
           period: int = PERIOD, digits: int = DIGITS,
           drift: int = DRIFT_STEPS) -> int | None:
    """Return the matching counter step, or None.

    ``drift`` accepts one period before/after to tolerate clock skew.  The
    caller must reject a step that is not greater than the last accepted one
    to prevent replay of a still-valid code.
    """
    text = "".join(str(code).split())
    if not text.isdigit() or len(text) != digits:
        return None
    try:
        key = _decode_secret(secret)
    except Exception:
        return None
    # Refuse truncated/missing secrets rather than deriving predictable codes.
    if len(key) < 10:
        return None
    at = time.time() if at is None else at
    current = int(at // period)
    for step in range(current - drift, current + drift + 1):
        expected = code_at(secret, step * period, period, digits)
        if hmac.compare_digest(expected, text):
            return step
    return None


def provisioning_uri(username: str, secret: str, issuer: str = "Oculi") -> str:
    label = quote(f"{issuer}:{username}", safe="")
    return (
        f"otpauth://totp/{label}?secret={secret}"
        f"&issuer={quote(issuer, safe='')}&algorithm=SHA1"
        f"&digits={DIGITS}&period={PERIOD}"
    )


def provisioning_qr(uri: str) -> str | None:
    """Render an otpauth URI as a terminal QR, or None if qrcode is absent.

    Uses explicit black/white backgrounds so the code stays scannable on both
    light and dark terminals. Never write the URI itself to a log.
    """
    try:
        import qrcode
    except ImportError:
        return None
    qr = qrcode.QRCode(border=1,
                      error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(uri)
    qr.make(fit=True)
    dark, light = "\x1b[40m  \x1b[0m", "\x1b[47m  \x1b[0m"
    return "\n".join(
        "".join(dark if cell else light for cell in row)
        for row in qr.get_matrix())


def _normalize_recovery(code: str) -> str:
    return "".join(ch for ch in str(code).upper() if ch.isalnum())


def hash_recovery(code: str) -> str:
    return "sha256:" + hashlib.sha256(
        _normalize_recovery(code).encode()
    ).hexdigest()


def new_recovery_codes(count: int = 10) -> list[str]:
    codes = []
    for _ in range(count):
        raw = base64.b32encode(secrets.token_bytes(7)).decode().rstrip("=")[:10]
        codes.append(raw[:5] + "-" + raw[5:])
    return codes


def match_recovery(stored: list[str], code: str) -> int | None:
    """Return the index of a matching recovery hash, or None."""
    candidate = hash_recovery(code)
    if not _normalize_recovery(code):
        return None
    index = None
    # Compare against every entry so timing does not reveal an early match.
    for i, value in enumerate(stored):
        if hmac.compare_digest(str(value), candidate):
            index = i
    return index
