"""Unit tests for the signed one-time sheet tokens."""
from __future__ import annotations

import pytest

from oculi import sheet

PROFILE = "a" * 32


def test_key_file_is_private_and_stable(tmp_path):
    path = tmp_path / "sheet.key"
    key = sheet.load_key(path)
    assert len(key) == 32
    assert path.stat().st_mode & 0o777 == 0o600
    assert sheet.load_key(path) == key


def test_token_roundtrip(tmp_path):
    key = sheet.load_key(tmp_path / "sheet.key")
    token = sheet.mint(key, PROFILE, "tablet", ttl=60, now=1000)
    payload = sheet.verify(key, token, now=1000)
    assert payload["p"] == PROFILE
    assert payload["n"] == "tablet"


def test_token_rejects_tamper_expiry_and_other_address(tmp_path):
    key = sheet.load_key(tmp_path / "sheet.key")
    token = sheet.mint(key, PROFILE, "tablet", ttl=60,
                       ip="REDACTED", now=1000)
    # Change the signed body, not the last base64 char (padding bits can
    # decode to the same signature).
    tampered = ("A" if token[0] != "A" else "B") + token[1:]
    with pytest.raises(sheet.SheetTokenError):
        sheet.verify(key, tampered, now=1000)
    with pytest.raises(sheet.SheetTokenError) as expired:
        sheet.verify(key, token, now=1061)
    assert expired.value.reason == "expired"
    with pytest.raises(sheet.SheetTokenError) as other:
        sheet.verify(key, token, ip="192.168.1.99", now=1000)
    assert other.value.reason == "address"
    assert sheet.verify(key, token, ip="REDACTED",
                        now=1000)["n"] == "tablet"


def test_token_rejects_another_key():
    token = sheet.mint(b"x" * 32, PROFILE, "tablet")
    with pytest.raises(sheet.SheetTokenError):
        sheet.verify(b"y" * 32, token)
