"""Unit tests for the one-time enrollment codes."""
from __future__ import annotations

import pytest

from oculi import enroll

PROFILE = "a" * 32


def test_code_is_short_unambiguous_and_stored_hashed(tmp_path):
    store = enroll.EnrollStore(tmp_path / "codes.json")
    code, expires = store.mint(PROFILE, "tablet", now=1000)
    assert len(enroll.normalize(code)) == enroll.CODE_LEN
    assert not set(enroll.normalize(code)) & set("0O1I")
    assert expires == 1600
    raw = (tmp_path / "codes.json").read_text()
    assert code not in raw
    assert enroll.code_hash(code) in raw
    assert (tmp_path / "codes.json").stat().st_mode & 0o777 == 0o600


def test_lookup_accepts_formatting_variants(tmp_path):
    store = enroll.EnrollStore(tmp_path / "codes.json")
    code, _ = store.mint(PROFILE, "tablet", now=1000)
    pretty = (code[:4] + "-" + code[4:]).lower()
    assert store.lookup(pretty, now=1000)["n"] == "tablet"


def test_lookup_rejects_expired_used_and_other_address(tmp_path):
    store = enroll.EnrollStore(tmp_path / "codes.json")
    code, _ = store.mint(PROFILE, "tablet", ttl=60, ip="REDACTED",
                         now=1000)
    with pytest.raises(enroll.EnrollError) as other:
        store.lookup(code, ip="192.168.1.99", now=1000)
    assert other.value.reason == "address"
    with pytest.raises(enroll.EnrollError) as expired:
        store.lookup(code, now=1061)
    assert expired.value.reason == "expired"

    second, _ = store.mint(PROFILE, "tablet", now=1000)
    assert store.consume(second) is True
    assert store.consume(second) is False
    with pytest.raises(enroll.EnrollError) as used:
        store.lookup(second, now=1000)
    assert used.value.reason == "used"
