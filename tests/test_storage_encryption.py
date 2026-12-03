"""Case-attachment encryption integration tests."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from ocelli.envelope import (
    EnvelopeCipher, EnvelopeError, FileKeyStore, LocalKeyProvider)
from ocelli.storage import Storage


def _envelope(tmp_path: Path) -> EnvelopeCipher:
    return EnvelopeCipher(
        LocalKeyProvider(tmp_path / "kek.bin"),
        FileKeyStore(tmp_path / "keys.json"),
    )


def test_attachment_is_encrypted_at_rest_and_roundtrips(tmp_path: Path):
    db = tmp_path / "events.db"
    cipher = _envelope(tmp_path)
    s = Storage(db, envelope=cipher)
    s.set_case_state("case-1", status="open", tenant="tenant-a")
    secret = b"private evidence: password=hunter2"
    rec = s.add_case_attachment("case-1", "alice", "notes.txt", secret,
                                note="evidence")
    assert rec["sha256"]
    got = s.get_case_attachment("case-1", rec["id"])
    assert got["data"] == secret
    s.close()

    raw = sqlite3.connect(db)
    try:
        blob = raw.execute(
            "SELECT data FROM case_attachments WHERE id=?", (rec["id"],)
        ).fetchone()[0]
    finally:
        raw.close()
    assert blob.startswith(b"OCL1")
    assert b"hunter2" not in blob


def test_legacy_plaintext_attachment_still_reads(tmp_path: Path):
    db = tmp_path / "events.db"
    s = Storage(db)
    s.set_case_state("case-2", status="open", tenant="tenant-a")
    rec = s.add_case_attachment("case-2", "alice", "old.txt", b"plain")
    s.close()

    # Reopen with encryption enabled; the old row has no envelope magic.
    s2 = Storage(db, envelope=_envelope(tmp_path))
    got = s2.get_case_attachment("case-2", rec["id"])
    assert got["data"] == b"plain"
    s2.close()


def test_wrong_tenant_cannot_read_attachment(tmp_path: Path):
    db = tmp_path / "events.db"
    cipher = _envelope(tmp_path)
    s = Storage(db, envelope=cipher)
    s.set_case_state("case-3", status="open", tenant="tenant-a")
    rec = s.add_case_attachment("case-3", "alice", "a.txt", b"secret")
    # Move the case to another tenant without re-encrypting the attachment.
    s.set_case_state("case-3", tenant="tenant-b")
    # The stored key belongs to tenant-a; decrypting as tenant-b must fail.
    with pytest.raises(EnvelopeError):
        s.get_case_attachment("case-3", rec["id"])
    s.close()
