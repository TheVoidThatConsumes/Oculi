"""Untrusted text at the JSON/JSONB storage boundary."""
from __future__ import annotations

import json

from ocelli import sanitize
from ocelli.storage import Storage


def test_clean_text_replaces_nul_surrogate_and_control_bytes():
    text = "GET\x05\x04\x00\x7f\ud800"
    cleaned = sanitize.clean_text(text)
    assert "\x00" not in cleaned
    assert "\x05" not in cleaned
    assert "\x7f" not in cleaned
    assert "\uFFFD" in cleaned
    cleaned.encode("utf-8")


def test_sanitize_nested_event_and_keys():
    value = {"a\x00": ["ok", {"http_method": "POST\x00"}]}
    cleaned = sanitize.sanitize_event(value)
    assert "\x00" not in json.dumps(cleaned)
    assert cleaned["a\uFFFD"][1]["http_method"] == "POST\uFFFD"


def test_sqlite_storage_accepts_binary_http_method(tmp_path):
    storage = Storage(tmp_path / "events.db")
    try:
        event = {
            "id": "binary-1", "event_type": "http",
            "timestamp": "2026-12-06T00:00:00Z", "source": "test",
            "host": "h", "data": {"http": {"method": "\x05\x04\x00",
                                           "url": "/"}},
        }
        assert storage.insert(event) == 1
        rows = storage.query(limit=1)
        assert len(rows) == 1
        assert rows[0]["data"]["http"]["method"] == "\uFFFD\uFFFD\uFFFD"
        assert "\x00" not in json.dumps(rows[0])
    finally:
        storage.close()


def test_redact_secrets_is_conservative():
    cases = {
        "login password=hunter2 user=bob": "login password=[REDACTED] user=bob",
        "Authorization: Bearer abc.def-123": "Authorization Bearer [REDACTED]",
        "GET /x?token=abc123&ok=1": "GET /x?token=[REDACTED]&ok=1",
        "proxy=http://user:pass@example.test/": "proxy=http://[REDACTED]@example.test/",
        "message with no secret": "message with no secret",
    }
    for raw, want in cases.items():
        assert sanitize.redact_secrets(raw) == want
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"
    assert sanitize.redact_secrets(pem) == "[REDACTED PRIVATE KEY]"


def test_sanitize_event_redacts_nested_credentials():
    cleaned = sanitize.sanitize_event(
        {"data": {"message": "token=abc", "http": {"url": "https://u:p@h/x"}}})
    assert cleaned["data"]["message"] == "token=[REDACTED]"
    assert cleaned["data"]["http"]["url"] == "https://[REDACTED]@h/x"
