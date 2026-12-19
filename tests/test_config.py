"""Config schema versioning: migrations are explicit, idempotent and safe."""
from __future__ import annotations

import pytest

from oculi import config


def test_migrate_rewrites_legacy_paths_and_is_idempotent():
    old = {
        "storage": {"path": "/home/x/.local/state/ocelli/events.db"},
        "tls": {"key": "/home/x/.config/ocelli/server.key"},
        "web": {"enabled": True},
    }
    migrated, applied = config.migrate(old)
    assert migrated["schema_version"] == config.SCHEMA_VERSION
    assert migrated["storage"]["path"] == "/home/x/.local/state/oculi/events.db"
    assert migrated["tls"]["key"] == "/home/x/.config/oculi/server.key"
    assert migrated["web"] == {"enabled": True}
    assert applied and "1 -> 2" in applied[0]
    # The input is untouched and a second run is a no-op.
    assert old["storage"]["path"].endswith("ocelli/events.db")
    again, applied2 = config.migrate(migrated)
    assert applied2 == []
    assert again == migrated


def test_migrate_refuses_a_newer_schema():
    with pytest.raises(ValueError, match="newer"):
        config.migrate({"schema_version": config.SCHEMA_VERSION + 1})


def test_version_defaults_to_one():
    assert config.version_of({}) == 1
    assert config.version_of({"schema_version": "2"}) == 2
    assert config.version_of({"schema_version": "nope"}) == 1
