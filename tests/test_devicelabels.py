"""Operator labels for LAN devices are private, keyed by MAC and reversible."""
from __future__ import annotations

import pytest

from oculi.devicelabels import DeviceLabels, normalize_mac

MAC = "aa:bb:cc:dd:ee:ff"


def test_set_load_remove_and_permissions(tmp_path):
    store = DeviceLabels(tmp_path / "labels.json")
    assert store.load() == {}
    record = store.set(MAC, label="  living room  ", allow=True, actor="admin")
    assert record["label"] == "living room"
    assert record["allow"] is True
    assert store.load()[MAC]["by"] == "admin"
    assert (tmp_path / "labels.json").stat().st_mode & 0o777 == 0o600
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == MAC

    store.set(MAC, allow=False)
    assert store.load()[MAC]["allow"] is False
    assert store.remove(MAC) is True
    assert store.remove(MAC) is False
    assert store.load() == {}


def test_clearing_both_fields_drops_the_record(tmp_path):
    store = DeviceLabels(tmp_path / "labels.json")
    store.set(MAC, label="x", allow=True)
    store.set(MAC, label="", allow=False)
    assert store.load() == {}


def test_invalid_mac_is_rejected(tmp_path):
    store = DeviceLabels(tmp_path / "labels.json")
    with pytest.raises(ValueError):
        store.set("not-a-mac", label="x")
