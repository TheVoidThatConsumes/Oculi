"""Write-only SMB/S3 protection credentials."""
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from ocelli import protectionsecrets


def _path(tmp_path: Path) -> Path:
    return tmp_path / "state" / "control" / "protection-credentials.json"


def test_round_trip_and_no_read_back(tmp_path: Path):
    path = _path(tmp_path)
    result = protectionsecrets.save("s3", {"secret_key": "top-secret"},
                                    path)
    assert result == {"secret_key": True}
    assert protectionsecrets.status("s3", path) == {"secret_key": True}
    assert protectionsecrets.status("smb", path) == {"password": False}
    assert protectionsecrets.get("s3", path) == {"secret_key": "top-secret"}
    assert "top-secret" not in json.dumps(protectionsecrets.status(path=path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_smb_and_s3_do_not_erase_each_other(tmp_path: Path):
    path = _path(tmp_path)
    protectionsecrets.save("s3", {"secret_key": "s3-secret"}, path)
    protectionsecrets.save("smb", {"password": "smb-secret"}, path)
    assert protectionsecrets.get("s3", path)["secret_key"] == "s3-secret"
    assert protectionsecrets.get("smb", path)["password"] == "smb-secret"


@pytest.mark.parametrize("kind,credentials", [
    ("local", {"password": "x"}),
    ("s3", {"password": "x"}),
    ("s3", {"secret_key": "x", "access_key": "y"}),
    ("s3", {}),
    ("smb", {"password": ""}),
    ("smb", {"password": "line\nbreak"}),
])
def test_invalid_credentials_are_rejected(tmp_path: Path, kind, credentials):
    path = _path(tmp_path)
    with pytest.raises(ValueError):
        protectionsecrets.save(kind, credentials, path)
    assert not path.exists()


def test_clear_removes_all_credentials(tmp_path: Path):
    path = _path(tmp_path)
    protectionsecrets.save("s3", {"secret_key": "x"}, path)
    assert protectionsecrets.clear(path) is True
    assert protectionsecrets.status("s3", path) == {"secret_key": False}
    assert protectionsecrets.clear(path) is False
