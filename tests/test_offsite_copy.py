"""Off-site S3 copy helper and its success marker."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "enterprise" / "free" / "backup" / "ocelli-offsite-copy.py"


def _load():
    spec = importlib.util.spec_from_file_location("ocelli_offsite_copy", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _fake_restic(tmp_path: Path, copy_rc: int = 0) -> tuple[Path, Path, Path]:
    log = tmp_path / "restic.log"
    envlog = tmp_path / "restic-env.log"
    path = tmp_path / "restic"
    path.write_text(f"""#!/bin/sh
echo "$@" >> "{log}"
echo "$AWS_ACCESS_KEY_ID|$AWS_SECRET_ACCESS_KEY|$RESTIC_REPOSITORY" >> "{envlog}"
[ "$1" = "--no-cache" ] && shift
case "$1" in
  cat) exit 10 ;;
  init) exit 0 ;;
  copy) exit {copy_rc} ;;
esac
exit 0
""")
    path.chmod(0o755)
    return path, log, envlog


def _state(tmp_path: Path, kind: str = "s3", secret: bool = True):
    state = tmp_path / "state"
    control = state / "control"
    control.mkdir(parents=True)
    (control / "protection.json").write_text(json.dumps({
        "target": {
            "kind": kind,
            "endpoint": "s3.example.invalid",
            "bucket": "ocelli-backups",
            "prefix": "siem/",
            "access_key_id": "AKIATEST",
        },
        "offsite": {"intended": kind in ("smb", "s3"),
                     "kind": kind if kind in ("smb", "s3") else "none"},
    }))
    if secret:
        (control / "protection-credentials.json").write_text(json.dumps({
            "version": 1, "s3": {"secret_key": "write-only-secret"},
        }))
    return state


def _args(tmp_path: Path, state: Path, restic: Path, marker: Path):
    password = tmp_path / "password"
    password.write_text("repo-password")
    return [
        "--state-dir", str(state), "--restic", str(restic),
        "--local-repo", str(tmp_path / "repo"),
        "--password-file", str(password), "--marker", str(marker),
    ]


def test_s3_copy_initialises_copies_and_marks(tmp_path: Path):
    module = _load()
    state = _state(tmp_path)
    restic, log, envlog = _fake_restic(tmp_path)
    marker = tmp_path / "offsite-ok.json"
    rc = module.main(_args(tmp_path, state, restic, marker))
    assert rc == 0
    assert marker.exists()
    data = json.loads(marker.read_text())
    assert data["ok"] is True and data["target"]["bucket"] == "ocelli-backups"
    calls = log.read_text()
    assert "cat config" in calls
    assert "init" in calls
    assert "copy --from-repo" in calls
    env = envlog.read_text()
    assert "AKIATEST|write-only-secret|s3:https://s3.example.invalid/ocelli-backups/siem" in env


def test_copy_failure_does_not_mark_offsite(tmp_path: Path):
    module = _load()
    state = _state(tmp_path)
    restic, _, _ = _fake_restic(tmp_path, copy_rc=1)
    marker = tmp_path / "offsite-ok.json"
    marker.write_text('{"ok": true}')
    rc = module.main(_args(tmp_path, state, restic, marker))
    assert rc == 1
    assert not marker.exists()


def test_local_target_skips_copy(tmp_path: Path):
    module = _load()
    state = _state(tmp_path, kind="local", secret=False)
    restic, log, _ = _fake_restic(tmp_path)
    marker = tmp_path / "offsite-ok.json"
    marker.write_text('{"ok": true}')
    rc = module.main(_args(tmp_path, state, restic, marker))
    assert rc == 0
    assert not marker.exists()
    assert not log.exists()


def test_missing_secret_is_explicit_and_amber(tmp_path: Path):
    module = _load()
    state = _state(tmp_path, secret=False)
    restic, log, _ = _fake_restic(tmp_path)
    marker = tmp_path / "offsite-ok.json"
    rc = module.main(_args(tmp_path, state, restic, marker))
    assert rc == 2
    assert not marker.exists()
    assert not log.exists()


def test_smb_is_explicitly_unsupported(tmp_path: Path):
    module = _load()
    state = _state(tmp_path, kind="smb")
    restic, log, _ = _fake_restic(tmp_path)
    marker = tmp_path / "offsite-ok.json"
    rc = module.main(_args(tmp_path, state, restic, marker))
    assert rc == 2
    assert not marker.exists()
    assert not log.exists()
