"""Keep the first-run CLI small and verify every command parser opens."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ["up", "install", "doctor", "help", "status", "backup", "restore"]
ADVANCED = [
    "init", "server", "agent", "geoip", "user", "report",
    "rules", "tls", "maintenance", "rollup", "keys", "partitions",
    "migrate", "export", "archive", "replica",
]


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "oculi.cli", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=20,
    )


def test_public_help_is_small_and_advanced_commands_still_parse():
    top = _run("--help")
    assert top.returncode == 0
    assert "==SUPPRESS==" not in top.stdout
    for name in PUBLIC:
        assert name in top.stdout
    for name in ADVANCED:
        assert f"    {name} " not in top.stdout
        result = _run(name, "--help")
        assert result.returncode == 0, (name, result.stderr)
        assert "usage:" in result.stdout


def test_status_is_a_verdict_not_a_wall():
    full = _run("doctor")
    short = _run("status")
    assert short.returncode == full.returncode
    assert "status:" in short.stdout
    # Detail stays in doctor; status shows only what needs attention.
    assert "schema:" not in short.stdout
    verbose = _run("status", "--verbose")
    assert "schema:" in verbose.stdout


def test_up_does_not_start_a_second_server(tmp_path, monkeypatch, capsys):
    from oculi import cli
    monkeypatch.setattr(cli, "_health_ok", lambda url, timeout=2.0: True)
    code = cli.main(["up", "--config-dir", str(tmp_path),
                     "--no-browser-trust"])
    assert code == 0
    assert "already running" in capsys.readouterr().out


def test_status_json_is_machine_readable():
    res = _run("status", "--json")
    assert res.returncode in (0, 1)
    payload = json.loads(res.stdout)
    assert payload["schema_version"] == 1
    assert payload["verdict"] in ("ok", "warn", "fail")
    assert isinstance(payload["checks"], list)


def test_status_quiet_prints_nothing():
    res = _run("status", "--quiet")
    assert res.stdout.strip() == ""


def test_bare_invocation_is_help_not_an_error():
    res = _run()
    assert res.returncode == 0
    assert "usage:" in res.stdout


def test_help_all_lists_hidden_commands():
    res = _run("help")
    assert res.returncode == 0
    # The epilog names it, but it is not in the command list.
    assert "    replica " not in res.stdout
    res = _run("help", "--all")
    assert res.returncode == 0
    for name in ("replica", "migrate", "content"):
        assert name in res.stdout, name


def test_strict_is_opt_in():
    assert "--strict" in _run("status", "--help").stdout
    res = _run("status", "--json", "--strict")
    assert res.returncode in (0, 1)
    payload = json.loads(res.stdout)
    assert payload["exit_code"] == res.returncode


def test_demo_is_isolated_and_idempotent(tmp_path):
    demo = tmp_path / "demo"
    first = _run("demo", "--dir", str(demo), "--no-start")
    assert first.returncode == 0, first.stderr
    assert (demo / "server.json").exists()
    cfg = json.loads((demo / "server.json").read_text())
    # init keys storage to $HOME; the demo must stay inside its own directory.
    assert str((cfg.get("storage") or {}).get("path")).startswith(str(demo))
    # A second run re-inserts nothing: the sample ids are stable.
    second = _run("demo", "--dir", str(demo), "--no-start")
    assert second.returncode == 0
    assert "0 sample event(s)" in second.stdout
    cleared = _run("demo", "--dir", str(demo), "--clear")
    assert cleared.returncode == 0
    assert not demo.exists()


def test_upgrade_dry_run(tmp_path):
    demo = tmp_path / "demo"
    assert _run("demo", "--dir", str(demo), "--no-start").returncode == 0
    res = _run("upgrade", "--config", str(demo / "server.json"), "--dry-run")
    assert res.returncode == 0, res.stderr
    assert "dry run only" in res.stdout
    missing = _run("upgrade", "--config", str(tmp_path / "nope.json"), "--dry-run")
    assert missing.returncode == 1
