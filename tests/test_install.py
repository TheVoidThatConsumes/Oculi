"""The user-unit installer is repeatable and never touches data."""
from __future__ import annotations

from pathlib import Path

import pytest

from oculi.install import AGENT_UNIT, SERVER_UNIT, install, render, uninstall


def _configs(tmp_path: Path) -> tuple[Path, Path]:
    server = tmp_path / "server.json"
    server.write_text("{}")
    agent = tmp_path / "agent.json"
    agent.write_text("{}")
    return server, agent


def test_install_is_idempotent_and_uninstalls(tmp_path: Path):
    server, agent = _configs(tmp_path)
    calls: list[list[str]] = []
    runner = lambda args: calls.append(args) or (0, "")  # noqa: E731
    units = tmp_path / "units"

    first = install(str(server), str(agent), unit_dir=units,
                    python="/venv/bin/python", runner=runner)
    assert set(first["units"]) == {SERVER_UNIT, AGENT_UNIT}
    assert set(first["changed"]) == {SERVER_UNIT, AGENT_UNIT}
    text = (units / SERVER_UNIT).read_text()
    assert "/venv/bin/python -m oculi.cli server" in text
    assert str(server.resolve()) in text
    assert ["systemctl", "--user", "daemon-reload"] in calls
    assert ["systemctl", "--user", "enable", SERVER_UNIT] in calls

    calls.clear()
    second = install(str(server), str(agent), unit_dir=units,
                     python="/venv/bin/python", runner=runner)
    assert second["changed"] == []
    assert ["systemctl", "--user", "daemon-reload"] not in calls

    report = uninstall(unit_dir=units, runner=runner)
    assert set(report["removed"]) == {SERVER_UNIT, AGENT_UNIT}
    assert not any(units.iterdir())


def test_install_dry_run_writes_nothing(tmp_path: Path):
    server, _ = _configs(tmp_path)
    report = install(str(server), unit_dir=tmp_path / "units", dry_run=True)
    assert report["dry_run"] is True
    assert not (tmp_path / "units").exists()


def test_install_requires_an_existing_config(tmp_path: Path):
    with pytest.raises(ValueError):
        install(str(tmp_path / "missing.json"), dry_run=True)


def test_render_leaves_no_placeholder(tmp_path: Path):
    text = render(SERVER_UNIT, {
        "PYTHON": "/venv/bin/python", "CONFIG": "/x/server.json",
        "CONFIG_DIR": "/x"})
    assert "@" not in text
    assert "ExecStart=/venv/bin/python -m oculi.cli server --config /x/server.json" in text


def test_install_refuses_to_clobber_an_unmanaged_unit(tmp_path: Path):
    server, _ = _configs(tmp_path)
    units = tmp_path / "units"
    units.mkdir()
    (units / SERVER_UNIT).write_text("[Service]\nExecStart=/custom\n")
    with pytest.raises(ValueError, match="unmanaged"):
        install(str(server), unit_dir=units, python="/venv/bin/python")
    assert "ExecStart=/custom" in (units / SERVER_UNIT).read_text()
    report = install(str(server), unit_dir=units, python="/venv/bin/python",
                     force=True, runner=lambda args: (0, ""))
    assert SERVER_UNIT in report["changed"]


def test_uninstall_leaves_unmanaged_units_alone(tmp_path: Path):
    units = tmp_path / "units"
    units.mkdir()
    hand = units / SERVER_UNIT
    hand.write_text("[Unit]\nDescription=hand written\n")
    calls: list[list[str]] = []
    report = uninstall(unit_dir=units,
                       runner=lambda args: calls.append(args) or (0, ""))
    assert report["removed"] == []
    assert hand.exists(), "uninstall removed a unit it did not write"
    assert not any("disable" in call for call in calls)
