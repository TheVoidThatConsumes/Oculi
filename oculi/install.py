"""Install the Oculi user units from the templates shipped in the package.

Idempotent and user-scoped: it writes rendered unit files, reloads systemd and
optionally enables or starts them. It never writes config, TLS material or
data, and uninstalling removes only the units it manages.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TEMPLATES = Path(__file__).parent / "templates" / "units"
SERVER_UNIT = "oculi-server.service"
AGENT_UNIT = "oculi-agent.service"
MARKER = "# Managed by oculi install"


def default_unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "systemd" / "user"


def render(template: str, values: dict[str, str]) -> str:
    text = (TEMPLATES / template).read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace(f"@{key}@", value)
    if "@" in text:
        leftover = text[text.index("@"):].split("@", 2)[1]
        if leftover:
            raise ValueError(f"unrendered template value: @{leftover}@")
    return text


def _run(runner, args: list[str]) -> tuple[int, str]:
    result = runner(args)
    if isinstance(result, tuple):
        return int(result[0]), str(result[1])
    return int(getattr(result, "returncode", 0)), ""


def install(config: str, agent_config: str | None = None, *,
           unit_dir: str | Path | None = None,
           python: str | None = None, enable: bool = True,
           start: bool = False, dry_run: bool = False, force: bool = False,
           runner=None) -> dict:
    """Render and install the units. Returns a summary for the CLI."""
    config_path = Path(config).expanduser().resolve()
    if not config_path.is_file():
        raise ValueError(f"config not found: {config_path}")
    agent_path = None
    if agent_config:
        agent_path = Path(agent_config).expanduser().resolve()
        if not agent_path.is_file():
            raise ValueError(f"agent config not found: {agent_path}")
    target = Path(unit_dir) if unit_dir else default_unit_dir()
    executable = python or sys.executable

    plan: list[tuple[str, str]] = [
        (SERVER_UNIT, render(SERVER_UNIT, {
            "PYTHON": executable, "CONFIG": str(config_path),
            "CONFIG_DIR": str(config_path.parent),
        })),
    ]
    if agent_path:
        plan.append((AGENT_UNIT, render(AGENT_UNIT, {
            "PYTHON": executable, "AGENT_CONFIG": str(agent_path),
            "CONFIG_DIR": str(config_path.parent),
        })))

    # Never replace a unit this installer did not write: the live units may
    # carry credentials or local policy.
    conflicts = [
        name for name, _ in plan
        if (target / name).is_file()
        and MARKER not in (target / name).read_text(encoding="utf-8")
    ]
    if conflicts and not force:
        raise ValueError(
            "refusing to replace unmanaged unit(s): " + ", ".join(conflicts)
            + " (re-run with --force)")

    written, changed = [], []
    for name, content in plan:
        path = target / name
        if path.is_file() and path.read_text(encoding="utf-8") == content:
            written.append(name)
            continue
        changed.append(name)
        if not dry_run:
            target.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, path)
        written.append(name)

    executed: list[str] = []
    if not dry_run and changed:
        executed.append("daemon-reload")
    if enable and not dry_run:
        for name, _ in plan:
            executed.append(f"enable {name}")
    if start and not dry_run:
        for name, _ in plan:
            executed.append(f"start {name}")

    if runner is not None or not dry_run:
        calls = [["systemctl", "--user", "daemon-reload"]] if "daemon-reload" in executed else []
        if enable:
            calls += [["systemctl", "--user", "enable", name] for name, _ in plan]
        if start:
            calls += [["systemctl", "--user", "start", name] for name, _ in plan]
        run = runner or (lambda args: subprocess.run(args, capture_output=True))
        for args in calls:
            code, output = _run(run, args)
            if code != 0:
                raise ValueError(
                    f"{' '.join(args)} failed ({code}): {output.strip()[:200]}")
    return {"unit_dir": str(target), "units": written,
            "changed": changed, "actions": executed, "dry_run": dry_run}


def uninstall(unit_dir: str | Path | None = None, *,
              runner=None, dry_run: bool = False) -> dict:
    """Disable and remove the units this installer manages. No data is touched."""
    target = Path(unit_dir) if unit_dir else default_unit_dir()
    def managed(name: str) -> bool:
        try:
            return MARKER in (target / name).read_text(encoding="utf-8")
        except OSError:
            return False
    # Only remove units this installer wrote, the same rule install uses.
    names = [n for n in (SERVER_UNIT, AGENT_UNIT) if managed(n)]
    run = runner or (lambda args: subprocess.run(args, capture_output=True))
    if not dry_run:
        for name in names:
            _run(run, ["systemctl", "--user", "disable", "--now", name])
        for name in names:
            (target / name).unlink(missing_ok=True)
        _run(run, ["systemctl", "--user", "daemon-reload"])
    return {"unit_dir": str(target), "removed": names, "dry_run": dry_run}
