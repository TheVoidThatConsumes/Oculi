"""Ocelli CLI entry point."""
from __future__ import annotations

import argparse
import sys

from . import __version__


def _cmd_init(args) -> int:
    from . import init
    path = init.init(args.role, args.config_dir, args.out)
    print(f"wrote config to {path}")
    return 0


def _cmd_server(args) -> int:
    from . import server
    server.run(args.config)
    return 0


def _cmd_agent(args) -> int:
    from . import agent
    agent.run(args.config)
    return 0


def _cmd_up(args) -> int:
    """One command: auto-init + start server + agent + print the Web URL.

    Reduces setup to `pip install ocelli && ocelli up`, and avoids the
    empty-server case by starting the agent (and its always-available local
    collectors) together with the server.
    """
    import json
    import subprocess
    import time
    from pathlib import Path
    from . import init as _init

    cfg_dir = Path(args.config_dir) if args.config_dir else _init.default_config_dir()
    cfg_dir.mkdir(parents=True, exist_ok=True)

    server_cfg = Path(args.server_config) if args.server_config else Path.cwd() / "server.json"
    agent_cfg = Path(args.agent_config) if args.agent_config else Path.cwd() / "agent.json"

    if not server_cfg.exists():
        _init.init("server", config_dir=cfg_dir, out=server_cfg)
    if not agent_cfg.exists():
        _init.init("agent", config_dir=cfg_dir, out=agent_cfg)

    scheme = "http" if args.no_tls else "https"

    # make sure the agent ships to the local server
    a = json.loads(agent_cfg.read_text())
    a["server_url"] = f"{scheme}://127.0.0.1:8443"
    if args.no_tls:
        a["tls"] = {}
    agent_cfg.write_text(json.dumps(a, indent=2))

    if args.no_tls:
        s = json.loads(server_cfg.read_text())
        s["tls"] = {}
        server_cfg.write_text(json.dumps(s, indent=2))

    prefix = [sys.executable, "-m", "ocelli.cli"]
    server_proc = subprocess.Popen(prefix + ["server", "--config", str(server_cfg)])
    time.sleep(1.0)
    agent_proc = subprocess.Popen(prefix + ["agent", "--config", str(agent_cfg)])

    print("\nocelli up")
    print(f"  server : {scheme}://127.0.0.1:8443")
    print(f"  Web    : {scheme}://127.0.0.1:8443/   (dual-theme: SIEM + Supply Chain)")
    print(f"  config : {server_cfg}  ,  {agent_cfg}")
    if not args.no_tls:
        print(f"  CA     : {cfg_dir / 'ca.crt'}  (trust for browser, or `ocelli up --no-tls`)")
    print("  Ctrl-C to stop.\n")

    try:
        server_proc.wait()
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        for p in (agent_proc, server_proc):
            try:
                p.terminate()
            except Exception:
                pass
    return 0


def _cmd_geoip(args) -> int:
    from . import geoip
    if args.action == "fetch":
        try:
            out = geoip.fetch(url=(args.url or geoip.DBIP_COUNTRY_URL), out=args.out)
        except Exception as exc:
            print(f"geoip fetch failed: {exc}", file=sys.stderr)
            return 1
        print(f"saved GeoIP MMDB -> {out}")
        print("set enrichment.geoip_db to this path (ocelli init already defaults here).")
        return 0
    print(f"unknown geoip action: {args.action}", file=sys.stderr)
    return 2


def _cmd_user(args) -> int:
    """Manage dashboard users and persistent API tokens."""
    import getpass
    from pathlib import Path

    from .auth import Auth
    from .init import default_config_dir

    users_file = Path(args.users_file) if args.users_file else default_config_dir() / "users.json"
    auth = Auth(users_file)

    if args.action == "add":
        password = args.password or getpass.getpass("Password: ")
        if not password:
            print("a password is required", file=sys.stderr)
            return 2
        auth.add_user(args.username, password, args.role)
        auth.save_users()
        print(f"user {args.username!r} ({args.role}) added to {users_file}")
        return 0

    if args.action == "passwd":
        password = args.password or getpass.getpass("New password: ")
        if not password:
            print("a password is required", file=sys.stderr)
            return 2
        auth.set_password(args.username, password)
        print(f"password updated for {args.username!r}")
        return 0

    if args.action == "token":
        token = auth.issue_token(args.username)
        print(token)
        return 0

    if args.action == "list":
        users = auth.list_users()
        if not users:
            print(f"no users in {users_file}")
            return 0
        for u in users:
            print(f"{u['username']}\t{u['role']}\t{u['tokens']} token(s)")
        return 0

    print(f"unknown user action: {args.action}", file=sys.stderr)
    return 2


def _cmd_report(args) -> int:
    """Import/list stored supply-chain reports (including CycloneDX/SPDX)."""
    import json
    from pathlib import Path

    from . import config as config_mod
    from . import sbom
    from .storage import Storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"cannot load config {args.config}: {exc}", file=sys.stderr)
        return 2

    path = Path(cfg.get("storage", {}).get("path", "/var/lib/ocelli/events.db")).expanduser()
    storage = Storage(path)

    if args.action == "import":
        try:
            report = json.loads(Path(args.file).expanduser().read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read {args.file}: {exc}", file=sys.stderr)
            return 2
        report = sbom.normalize(report)
        rid = storage.save_report(report, args.name)
        print(f"stored report {rid} in {path}")
        return 0

    if args.action == "list":
        rows = storage.list_reports()
        if not rows:
            print("no stored reports")
            return 0
        for r in rows:
            print(f"{r['id']}\t{r['name']}\t{r['findings']} findings\t{r['dependencies']} deps\t{r['created']}")
        return 0

    print(f"unknown report action: {args.action}", file=sys.stderr)
    return 2


def _cmd_doctor(args) -> int:
    from .schema import validate_event, ValidationError
    import json

    print(f"ocelli {__version__}")
    try:
        validate_event(
            {
                "event_type": "alert",
                "timestamp": "2026-11-30T12:00:00Z",
                "source": "suricata",
                "host": "test",
            }
        )
        print("schema: ok")
    except (ValidationError, FileNotFoundError) as exc:
        print(f"schema: FAILED — {exc}")
        return 1
    print("python:", sys.version.split()[0])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ocelli", description="Ocelli SIEM")
    parser.add_argument("--version", action="version", version=f"ocelli {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="scaffold config + TLS certs")
    p_init.add_argument("--role", choices=["server", "agent"], required=True)
    p_init.add_argument("--config-dir", default=None)
    p_init.add_argument("--out", default=None, type=str)
    p_init.set_defaults(func=_cmd_init)

    p_server = sub.add_parser("server", help="run the server role")
    p_server.add_argument("--config", default="server.json")
    p_server.set_defaults(func=_cmd_server)

    p_agent = sub.add_parser("agent", help="run the agent role")
    p_agent.add_argument("--config", default="agent.json")
    p_agent.set_defaults(func=_cmd_agent)

    p_geo = sub.add_parser("geoip", help="GeoIP database tools (explicit fetch)")
    p_geo.add_argument("action", choices=["fetch"])
    p_geo.add_argument("--url", default=None)
    p_geo.add_argument("--out", default=None)
    p_geo.set_defaults(func=_cmd_geoip)

    p_up = sub.add_parser("up", help="one command: auto-init + start server + agent + Web")
    p_up.add_argument("--config-dir", default=None)
    p_up.add_argument("--server-config", default=None)
    p_up.add_argument("--agent-config", default=None)
    p_up.add_argument("--no-tls", action="store_true", help="plain HTTP localhost (no CA trust needed)")
    p_up.set_defaults(func=_cmd_up)

    p_user = sub.add_parser("user", help="manage users and API tokens")
    usub = p_user.add_subparsers(dest="action", required=True)
    for action, help_text in (("add", "create a user"), ("passwd", "change a password"),
                              ("token", "issue a persistent API token"), ("list", "list users")):
        p = usub.add_parser(action, help=help_text)
        p.add_argument("--users-file", default=None)
        if action != "list":
            p.add_argument("--username", required=True)
        if action == "add":
            p.add_argument("--password", default=None)
            p.add_argument("--role", choices=["admin", "analyst", "viewer", "agent"],
                           default="viewer")
        if action == "passwd":
            p.add_argument("--password", default=None)
        p.set_defaults(func=_cmd_user)

    p_report = sub.add_parser("report", help="import/list supply-chain reports")
    rsub = p_report.add_subparsers(dest="action", required=True)
    p_imp = rsub.add_parser("import", help="import a report/SBOM JSON file")
    p_imp.add_argument("--file", required=True)
    p_imp.add_argument("--name", default=None)
    p_imp.add_argument("--config", default="server.json")
    p_imp.set_defaults(func=_cmd_report)
    p_lst = rsub.add_parser("list", help="list stored reports")
    p_lst.add_argument("--config", default="server.json")
    p_lst.set_defaults(func=_cmd_report)

    p_doctor = sub.add_parser("doctor", help="check schema + runtime health")
    p_doctor.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
