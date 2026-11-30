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

    p_doctor = sub.add_parser("doctor", help="check schema + runtime health")
    p_doctor.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
