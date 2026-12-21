"""Oculi CLI entry point."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__


def _config_path(name: str = "server.json") -> str:
    """Find the active config without forcing operators to pass --config."""
    env_name = "OCULI_CONFIG" if name == "server.json" else "OCULI_AGENT_CONFIG"
    env = os.environ.get(env_name)
    if env:
        return env
    from .init import default_config_dir
    configured = default_config_dir() / name
    if configured.exists():
        return str(configured)
    local = Path.cwd() / name
    if local.exists():
        return str(local)
    return str(configured)


def _users_path(args) -> Path:
    """Resolve the users file from --users-file, auth.users_file, or default."""
    explicit = getattr(args, "users_file", None)
    if explicit:
        return Path(explicit).expanduser()
    cfg_path = Path(getattr(args, "config", None) or _config_path())
    if cfg_path.exists():
        try:
            from . import config as config_mod
            cfg = config_mod.load(cfg_path)
            configured = (cfg.get("auth") or {}).get("users_file")
            if configured:
                return Path(str(configured)).expanduser()
        except (OSError, ValueError):
            pass
    from .init import default_config_dir
    return default_config_dir() / "users.json"



def _listen_url(value: str | None, default_port: int = 6969,
                scheme: str = "https") -> str:
    text = str(value or "").strip()
    host, port = "127.0.0.1", default_port
    if text:
        if text.startswith("["):
            end = text.find("]")
            host = text[1:end] if end > 0 else "127.0.0.1"
            rest = text[end + 1:] if end > 0 else ""
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
        elif ":" in text:
            host, _, port_text = text.rpartition(":")
            host = host or "127.0.0.1"
            if port_text.isdigit():
                port = int(port_text)
        elif text.isdigit():
            port = int(text)
        else:
            host = text
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def _wait_for_health(url: str, proc, timeout: float = 20.0) -> bool:
    import ssl
    import time
    import urllib.request
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    deadline = time.monotonic() + timeout
    target = url.rstrip("/") + "/health"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(
                    target, context=context, timeout=2) as response:
                if response.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def _health_ok(url: str, timeout: float = 2.0) -> bool:
    """True when something already answers /health at url."""
    import ssl
    import urllib.request
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(
                url.rstrip("/") + "/health", context=context,
                timeout=timeout) as response:
            return response.status == 200
    except Exception:
        return False


def _ensure_agent_access(users_file: Path, agent_cfg: dict) -> None:
    """Create the local agent account and write a valid token into its config."""
    import secrets
    from .auth import Auth
    auth = Auth(users_file)
    if auth.startup_error:
        raise RuntimeError(f"cannot prepare users file: {auth.startup_error}")
    rows = {u["username"]: u for u in auth.list_users()}
    existing = rows.get("agent")
    if existing is None:
        auth.add_user("agent", secrets.token_urlsafe(24), role="agent")
        auth.save_users()
    elif existing.get("disabled"):
        raise RuntimeError(
            "the 'agent' account is disabled; enable it with "
            "`oculi user enable --username agent`")
    elif existing.get("role") != "agent":
        raise RuntimeError("the 'agent' account exists with a non-agent role")
    token = str(agent_cfg.get("auth_token") or "")
    session = auth.session(token) if token else None
    if not session or session.get("role") != "agent":
        token = auth.issue_token("agent")
        agent_cfg["auth_token"] = token


def _cmd_init(args) -> int:
    from . import init
    try:
        path = init.init(
            args.role, args.config_dir, args.out,
            shared=args.shared, system_trust=args.system_trust,
            deploy_trust=not args.no_browser_trust,
        )
    except RuntimeError as exc:
        print(f"init: {exc}", file=sys.stderr)
        return 1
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


def _seed_demo_events(storage) -> int:
    """Insert a deterministic day of sample telemetry. Idempotent by id."""
    import hashlib
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    internal = [f"192.168.1.{n}" for n in (10, 20, 21, 22, 40)]
    public = ["8.8.8.8", "1.1.1.1", "45.83.223.196", "104.18.10.66",
              "151.101.1.91", "162.159.200.1", "203.0.113.44"]
    signatures = [
        ("ET SCAN Potential SSH Scan", 2, "Attempted Information Leak"),
        ("ET POLICY External DNS Lookup", 3, "Potentially Bad Traffic"),
        ("SURICATA TLS invalid handshake", 3, "Protocol Command Decode"),
        ("WYRM probe on honeypot", 2, "Honeypot contact"),
        ("ET MALWARE Possible C2 beacon", 1, "A Network Trojan was Detected"),
    ]
    events = []
    for i in range(240):
        digest = hashlib.sha256(f"demo-{i}".encode()).hexdigest()
        h = int(digest[:8], 16)
        ts = (now - timedelta(minutes=(239 - i) * 6)).strftime("%Y-%m-%dT%H:%M:%SZ")
        kind = ["dns", "tls", "http", "ssh", "flow", "alert", "alert",
                "journald"][h % 8]
        src, dst = internal[h % len(internal)], public[(h // 7) % len(public)]
        common = {"id": f"demo-{i}", "event_type": kind, "timestamp": ts,
                  "source": "wyrm-ids" if kind == "alert" else "demo-agent",
                  "host": "demo-sensor", "tenant": "default",
                  "sensor_id": "demo-sensor"}
        data = {"src_ip": src, "dest_ip": dst,
                "src_port": 30000 + h % 20000,
                "dest_port": {"dns": 53, "tls": 443, "http": 80, "ssh": 22,
                              "flow": 123, "journald": 514}.get(kind, 443)}
        if kind == "dns":
            data["dns"] = {"query": ["example.com", "cdn.example.net",
                                     "updates.example.org"][h % 3],
                           "rcode": "NOERROR" if h % 5 else "NXDOMAIN"}
        elif kind == "tls":
            data["tls"] = {"sni": ["example.com", "api.example.net"][h % 2],
                           "version": "TLS 1.3"}
        elif kind == "http":
            data["http"] = {"hostname": "example.com",
                            "method": ["GET", "POST"][h % 2],
                            "status": [200, 304, 404][h % 3]}
        elif kind == "alert":
            sig, sev, cat = signatures[h % len(signatures)]
            data["alert"] = {"signature": sig, "severity": sev,
                             "severity_label": {1: "CRITICAL", 2: "HIGH",
                                                3: "MEDIUM", 4: "LOW"}[sev],
                             "category": cat}
        elif kind == "journald":
            data["message"] = ["session opened for user harbinger",
                               "sudo: command not allowed",
                               "systemd: unit restarted"][h % 3]
        events.append({**common, "data": data})
    return sum(1 for rowid in storage.insert_many(events) if rowid)


def _cmd_upgrade(args) -> int:
    """Back up, migrate the config, and optionally restart the units."""
    import subprocess
    from pathlib import Path

    cfg = Path(args.config).expanduser()
    if not cfg.exists():
        print(f"upgrade: no config at {cfg}; run 'oculi up' first", file=sys.stderr)
        return 1
    prefix = [sys.executable, "-m", "oculi.cli"]
    steps = [["backup", "--config", str(cfg)],
             ["config", "migrate", "--config", str(cfg), "--dry-run"]]
    if not args.dry_run:
        steps.append(["config", "migrate", "--config", str(cfg)])
    for step in steps:
        print("==> oculi " + " ".join(step))
        code = subprocess.call(prefix + step)
        if code != 0:
            print(f"upgrade: stopped at 'oculi {step[0]}'", file=sys.stderr)
            return code
    if args.restart and not args.dry_run:
        print("==> systemctl --user restart oculi-server oculi-agent")
        code = subprocess.call(["systemctl", "--user", "restart",
                                "oculi-server", "oculi-agent"])
        if code != 0:
            print("upgrade: restart failed", file=sys.stderr)
            return code
    elif not args.restart:
        print("upgrade: restart when ready: systemctl --user restart "
              "oculi-server oculi-agent")
    print("upgrade: dry run only" if args.dry_run else "upgrade: done")
    return 0


def _cmd_demo(args) -> int:
    """Run a throwaway instance with sample data; never the real database."""
    import shutil
    import subprocess
    from pathlib import Path

    from . import config as config_mod
    from . import init as _init
    from .pgstorage import open_storage

    demo_dir = (Path(args.dir).expanduser() if args.dir else
                Path(os.environ.get("XDG_DATA_HOME")
                     or Path.home() / ".local/share") / "oculi-demo")
    if args.clear:
        shutil.rmtree(demo_dir, ignore_errors=True)
        print(f"demo data removed: {demo_dir}")
        return 0
    demo_dir.mkdir(parents=True, exist_ok=True)
    # Everything the demo writes stays under demo_dir.
    os.environ["XDG_STATE_HOME"] = str(demo_dir / "state")
    cfg_path = demo_dir / "server.json"
    try:
        if not cfg_path.exists():
            _init.init("server", config_dir=demo_dir, out=cfg_path,
                       deploy_trust=False)
        cfg = config_mod.load(cfg_path)
        cfg["http_listen"] = f"127.0.0.1:{int(args.port)}"
        cfg["listen"] = f"127.0.0.1:{int(args.port) + 1}"
        # init keys storage to $HOME; the demo must stay inside its own dir.
        storage_cfg = cfg.setdefault("storage", {})
        if str(storage_cfg.get("backend") or "sqlite").lower() != "postgres":
            storage_cfg["path"] = str(demo_dir / "events.db")
        config_mod.dump(cfg_path, cfg)
        storage = open_storage(cfg)
        try:
            seeded = _seed_demo_events(storage)
        finally:
            storage.close()
    except Exception as exc:  # noqa: BLE001 - report, don't traceback
        print(f"demo: {exc}", file=sys.stderr)
        return 1
    print(f"demo: {seeded} sample event(s) in {demo_dir}")
    print(f"demo: open https://localhost:{int(args.port)}  (Ctrl-C to stop)")
    if args.no_start:
        return 0
    try:
        return subprocess.call(
            [sys.executable, "-m", "oculi.cli", "server", "--config", str(cfg_path)])
    except KeyboardInterrupt:
        return 0


def _cmd_up(args) -> int:
    """One command: init, enroll the local agent, start both, wait until ready."""
    import json
    import subprocess
    import time
    from pathlib import Path
    from . import config as config_mod
    from . import init as _init

    cfg_dir = (Path(args.config_dir) if args.config_dir
               else _init.default_config_dir())
    cfg_dir.mkdir(parents=True, exist_ok=True)
    try:
        cfg_dir.chmod(0o700)
    except OSError:
        pass

    cwd_server = Path.cwd() / "server.json"
    cwd_agent = Path.cwd() / "agent.json"
    server_cfg = Path(args.server_config) if args.server_config else (
        cwd_server if cwd_server.exists() and not (cfg_dir / "server.json").exists()
        else cfg_dir / "server.json")
    agent_cfg = Path(args.agent_config) if args.agent_config else (
        cwd_agent if cwd_agent.exists() and not (cfg_dir / "agent.json").exists()
        else cfg_dir / "agent.json")

    try:
        if not server_cfg.exists():
            _init.init("server", config_dir=cfg_dir, out=server_cfg,
                       deploy_trust=not args.no_browser_trust)
        if not agent_cfg.exists():
            _init.init("agent", config_dir=cfg_dir, out=agent_cfg)
    except RuntimeError as exc:
        print(f"oculi up: {exc}", file=sys.stderr)
        return 1

    try:
        s = json.loads(server_cfg.read_text())
        a = json.loads(agent_cfg.read_text())
        auth_cfg = s.setdefault("auth", {})
        users_file = Path(str(auth_cfg.get("users_file")
                              or (cfg_dir / "users.json"))).expanduser()
        auth_cfg["users_file"] = str(users_file)
        auth_cfg.setdefault("rbac", True)
        _init._ensure_admin("server", s)
        _ensure_agent_access(users_file, a)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"oculi up: {exc}", file=sys.stderr)
        return 1

    api_url = _listen_url(s.get("listen"), 6969)
    if _health_ok(api_url):
        print(f"oculi up: already running at {api_url}")
        print("next: oculi status   (stop the existing service first "
              "for a foreground run)")
        return 0
    a["server_url"] = api_url
    a.setdefault("tls", {})
    if s.get("tls", {}).get("ca"):
        a["tls"]["ca"] = s["tls"]["ca"]
        a["tls"]["ca_sha256"] = s["tls"].get("ca_sha256", "")
    config_mod.dump(agent_cfg, a)
    config_mod.dump(server_cfg, s)

    web_tls = bool((s.get("web") or {}).get("tls", True))
    web_url = _listen_url(s.get("http_listen") or "127.0.0.1:7777", 7777,
                          "https" if web_tls else "http")
    web_url = web_url.replace("://127.0.0.1:", "://localhost:")

    prefix = [sys.executable, "-m", "oculi.cli"]
    server_proc = subprocess.Popen(
        prefix + ["server", "--config", str(server_cfg)])
    if not _wait_for_health(api_url, server_proc):
        print("oculi up: server did not become healthy; see the output above",
              file=sys.stderr)
        try:
            server_proc.terminate()
        except Exception:
            pass
        return 1

    agent_proc = subprocess.Popen(
        prefix + ["agent", "--config", str(agent_cfg)])
    time.sleep(1.0)
    if agent_proc.poll() is not None:
        print("oculi up: agent exited during startup; see the output above",
              file=sys.stderr)
        server_proc.terminate()
        return 1

    print("\noculi up")
    print(f"  Web    : {web_url}")
    print(f"  agent  : {api_url}  (enrolled as 'agent')")
    print(f"  config : {server_cfg}  ,  {agent_cfg}")
    print("  backup : oculi backup  (store a copy off-host)")
    print("  Ctrl-C to stop.\n")

    try:
        return 0 if server_proc.wait() == 0 else 1
    except KeyboardInterrupt:
        print("\nstopping...")
        return 0
    finally:
        for proc in (agent_proc, server_proc):
            try:
                proc.terminate()
            except Exception:
                pass


def _cmd_geoip(args) -> int:
    from . import geoip
    if args.action == "fetch":
        try:
            out = geoip.fetch(url=(args.url or geoip.DBIP_COUNTRY_URL), out=args.out)
        except Exception as exc:
            print(f"geoip fetch failed: {exc}", file=sys.stderr)
            return 1
        print(f"saved GeoIP MMDB -> {out}")
        print("set enrichment.geoip_db to this path (oculi init already defaults here).")
        return 0
    if args.action == "backfill":
        import json
        from pathlib import Path
        from . import config as config_mod
        from .pgstorage import open_storage
        try:
            cfg = config_mod.load(args.config)
        except Exception as exc:
            print(f"config: {exc}", file=sys.stderr)
            return 1
        db = args.db or ((cfg.get("enrichment") or {}).get("geoip_db"))
        if not db or not Path(db).is_file():
            print("geoip backfill: no MMDB configured; run `oculi geoip fetch` first",
                  file=sys.stderr)
            return 1
        try:
            import geoip2.database
            reader = geoip2.database.Reader(db)
        except Exception as exc:
            print(f"geoip backfill: cannot open {db}: {exc}", file=sys.stderr)
            return 1
        storage = open_storage(cfg)
        last = [0]

        def lookup(ip: str):
            try:
                resp = reader.country(ip)
                return {"iso": resp.country.iso_code,
                        "country": resp.country.name}
            except Exception:
                return None

        def progress(stat):
            if stat["scanned"] - last[0] < 10000:
                return
            last[0] = stat["scanned"]
            print(f"backfill: scanned {stat['scanned']:,} · "
                  f"matched {stat['matched']:,} · updated {stat['updated']:,}",
                  file=sys.stderr)
        try:
            result = storage.backfill_geoip(
                lookup, batch_size=args.batch_size, since=args.since,
                tenant=args.tenant, progress=progress)
            storage.audit(os.environ.get("USER") or "cli", "geoip_backfill",
                          detail=result)
            print(json.dumps(result, indent=2))
            return 0
        except Exception as exc:
            print(f"geoip backfill failed: {exc}", file=sys.stderr)
            return 1
        finally:
            storage.close()
            reader.close()
    print(f"unknown geoip action: {args.action}", file=sys.stderr)
    return 2


def _cmd_user(args) -> int:
    """Manage dashboard users and persistent API tokens."""
    import getpass
    import json
    import os
    import time
    from pathlib import Path

    from .auth import Auth
    from .init import default_config_dir

    if args.action == "unlock" and not getattr(args, "sso", False):
        print("unlock requires --sso", file=sys.stderr)
        return 2
    if args.action == "passwd" and not getattr(args, "sso", False):
        cfg_path = Path(getattr(args, "config", None) or _config_path())
        if cfg_path.exists():
            try:
                from . import config as config_mod
                cfg = config_mod.load(cfg_path)
                oidc = (cfg.get("auth") or {}).get("oidc") or {}
                saml = (cfg.get("auth") or {}).get("saml") or {}
                if (oidc.get("enabled") and oidc.get("disable_local")) or \
                        (saml.get("enabled") and saml.get("disable_local")):
                    # When local login is disabled, `user passwd` can only
                    # mean the federated account.  Do the right thing instead
                    # of making the operator discover --sso.
                    args.sso = True
            except Exception:
                pass

    users_file = _users_path(args)
    auth = Auth(users_file)
    if auth.startup_error:
        print(f"error: {auth.startup_error}", file=sys.stderr)
        return 2

    def audit(action: str, target: str, detail: dict | None = None) -> None:
        path = users_file.parent / "user-audit.jsonl"
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "actor": os.environ.get("USER") or "cli",
            "action": action,
            "target": target,
            "detail": detail or {},
        }
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(path, 0o600)
        except OSError as exc:
            print(f"warning: could not write user audit log: {exc}",
                  file=sys.stderr)

    if getattr(args, "sso", False):
        from . import config as config_mod
        from .init import default_config_dir
        from .keycloak_admin import KeycloakAdmin, KeycloakAdminError

        cfg_path = getattr(args, "config", None) or (default_config_dir() / "server.json")
        try:
            cfg = config_mod.load(cfg_path)
            oidc = (cfg.get("auth") or {}).get("oidc") or {}
            if not (oidc.get("admin") or {}).get("enabled"):
                print("SSO admin access is not enabled in the server config",
                      file=sys.stderr)
                return 2
            kc = KeycloakAdmin(oidc)
        except (OSError, ValueError, KeycloakAdminError) as exc:
            print(f"SSO: {exc}", file=sys.stderr)
            return 2
        try:
            if args.action == "list":
                rows = kc.list_users(200)
                for u in rows:
                    state = "enabled" if u.get("enabled") else "disabled"
                    print(f"{u.get('username','')}\t{state}\t{u.get('email','') or ''}")
                return 0
            user = kc.find_user(args.username)
            if not user:
                print(f"SSO user {args.username!r} not found", file=sys.stderr)
                return 1
            if args.action == "passwd":
                password = args.password or getpass.getpass("New password: ")
                if len(password) < 12:
                    print("password must be at least 12 characters", file=sys.stderr)
                    return 2
                if not args.password:
                    again = getpass.getpass("Confirm password: ")
                    if password != again:
                        print("passwords do not match", file=sys.stderr)
                        return 2
                kc.reset_password(user["id"], password)
                audit("user_passwd_sso", args.username)
                print(f"password updated for {args.username!r}")
                return 0
            if args.action in ("disable", "enable"):
                enabled = args.action == "enable"
                kc.set_enabled(user["id"], enabled)
                audit("user_enable_sso" if enabled else "user_disable_sso",
                      args.username)
                print(f"{args.username!r} {'enabled' if enabled else 'disabled'}")
                return 0
            if args.action == "unlock":
                kc.clear_bruteforce(user["id"])
                audit("user_unlock_sso", args.username)
                print(f"login lock cleared for {args.username!r}")
                return 0
        except KeycloakAdminError as exc:
            print(f"SSO: {exc}", file=sys.stderr)
            return 2
        print("unsupported SSO action", file=sys.stderr)
        return 2

    if args.action == "add":
        password = args.password or getpass.getpass("Password: ")
        if not password:
            print("a password is required", file=sys.stderr)
            return 2
        try:
            auth.add_user(args.username, password, args.role,
                          getattr(args, "tenant", "default"),
                          replace=getattr(args, "force", False))
            auth.save_users()
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        audit("user_add", args.username,
              {"role": args.role, "tenant": getattr(args, "tenant", "default")})
        print(f"user {args.username!r} ({args.role}) added to {users_file}")
        return 0

    if args.action == "passwd":
        password = args.password or getpass.getpass("New password: ")
        if not password:
            print("a password is required", file=sys.stderr)
            return 2
        try:
            auth.set_password(args.username, password,
                              revoke_tokens=getattr(args, "revoke_tokens", False))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        audit("user_passwd", args.username,
              {"revoke_tokens": bool(getattr(args, "revoke_tokens", False))})
        print(f"password updated for {args.username!r}"
              + ("; persistent tokens revoked"
                 if getattr(args, "revoke_tokens", False) else ""))
        return 0

    if args.action == "revoke-token":
        if not getattr(args, "all_tokens", False) and not args.token:
            print("provide --token or --all", file=sys.stderr)
            return 2
        try:
            removed = auth.revoke_token(
                args.username, None if getattr(args, "all_tokens", False)
                else args.token,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        audit("user_token_revoke", args.username, {"removed": removed})
        print(f"revoked {removed} token(s) for {args.username!r}")
        return 0

    if args.action == "token":
        try:
            token = auth.issue_token(args.username)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        audit("user_token_issue", args.username)
        print(token)
        return 0

    if args.action in ("disable", "enable"):
        disabled = args.action == "disable"
        try:
            auth.set_disabled(args.username, disabled)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        audit("user_disable" if disabled else "user_enable", args.username)
        print(f"user {args.username!r} {'disabled' if disabled else 'enabled'}")
        return 0

    if args.action == "mfa":
        try:
            if getattr(args, "disable_mfa", False):
                auth.disable_mfa(args.username)
                audit("user_mfa_disable", args.username)
                print(f"MFA disabled for {args.username!r}")
                return 0
            if getattr(args, "new_recovery", False):
                codes = auth.regenerate_recovery(args.username)
                audit("user_mfa_recovery", args.username,
                      {"count": len(codes)})
                print("New recovery codes (shown once):")
                for code in codes:
                    print(f"  {code}")
                return 0
            secret, uri, codes = auth.prepare_mfa(args.username)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"MFA enrollment for {args.username!r}. Add this secret to an "
              "authenticator (shown once):")
        print(f"  secret: {secret}")
        print(f"  uri:    {uri}")
        if sys.stdout.isatty():
            from .mfa import provisioning_qr
            qr = provisioning_qr(uri)
            if qr:
                print(qr)
        print("Recovery codes (each works once; shown only now):")
        for code in codes:
            print(f"  {code}")
        if not getattr(args, "assume_yes", False):
            try:
                answer = input(
                    "Type SAVED to enable MFA after storing these "
                    "(anything else aborts): ")
            except EOFError:
                answer = ""
            if answer.strip() != "SAVED":
                print("MFA not enabled; nothing was saved.", file=sys.stderr)
                return 1
        try:
            auth.confirm_mfa(args.username, secret, codes)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        audit("user_mfa_enable", args.username,
              {"recovery_codes": len(codes)})
        print(f"MFA enabled for {args.username!r}.")
        return 0

    if args.action == "list":
        users = auth.list_users()
        if not users:
            print(f"no users in {users_file}")
            return 0
        for u in users:
            print(f"{u['username']}\t{u['role']}\t{u['tenant']}"
                  f"\t{u['tokens']} token(s)"
                  f"\tmfa={'yes' if u['mfa'] else 'no'}"
                  f"\t{'disabled' if u['disabled'] else 'active'}")
        return 0

    print(f"unknown user action: {args.action}", file=sys.stderr)
    return 2


def _cmd_report(args) -> int:
    """Import/list stored supply-chain reports (including CycloneDX/SPDX)."""
    import json
    from pathlib import Path

    from . import config as config_mod
    from . import sbom
    from .pgstorage import open_storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"cannot load config {args.config}: {exc}", file=sys.stderr)
        return 2

    storage = open_storage(cfg)

    if args.action == "import":
        try:
            report = json.loads(Path(args.file).expanduser().read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read {args.file}: {exc}", file=sys.stderr)
            return 2
        report = sbom.normalize(report)
        rid = storage.save_report(report, args.name)
        print(f"stored report {rid}")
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


def _cmd_config(args) -> int:
    import shutil
    import time
    from . import config as config_mod

    path = Path(args.config).expanduser()
    if not path.is_file():
        print(f"config: not found — {path}", file=sys.stderr)
        return 1
    if getattr(args, "rollback", False):
        backups = sorted(path.parent.glob(path.name + ".backup-*"))
        if not backups:
            print("rollback: no backup found", file=sys.stderr)
            return 1
        latest = backups[-1]
        shutil.copyfile(latest, path)
        os.chmod(path, 0o600)
        print(f"restored {path} from {latest.name}")
        return 0
    try:
        cfg = config_mod.load(path)
        migrated, applied = config_mod.migrate(cfg)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not applied:
        print(f"config schema already at {migrated['schema_version']}")
        return 0
    for line in applied:
        print(line)
    if getattr(args, "dry_run", False):
        print("dry run: nothing written")
        return 0
    probe = path.with_name(path.name + ".migrate-probe")
    config_mod.dump(probe, migrated)
    try:
        config_mod.load(probe)
    except Exception as exc:  # noqa: BLE001
        probe.unlink(missing_ok=True)
        print(f"error: the migrated config is invalid: {exc}", file=sys.stderr)
        return 2
    probe.unlink(missing_ok=True)
    backup = path.with_name(path.name + ".backup-"
                           + time.strftime("%Y%m%dT%H%M%SZ"))
    shutil.copyfile(path, backup)
    os.chmod(backup, 0o600)
    config_mod.dump(path, migrated)
    print(f"migrated {path}; backup {backup.name}")
    return 0


def _cmd_install(args) -> int:
    from . import install as install_mod

    try:
        if getattr(args, "uninstall", False):
            report = install_mod.uninstall(
                args.unit_dir, dry_run=args.dry_run)
            print(f"{'would remove' if report['dry_run'] else 'removed'}: "
                  + (", ".join(report["removed"]) or "nothing"))
            return 0
        report = install_mod.install(
            args.config, args.agent_config, unit_dir=args.unit_dir,
            enable=not args.no_enable, start=args.start,
            dry_run=args.dry_run, force=args.force)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    verb = "would install" if report["dry_run"] else "installed"
    print(f"{verb} in {report['unit_dir']}: {', '.join(report['units'])}")
    if report["changed"]:
        print("changed: " + ", ".join(report["changed"]))
    if report["actions"]:
        print("actions: " + ", ".join(report["actions"]))
    if not report["dry_run"]:
        print("next: oculi tls trust (browser CA), then oculi status")
    return 0


def _doctor_report(args) -> int:
    from .schema import validate_event, ValidationError
    import os
    import stat
    from pathlib import Path

    print(f"oculi {__version__}")
    failed = False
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
        failed = True
    print("python:", sys.version.split()[0])

    config_path = getattr(args, "config", None)
    if config_path:
        from . import config as config_mod
        from .auth import Auth
        from .server import resolve_web_dir

        if not Path(config_path).expanduser().exists():
            print(f"config: not found — {config_path}")
            print("next: oculi up")
            return 1
        try:
            cfg = config_mod.load(config_path)
            print("config: ok")
        except Exception as exc:
            print(f"config: FAILED — {exc}")
            return 1

        tls = cfg.get("tls") or {}
        key = tls.get("key")
        if key:
            p = Path(key).expanduser()
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
            except OSError as exc:
                print(f"tls key: FAILED — {exc}")
                failed = True
            else:
                if mode & 0o077:
                    print(f"tls key: FAILED — {p} mode {oct(mode)} is group/world readable")
                    failed = True
                elif not os.access(p, os.R_OK):
                    print(f"tls key: FAILED — {p} is not readable")
                    failed = True
                else:
                    print(f"tls key: ok ({oct(mode)})")

        def check_dir(label: str, value) -> None:
            nonlocal failed
            if not value:
                return
            p = Path(value).expanduser()
            target = p if p.exists() else p.parent
            if target.exists() and os.access(target, os.W_OK):
                print(f"{label}: ok ({p})")
            else:
                print(f"{label}: FAILED — {target} is not writable")
                failed = True

        role = str(cfg.get("role") or "").lower()
        if not role:
            role = "server" if cfg.get("storage") or cfg.get("web") else "agent"

        if role == "agent":
            url = str(cfg.get("server_url") or "")
            if not url.startswith(("http://", "https://")):
                print("server: FAILED — server_url must be http(s)")
                failed = True
            else:
                print(f"server: ok ({url})")
                if url.startswith("http://"):
                    print("server: WARNING — agent is shipping over plaintext HTTP")
            ca = tls.get("ca")
            if ca:
                p = Path(ca).expanduser()
                if p.is_file():
                    print(f"tls ca: ok ({p})")
                else:
                    print(f"tls ca: FAILED — {p} is missing")
                    failed = True
                if tls.get("ca_sha256"):
                    from .trust import verify_pin
                    try:
                        verify_pin(ca, tls["ca_sha256"])
                        print("tls pin: ok")
                    except Exception as exc:
                        print(f"tls pin: FAILED — {exc}")
                        failed = True
            failed_file = cfg.get("failed_events_file")
            spool_dir = cfg.get("spool_dir")
            tail_dir = cfg.get("tail_state_dir")
            check_dir("spool", spool_dir)
            check_dir("tail state", tail_dir)
            if failed_file:
                check_dir("dead letter", Path(failed_file).expanduser().parent)
            collectors = cfg.get("collectors") or {}
            if collectors:
                print(f"collectors: ok ({len(collectors)} configured)")
            else:
                print("collectors: FAILED — none configured")
                failed = True
        else:
            auth_cfg = cfg.get("auth") or {}
            users_file = auth_cfg.get("users_file")
            require_auth = bool(
                auth_cfg.get("rbac") or auth_cfg.get("require_auth")
                or (auth_cfg.get("oidc") or {}).get("enabled")
                or (auth_cfg.get("saml") or {}).get("enabled"))
            if users_file:
                auth = Auth(users_file, require_auth=require_auth)
                if auth.startup_error:
                    print(f"auth: FAILED — {auth.startup_error}")
                    failed = True
                else:
                    print("auth: ok")
                    listen = str(cfg.get("listen") or "127.0.0.1:6969")
                    bind = listen.rsplit(":", 1)[0].strip("[]")
                    if (bind not in ("127.0.0.1", "::1", "localhost")
                            and not auth.enforced):
                        print("auth bind: FAILED — non-loopback listen without auth")
                        failed = True
            elif require_auth:
                print("auth: FAILED — auth is required but no users_file is configured")
                failed = True
            oidc_cfg = auth_cfg.get("oidc") or {}
            if oidc_cfg.get("enabled"):
                from .oidc import OIDCClient
                try:
                    client = OIDCClient(oidc_cfg)
                    # A diagnostic must not hang for the full request timeout.
                    client.timeout = min(float(client.timeout), 5.0)
                    client.discovery()
                    print(f"oidc: ok ({client.issuer})")
                except Exception as exc:  # noqa: BLE001
                    print(f"oidc: FAILED — {exc}")
                    failed = True
                credential_file = ((oidc_cfg.get("admin") or {}).get(
                    "client_secret_credential_file")
                    or oidc_cfg.get("client_secret_credential_file"))
                if credential_file and not str(credential_file).startswith("$"):
                    cp = Path(credential_file).expanduser()
                    if cp.is_file() and os.access(cp, os.R_OK):
                        print(f"oidc credential: ok ({cp})")
                    else:
                        print(f"oidc credential: FAILED — {cp} is missing")
                        failed = True
                # A LAN issuer that this host cannot resolve stalls browser
                # sign-in at the redirect. It is a warning, not a failure: the
                # server itself can use explicit loopback endpoints.
                from urllib.parse import urlparse
                issuer_host = urlparse(
                    str(oidc_cfg.get("issuer") or "")).hostname or ""
                if issuer_host and issuer_host not in (
                        "localhost", "127.0.0.1", "::1"):
                    import socket
                    try:
                        socket.getaddrinfo(issuer_host, 443)
                    except OSError:
                        print(f"oidc name: WARNING — {issuer_host} does not "
                              "resolve on this host; a browser here needs it "
                              "in /etc/hosts or DNS")

            ca = tls.get("ca")
            if ca and tls.get("ca_sha256"):
                from .trust import verify_pin
                try:
                    verify_pin(ca, tls["ca_sha256"])
                    print("tls pin: ok")
                except Exception as exc:
                    print(f"tls pin: FAILED — {exc}")
                    failed = True
            elif ca:
                print("tls pin: warning — no tls.ca_sha256; run "
                      "`oculi tls pin` after verifying the fingerprint")

            # Browser trust is separate from the TLS files: after a CA
            # rotation, NSS can still hold an older "Oculi Local CA" and
            # report SEC_ERROR_BAD_SIGNATURE. Warn without failing when no
            # browser store is present.
            if ca and Path(ca).exists():
                try:
                    from cryptography import x509 as _x509
                    from cryptography.hazmat.primitives import hashes as _hashes
                    import shutil as _shutil
                    import subprocess as _subprocess
                    _cert = _x509.load_pem_x509_certificate(Path(ca).read_bytes())
                    _fp = _cert.fingerprint(_hashes.SHA256()).hex().upper()
                    # Look the CA up by its own subject, not a product
                    # nickname: a rename must not turn real trust into a
                    # false warning.
                    from cryptography.x509.oid import NameOID
                    _names = _cert.subject.get_attributes_for_oid(
                        NameOID.COMMON_NAME)
                    _nick = str(_names[0].value) if _names else None
                except Exception:
                    _fp = None
                    _nick = None
                if _fp and _nick and _shutil.which("certutil"):
                    from . import trust as _trust
                    db_dirs = _trust.nss_dirs()
                    stale = []
                    checked = 0
                    for db_dir in db_dirs:
                        try:
                            out = _subprocess.run(
                                ["certutil", "-L", "-d", f"sql:{db_dir}",
                                 "-n", _nick, "-a"],
                                capture_output=True, text=True, timeout=5,
                            )
                        except (OSError, _subprocess.SubprocessError):
                            continue
                        checked += 1
                        if out.returncode != 0:
                            stale.append(str(db_dir))
                            continue
                        try:
                            got = _x509.load_pem_x509_certificate(
                                out.stdout.encode()
                            ).fingerprint(_hashes.SHA256()).hex().upper()
                        except Exception:
                            stale.append(str(db_dir))
                            continue
                        if got != _fp:
                            stale.append(str(db_dir))
                    if stale:
                        print("tls trust: WARNING — Firefox/NSS trusts a "
                              "stale or different Oculi CA in: "
                              + ", ".join(stale))
                    elif checked:
                        print(f"tls trust: ok ({checked} NSS store(s))")
                    else:
                        print("tls trust: WARNING — no user browser store "
                              "found; import the CA manually or use --system-trust")

            web_cfg = cfg.get("web") or {}
            web_enabled = bool(web_cfg.get("enabled", True))
            web_tls = bool(web_cfg.get("tls", True))
            if web_enabled and web_tls:
                cert_path = tls.get("cert")
                try:
                    from cryptography import x509 as _x509
                    cert = _x509.load_pem_x509_certificate(
                        Path(cert_path).expanduser().read_bytes()
                    )
                    san = cert.extensions.get_extension_for_class(
                        _x509.SubjectAlternativeName
                    ).value
                    names = set(san.get_values_for_type(_x509.DNSName))
                    names.update(str(ip) for ip in
                                 san.get_values_for_type(_x509.IPAddress))
                    canonical = str(web_cfg.get("canonical_host") or "localhost")
                    if canonical not in names:
                        print(f"web tls: FAILED — certificate has no SAN for {canonical}")
                        failed = True
                    else:
                        print("web tls: ok (loopback HTTPS)")
                except Exception as exc:
                    print(f"web tls: FAILED — {exc}")
                    failed = True
                import shutil as _shutil
                if os.name == "nt" or sys.platform == "darwin":
                    from . import trust as _trust
                    try:
                        if _trust.check_user_trust(ca):
                            print("tls trust: ok (platform store)")
                        else:
                            print("tls trust: WARNING — CA not found in the "
                                  "current user's OS store")
                    except Exception as exc:
                        print(f"tls trust: WARNING — {exc}")
                elif not _shutil.which("certutil"):
                    print("tls trust: WARNING — certutil missing; install "
                          "libnss3-tools / nss-tools / brew nss")
            elif web_enabled:
                print("web tls: WARNING — plaintext dashboard explicitly enabled")
            else:
                print("web: disabled")

            if web_enabled:
                web = resolve_web_dir(cfg)
                if (web / "dashboard.html").is_file():
                    print(f"web: ok ({web})")
                else:
                    print(f"web: FAILED — no dashboard at {web}")
                    failed = True

            # Deployment conformance: the live topology should match what the
            # documentation promises. Missing units or an unbound listener are
            # reported instead of being discovered at the next reboot.
            import shutil as _shutil2
            import subprocess as _subprocess2
            for label, value in (("config", config_path),
                                 ("auth users", users_file)):
                if not value:
                    continue
                fp = Path(value).expanduser()
                if not fp.is_file():
                    continue
                mode = stat.S_IMODE(fp.stat().st_mode)
                if mode & 0o077:
                    print(f"{label} perms: FAILED — {fp} mode {oct(mode)} "
                          "is group/world accessible")
                    failed = True
                else:
                    print(f"{label} perms: ok ({oct(mode)})")
            sessions = (Path(users_file).expanduser().parent / "sessions.json"
                        if users_file else None)
            if sessions and sessions.is_file():
                mode = stat.S_IMODE(sessions.stat().st_mode)
                if mode & 0o077:
                    print(f"sessions perms: FAILED — {sessions} mode {oct(mode)}")
                    failed = True
                else:
                    print(f"sessions perms: ok ({oct(mode)})")
            enroll = str((cfg.get("web") or {}).get("enroll_listen") or "").strip()
            if enroll:
                import socket as _socket2
                ehost, _, eport = enroll.rpartition(":")
                try:
                    with _socket2.create_connection(
                            (ehost or "127.0.0.1", int(eport)), timeout=3):
                        print(f"enroll listener: ok ({enroll})")
                except (OSError, ValueError) as exc:
                    print(f"enroll listener: FAILED — {enroll} is not "
                          f"reachable ({exc})")
                    failed = True
            if _shutil2.which("systemctl"):
                for unit in ("oculi-server.service", "oculi-agent.service"):
                    try:
                        probe = _subprocess2.run(
                            ["systemctl", "--user", "is-enabled", unit],
                            capture_output=True, text=True, timeout=5)
                    except (OSError, _subprocess2.SubprocessError):
                        continue
                    state = (probe.stdout or "").strip()
                    if state in ("enabled", "enabled-runtime", "static"):
                        print(f"unit {unit}: {state}")
                    elif state in ("disabled", "masked", "linked"):
                        print(f"unit {unit}: WARNING — {state}; it will not "
                              "start at boot")

            storage_cfg = cfg.get("storage") or {}
            backend = str(storage_cfg.get("backend", "sqlite")).lower()
            if backend == "postgres":
                dsn = storage_cfg.get("dsn") or os.environ.get("OCULI_PG_DSN")
                if not dsn:
                    print("storage: FAILED — postgres backend has no dsn")
                    failed = True
                else:
                    try:
                        import psycopg
                        with psycopg.connect(dsn, connect_timeout=5) as con:
                            con.execute("SELECT 1")
                        print("storage: ok (postgres)")
                    except Exception as exc:
                        print(f"storage: FAILED — postgres: {exc}")
                        failed = True
            else:
                db = storage_cfg.get("path")
                if db:
                    parent = Path(db).expanduser().parent
                    if parent.exists() and os.access(parent, os.W_OK):
                        print(f"storage: ok ({parent})")
                    else:
                        print(f"storage: FAILED — {parent} is not writable")
                        failed = True

    return 1 if failed else 0


def _check_kind(line: str) -> str:
    low = line.lower()
    if 'failed' in low:
        return 'fail'
    if 'warning' in low or 'not found' in low:
        return 'warn'
    if ': ok' in low or low.endswith(': enabled') or low.startswith('python:'):
        return 'ok'
    return 'info'


def _checks_json(lines: list[str], code: int) -> dict:
    checks = [{'status': _check_kind(line), 'text': line}
              for line in lines[1:] if line.strip()]
    verdict = 'fail' if code else (
        'warn' if any(c['status'] == 'warn' for c in checks) else 'ok')
    return {'schema_version': 1, 'version': __version__, 'verdict': verdict,
            'exit_code': code, 'checks': checks}


def _doctor_lines(args) -> tuple[list[str], int]:
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = _doctor_report(args)
    return buf.getvalue().splitlines(), code


def _strict_code(lines: list[str], code: int) -> int:
    """Warnings count as failure only when the caller asks with --strict."""
    if code:
        return code
    return 1 if any('WARNING' in line or 'not found' in line
                    for line in lines) else 0


def _cmd_doctor(args) -> int:
    import json
    lines, code = _doctor_lines(args)
    if getattr(args, 'strict', False):
        code = _strict_code(lines, code)
    if getattr(args, 'json', False):
        print(json.dumps(_checks_json(lines, code), indent=2))
    else:
        print('\n'.join(lines))
    return code


def _cmd_status(args) -> int:
    """One verdict, then only what needs attention; --verbose for everything."""
    lines, code = _doctor_lines(args)
    if getattr(args, 'strict', False):
        code = _strict_code(lines, code)
    if getattr(args, 'quiet', False):
        return code
    if getattr(args, 'json', False):
        import json
        print(json.dumps(_checks_json(lines, code), indent=2))
        return code
    version = lines[0] if lines and lines[0].startswith('oculi ') else 'oculi'
    body = lines[1:] if version != 'oculi' else lines
    attention = [line for line in body
                 if any(word in line
                        for word in ('FAILED', 'WARNING', 'not found'))]
    print(version)
    if not attention:
        print('status: healthy - nothing needs you')
    else:
        label = 'needs attention' if code else 'usable, with warnings'
        print(f'status: {label} - {len(attention)} thing'
              f"{'' if len(attention) == 1 else 's'} to look at")
        for line in attention:
            print('  ' + line)
        print('full detail and next steps: oculi doctor')
    if getattr(args, 'verbose', False):
        print()
        for line in body:
            print(line)
    return code


def _cmd_tls(args) -> int:
    from pathlib import Path
    from cryptography import x509 as _x509
    from . import config as config_mod
    from . import trust as trust_mod

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    ca_path = (cfg.get("tls") or {}).get("ca")
    if not ca_path:
        print("config has no tls.ca", file=sys.stderr)
        return 1
    try:
        cert = trust_mod.load_ca(ca_path)
    except Exception as exc:
        print(f"CA: {exc}", file=sys.stderr)
        return 1
    fp = trust_mod.fingerprint(cert)
    human = trust_mod.format_fingerprint(fp)

    if args.action == "fingerprint":
        print(f"CA: {Path(ca_path).expanduser()}")
        print(f"CA SHA-256: {human}")
        print(f"subject: {cert.subject.rfc4514_string()}")
        expiry = getattr(cert, "not_valid_after_utc", None)
        print(f"expires: {expiry.isoformat() if expiry else cert.not_valid_after}")
        value = (cfg.get("tls") or {}).get("cert")
        if value:
            try:
                leaf = _x509.load_pem_x509_certificate(Path(value).read_bytes())
                print("cert SHA-256: " + trust_mod.format_fingerprint(
                    trust_mod.fingerprint(leaf)
                ))
            except Exception:
                print("cert: unreadable")
        return 0

    if args.action == "rotate":
        if not args.yes:
            print("rotate: re-run with --yes (this replaces the CA and all "
                  "Oculi certificates)", file=sys.stderr)
            return 2
        from . import init as init_mod
        try:
            result = init_mod.rotate(
                Path(ca_path).expanduser().parent,
                Path(args.config),
                agent_config=getattr(args, "agent_config", None),
                system_trust=getattr(args, "system", False),
                deploy_trust=not getattr(args, "no_browser_trust", False),
            )
        except Exception as exc:
            print(f"rotate: {exc}", file=sys.stderr)
            return 1
        print(f"old CA SHA-256: {result['old_ca_sha256']}")
        print(f"new CA SHA-256: {result['new_ca_sha256']}")
        print(f"public cert backup: {result['backup']}")
        print("local agent pin updated" if getattr(args, "agent_config", None)
              else "update local agent config's tls.ca_sha256 before restart")
        print("remote agents/Wyrmwood must receive the new ca.crt and pin; restart "
              "the server and fully restart browsers")
        return 0

    if args.action == "pin":
        cfg.setdefault("tls", {})["ca_sha256"] = fp
        config_mod.dump(args.config, cfg)
        print(f"pinned CA SHA-256: {human}")
        return 0

    if args.action == "trust":
        try:
            if getattr(args, "system", False):
                updated = [(Path(p), fp) for p in trust_mod.install_system(ca_path)]
            else:
                updated = trust_mod.trust_user(ca_path)
        except Exception as exc:
            print(f"trust: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "system", False):
            print("system CA and browser policies installed")
        if not updated:
            print("trust: no user NSS database found (no browser profile?)")
        for db, value in updated:
            print(f"trusted {trust_mod.format_fingerprint(value)} in {db}")
        print("Fully quit Firefox, then reopen it; running Firefox keeps the "
              "old trust database cached.")
        if sys.platform.startswith("linux"):
            print("For command-line/system clients:")
            print("  " + trust_mod.system_trust_command(ca_path))
        return 0

    return 2


def _cmd_content(args) -> int:
    """Verify, install, or inspect content pack state."""
    import getpass
    import json
    from . import config as config_mod
    from .content import verify_pack
    from .pgstorage import open_storage

    action = getattr(args, "content_action", "verify")
    if action == "verify":
        result = verify_pack(
            args.pack, public_key=getattr(args, "public_key", None))
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(f"Content pack: {result['pack']}")
            for error in result["errors"]:
                print(f"  error: {error}")
            for warning in result["warnings"]:
                print(f"  warn:  {warning}")
            counts = result["counts"]
            fixtures = result.get("fixtures") or {}
            print(
                f"  {counts.get('rules', 0)} rules, "
                f"{counts.get('correlations', 0)} correlations, "
                f"{counts.get('files', 0)} files, "
                f"{fixtures.get('executed', 0)} fixtures executed"
                + (f", {fixtures.get('skipped', 0)} skipped"
                   if fixtures.get("skipped") else ""))
            print(f"  signature: {result.get('signature', 'unsigned')}")
            print("PACK OK" if result["ok"] else "PACK INVALID")
        return 0 if result["ok"] else 1

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    storage = open_storage(cfg)
    try:
        if action == "install":
            result = verify_pack(
                args.pack, public_key=getattr(args, "public_key", None))
            if not result["ok"]:
                if args.json:
                    print(json.dumps(result, indent=2, sort_keys=True))
                else:
                    print(f"Content pack: {result['pack']}")
                    for error in result["errors"]:
                        print(f"  error: {error}")
                    print("PACK INVALID")
                return 1
            manifest = json.loads(
                (Path(args.pack) / "pack.json").read_text(encoding="utf-8"))
            actor = args.actor or getpass.getuser()
            try:
                pack = storage.install_content_pack(
                    manifest, actor=actor,
                    source=str(Path(args.pack).resolve()),
                    replace=bool(getattr(args, "replace", False)))
            except ValueError as exc:
                print(f"content install: {exc}", file=sys.stderr)
                return 1
            storage.audit(
                actor, "content_install", str(pack.get("pack_id") or ""),
                detail={"version": pack.get("version"),
                        "pack_sha256": pack.get("pack_sha256"),
                        "active": pack.get("active"),
                        "upgrade": pack.get("upgrade")})
            if args.json:
                print(json.dumps(pack, indent=2, sort_keys=True))
            else:
                print(
                    f"Installed {pack.get('name')} {pack.get('version')} "
                    f"({len(pack.get('rules') or [])} rules, "
                    f"{len(pack.get('correlations') or [])} correlations)")
                upgrade = pack.get("upgrade") or {}
                for kind in ("rules", "correlations"):
                    delta = upgrade.get(kind) or {}
                    added = delta.get("added") or []
                    removed = delta.get("removed") or []
                    changed = delta.get("changed") or []
                    if added or removed or changed:
                        print(f"  {kind.capitalize()}: "
                              f"+{len(added)} -{len(removed)} "
                              f"~{len(changed)}")
            return 0

        if action == "rollback":
            actor = args.actor or getpass.getuser()
            try:
                pack = storage.activate_content_pack(
                    args.name, args.version, actor=actor)
            except ValueError as exc:
                print(f"content rollback: {exc}", file=sys.stderr)
                return 1
            storage.audit(
                actor, "content_rollback", str(pack.get("pack_id") or ""),
                detail={"version": pack.get("version"),
                        "source_version": args.version,
                        "upgrade": pack.get("upgrade")})
            if args.json:
                print(json.dumps(pack, indent=2, sort_keys=True))
            else:
                print(
                    f"Activated {pack.get('name')} {pack.get('version')} "
                    f"({len(pack.get('rules') or [])} rules, "
                    f"{len(pack.get('correlations') or [])} correlations)")
            return 0

        registry = storage.content_registry()
        if args.json:
            print(json.dumps(registry, indent=2, sort_keys=True))
        else:
            active = registry.get("active")
            if not active:
                print("No content pack installed.")
            else:
                print(
                    f"Active: {active.get('name')} {active.get('version')} "
                    f"({len(active.get('rules') or [])} rules, "
                    f"{len(active.get('correlations') or [])} correlations)")
                print(f"Pack SHA-256: {active.get('pack_sha256')}")
                print(f"Installed: {active.get('installed_at')}")
                print(f"Installed by: {active.get('installed_by')}")
            print(f"Installed pack versions: {len(registry.get('packs') or [])}")
            print(f"Install records: {len(registry.get('installs') or [])}")
        return 0
    finally:
        storage.close()


def _cmd_rules(args) -> int:
    """Replay stored events through the detection rules without writing."""
    import json
    import time
    from itertools import islice
    from datetime import datetime, timezone
    from pathlib import Path
    from . import config as config_mod
    from . import content as content_pack
    from . import sigma as sigma_engine
    from .correlate import Correlator
    from .pgstorage import open_storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1

    bundled = Path(__file__).resolve().parent / "rules"
    configured_sigma = ((cfg.get("correlation") or {}).get("sigma_dir")
                        or (cfg.get("rules") or {}).get("sigma_dir"))
    sigma_rules = sigma_engine.load_rules(bundled / "sigma")
    if configured_sigma and Path(configured_sigma).resolve() != (bundled / "sigma").resolve():
        sigma_rules += sigma_engine.load_rules(configured_sigma)
    unique = {}
    for rule in sigma_rules:
        unique[rule.get("id") or rule.get("title") or id(rule)] = rule
    sigma_rules = list(unique.values())

    correlator = Correlator.from_dir((cfg.get("correlation") or {}).get("rules_dir"))
    seen = {r.get("id") or r.get("title") for r in correlator.rules}
    for rule in Correlator._load_rules_dir(bundled / "correlate"):
        key = rule.get("id") or rule.get("title")
        if key not in seen:
            correlator.rules.append(rule)
            seen.add(key)

    storage = open_storage(cfg)
    try:
        pack_rules = content_pack.load_active_pack_rules(storage)
    except Exception as exc:  # noqa: BLE001
        print(f"rules: active content pack rules were not loaded: {exc}",
              file=sys.stderr)
        pack_rules = []
    if pack_rules:
        unique = {}
        for rule in [*sigma_rules, *pack_rules]:
            unique[rule.get("id") or rule.get("title") or id(rule)] = rule
        sigma_rules = list(unique.values())
    else:
        try:
            registry = storage.content_registry()
            active = (registry or {}).get("active") or {}
            source = str(active.get("source") or "")
            if source:
                print(
                    "rules: active content pack "
                    f"{active.get('name')} {active.get('version')} "
                    f"loaded no rules from {source}",
                    file=sys.stderr)
        except Exception:  # noqa: BLE001
            pass
    limit = max(0, int(getattr(args, "limit", 20000) or 0))
    batch_size = max(1, min(int(getattr(args, "batch_size", 2000) or 2000),
                           10_000))
    since = getattr(args, "since", None)
    until = getattr(args, "until", None)
    event_iter = storage.iter_events_filtered(
        since=since, until=until, batch_size=batch_size)
    if limit:
        event_iter = islice(event_iter, limit)

    def epoch(ev):
        try:
            text = str(ev.get("timestamp", "")).replace("Z", "+00:00")
            return datetime.fromisoformat(text).timestamp()
        except (TypeError, ValueError):
            return time.time()

    sigma_engine_agg = sigma_engine.AggregationEngine()
    hits: dict[str, dict] = {}

    def note(rule_id: str, title: str, kind: str):
        row = hits.setdefault(rule_id, {"rule": rule_id, "title": title,
                                        "kind": kind, "hits": 0})
        row["hits"] += 1

    replayed = 0
    try:
        for ev in event_iter:
            replayed += 1
            flat = sigma_engine.flatten(ev)
            for rule in sigma_rules:
                if sigma_engine_agg.matches(rule, ev, flat=flat):
                    rid = rule.get("id") or rule.get("title") or "sigma"
                    note(str(rid), str(rule.get("title", rid)), "sigma")
            for alert in correlator.evaluate(ev, now=epoch(ev)):
                meta = (alert.get("data") or {}).get("oculi") or {}
                rid = meta.get("rule_id") or "correlation"
                note(str(rid), str((alert.get("data") or {}).get(
                    "alert", {}).get("signature", rid)), "correlation")
    finally:
        storage.close()
    rows = sorted(hits.values(), key=lambda r: (-r["hits"], r["rule"]))
    if args.json:
        print(json.dumps({"events": replayed, "rules": rows}, indent=2))
        return 0
    print(f"replayed {replayed} event(s)")
    if not rows:
        print("no rule matches")
        return 0
    for row in rows:
        print(f"{row['hits']:6d}  {row['kind']:<12} {row['rule']}  {row['title']}")
    return 0


def _cmd_rollup(args) -> int:
    import json
    import os
    from . import config as config_mod
    from .pgstorage import open_storage
    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    storage = open_storage(cfg)
    try:
        rollup = getattr(storage, "rollup_entities", None)
        if not callable(rollup):
            print("rollup: storage backend has no dashboard rollup", file=sys.stderr)
            return 1
        result = rollup(full=bool(args.full))
        storage.audit(os.environ.get("USER") or "cli", "dashboard_rollup",
                      detail=result)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f"rollup failed: {exc}", file=sys.stderr)
        return 1
    finally:
        storage.close()


def _cmd_backup(args) -> int:
    import time
    from pathlib import Path
    from . import config as config_mod
    from .init import default_data_dir
    from .pgstorage import open_storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    storage_cfg = cfg.get("storage") or {}
    backend = str(storage_cfg.get("backend", "sqlite")).lower()
    db = storage_cfg.get("path")
    if backend == "sqlite" and (not db or not Path(db).exists()):
        print(f"storage database not found: {db}", file=sys.stderr)
        return 1
    suffix = "dump" if backend == "postgres" else "bak"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    name = f"oculi-{stamp}.{suffix}"
    if args.out:
        target = Path(args.out).expanduser()
        if target.is_dir() or str(args.out).endswith(("/", "\\")):
            out = target / name
        else:
            out = target
    else:
        out = default_data_dir() / "backups" / name
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() and not getattr(args, "force", False):
        print(f"backup: {out} already exists; use --force to replace it",
              file=sys.stderr)
        return 2
    try:
        path = open_storage(cfg).backup(str(out))
    except Exception as exc:
        print(f"backup failed: {exc}", file=sys.stderr)
        return 1
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        print(f"warning: could not set backup permissions: {exc}",
              file=sys.stderr)
    print(f"backup: {path}")
    print(f"restore: oculi restore --from {path} --yes  (stop the server first)")
    keep = max(0, int(getattr(args, "keep", 0) or 0))
    if keep:
        backups = sorted(out.parent.glob(f"oculi-*.{suffix}"),
                         key=lambda p: p.stat().st_mtime, reverse=True)
        for old in backups[keep:]:
            try:
                old.unlink()
            except OSError as exc:
                print(f"warning: could not remove old backup {old}: {exc}",
                      file=sys.stderr)
    return 0


def _cmd_maintenance(args) -> int:
    import json
    from . import maintenance
    if args.action == "on":
        state = maintenance.enable(args.reason, args.actor)
    elif args.action == "off":
        maintenance.disable()
        state = maintenance.status()
    else:
        state = maintenance.status()
    print(json.dumps(state, sort_keys=True))
    return 0


def _cmd_restore(args) -> int:
    import os
    import shutil
    import subprocess
    from pathlib import Path
    from . import config as config_mod
    from .pgstorage import (find_pg_restore, pg_connection_env,
                            postgres_server_major)
    from .storage import Storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    storage_cfg = cfg.get("storage") or {}
    backend = str(storage_cfg.get("backend", "sqlite")).lower()
    if backend == "postgres":
        dsn = storage_cfg.get("dsn") or os.environ.get("OCULI_PG_DSN")
        if not dsn:
            print("config has no storage.dsn", file=sys.stderr)
            return 1
        archive = Path(args.from_path).expanduser()
        if not archive.is_file():
            print(f"restore: backup not found: {archive}", file=sys.stderr)
            return 1
        if not args.yes:
            print("restore: stop oculi-server, then re-run with --yes "
                  "(the current PostgreSQL schema/data will be replaced)",
                  file=sys.stderr)
            return 2
        try:
            major = postgres_server_major(dsn)
            restore_bin = find_pg_restore(major)
        except Exception as exc:
            print(f"restore: {exc}", file=sys.stderr)
            return 1
        import psycopg
        try:
            # Validate the archive before the live schema is reset.
            subprocess.run([restore_bin, "--list", str(archive)],
                           check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE)
            env, database = pg_connection_env(dsn)
            # The restore replaces live objects; keep a dump of the current
            # database so a bad archive is never a one-way door.
            import time as _time
            safe = Path(args.config).expanduser().parent / (
                "pre-restore-" + _time.strftime('%Y%m%dT%H%M%SZ') + ".dump")
            dump_bin = str(os.environ.get("OCULI_PG_DUMP") or "pg_dump")
            fd = os.open(safe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            subprocess.run(
                [dump_bin, "--format=custom", "--no-owner", "--no-acl",
                 "--file", str(safe), database],
                check=True, env=env, stderr=subprocess.PIPE)
            print(f"previous database: {safe}")
            # pg_restore --clean cannot drop inherited partition constraints
            # ("cannot drop inherited constraint ... of relation events_*"),
            # so reset the public schema and restore into it instead.
            with psycopg.connect(dsn) as con:
                con.execute("DROP SCHEMA IF EXISTS public CASCADE")
                con.execute("CREATE SCHEMA public")
            subprocess.run(
                [restore_bin, "--no-owner", "--no-acl",
                 "-d", database, str(archive)],
                check=True, env=env)
        except (OSError, subprocess.CalledProcessError, psycopg.Error) as exc:
            print(f"restore failed: {exc}", file=sys.stderr)
            return 1
        print("restore: PostgreSQL database restored")
        return 0
    db = storage_cfg.get("path")
    if not db:
        print("config has no storage.path", file=sys.stderr)
        return 1
    src = Path(args.from_path).expanduser()
    try:
        Storage.verify_backup(src)
    except ValueError as exc:
        print(f"restore: {exc}", file=sys.stderr)
        return 1
    if not args.yes:
        print("restore: stop oculi-server, then re-run with --yes "
              "(the current database will be replaced)", file=sys.stderr)
        return 2
    target = Path(db).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    # Keep a byte-for-byte safety copy even when the current database is the
    # reason a restore is needed. Opening a corrupt database would abort here.
    if target.exists():
        safe = target.with_name(target.name + ".pre-restore")
        shutil.copy2(target, safe)
        try:
            os.chmod(safe, 0o600)
        except OSError:
            pass
        print(f"previous database: {safe}")
    tmp = target.with_name(target.name + ".restore-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as dst, src.open("rb") as source:
        shutil.copyfileobj(source, dst)
        dst.flush()
        os.fsync(dst.fileno())
    os.chmod(tmp, 0o600)
    for suffix in ("-wal", "-shm"):
        try:
            Path(str(target) + suffix).unlink()
        except OSError:
            pass
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    print(f"restored: {target}")
    return 0


def _write_export(storage, out, fmt: str, index: str,
                  since: str | None, until: str | None,
                  force: bool = False) -> int:
    """Write an event export, returning the number of events written.

    JSONL/OpenSearch formats stream to a text file or stdout. Parquet is
    written in batches through the optional ``pyarrow`` dependency.
    """
    import json
    import os
    from pathlib import Path

    out = Path(out).expanduser() if out else None
    if fmt == "parquet" and out is None:
        raise ValueError("Parquet export requires --output")
    if out:
        if out.is_symlink():
            raise ValueError("refusing to write through a symlink")
        if out.exists() and not force:
            raise ValueError(f"{out} exists (use --force to replace)")
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
    else:
        tmp = None

    stream = None
    parquet_writer = None
    parquet_schema = None
    batch = []
    counted = 0
    try:
        if fmt == "parquet":
            try:
                import pyarrow as pa
                import pyarrow.parquet as pq
            except ImportError as exc:
                raise RuntimeError(
                    "Parquet export requires the optional pyarrow package "
                    "(pip install 'oculi[parquet]')") from exc
            parquet_schema = pa.schema([
                ("timestamp", pa.string()), ("event_type", pa.string()),
                ("source", pa.string()), ("host", pa.string()),
                ("tenant", pa.string()), ("event_json", pa.string()),
            ])
            # Create the file owner-only first: the writer would use the
            # process umask and a long export would be world-readable.
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            parquet_writer = pq.ParquetWriter(str(tmp), parquet_schema)
        elif out:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            stream = os.fdopen(fd, "w", encoding="utf-8")
        else:
            stream = sys.stdout

        for event in storage.iter_events_filtered(since=since, until=until):
            if fmt == "parquet":
                batch.append({
                    "timestamp": str(event.get("timestamp", "")),
                    "event_type": str(event.get("event_type", "")),
                    "source": str(event.get("source", "")),
                    "host": str(event.get("host", "")),
                    "tenant": str(event.get("tenant", "")),
                    "event_json": json.dumps(event, separators=(",", ":")),
                })
                if len(batch) >= 1000:
                    parquet_writer.write_table(
                        pa.Table.from_pylist(batch, schema=parquet_schema))
                    batch = []
            else:
                if fmt == "bulk":
                    stream.write(json.dumps(
                        {"index": {"_index": index}},
                        separators=(",", ":")) + "\n")
                stream.write(json.dumps(event, separators=(",", ":")) + "\n")
            counted += 1
        if parquet_writer is not None:
            if batch:
                parquet_writer.write_table(
                    pa.Table.from_pylist(batch, schema=parquet_schema))
            parquet_writer.close()
            parquet_writer = None
        if stream is not None and out:
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            stream = None
        if out:
            os.chmod(tmp, 0o600)
            os.replace(tmp, out)
            os.chmod(out, 0o600)
    finally:
        if parquet_writer is not None:
            try:
                parquet_writer.close()
            except Exception:
                pass
        if out and stream is not None:
            try:
                stream.close()
            except OSError:
                pass
        if out:
            try:
                tmp.unlink()
            except OSError:
                pass
    return counted


def _cmd_keys(args) -> int:
    """Inspect or rotate tenant data-encryption keys."""
    import json

    from . import config as config_mod
    from .envelope import EnvelopeCipher

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    enc_cfg = dict((cfg.get("storage") or {}).get("encryption") or {})
    if not enc_cfg.get("enabled"):
        print("keys: storage.encryption.enabled is false", file=sys.stderr)
        return 1
    storage = None
    try:
        backend = str((cfg.get("storage") or {}).get("backend") or "sqlite").lower()
        if backend == "postgres":
            # The server keeps its data keys in Postgres; a local JSON file
            # would report a key nothing reads.
            from .pgstorage import open_storage
            storage = open_storage(cfg)
            cipher = storage.envelope
        else:
            cipher = EnvelopeCipher.from_config(enc_cfg)
        if args.action == "rotate":
            tenant = str(args.tenant or "default")
            key_id = cipher.rotate(tenant)
            print(json.dumps({"tenant": tenant, "active_key_id": key_id}))
            return 0
        store = cipher.store
        out = {
            "provider": getattr(cipher.provider, "key_prefix", None)
                        or type(cipher.provider).__name__,
            "tenants": {
                tenant: {
                    "active": store.active_key_id(tenant),
                    "keys": store.key_ids(tenant),
                }
                for tenant in store.tenants()
            },
        }
    except Exception as exc:
        print(f"keys: {exc}", file=sys.stderr)
        return 1
    finally:
        if storage is not None:
            storage.close()
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def _cmd_partitions(args) -> int:
    """Pre-create future monthly event partitions (maintenance DSN)."""
    from .pgstorage import ensure_partitions

    try:
        names = ensure_partitions(args.dsn, args.months)
    except Exception as exc:
        print(f"partitions: {exc}", file=sys.stderr)
        return 1
    print("\n".join(names))
    return 0


def _cmd_migrate(args) -> int:
    """Copy SQLite data into the enterprise PostgreSQL schema."""
    import json

    from . import config as config_mod
    from .envelope import EnvelopeCipher
    from .pgmigrate import migrate, verify

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    storage_cfg = cfg.get("storage", {})
    sqlite_path = args.sqlite or storage_cfg.get("path")
    enc_cfg = dict(storage_cfg.get("encryption") or {})
    if args.key_file:
        enc_cfg["key_file"] = args.key_file
    if args.key_store:
        enc_cfg["key_store"] = args.key_store
    if not sqlite_path or not enc_cfg.get("key_file") or not enc_cfg.get("key_store"):
        print("migrate: storage.path plus encryption key-file/key-store are required",
              file=sys.stderr)
        return 1
    enc_cfg["enabled"] = True
    try:
        cipher = EnvelopeCipher.from_config(enc_cfg)
        result = migrate(sqlite_path, args.dsn, cipher, dry_run=args.dry_run)
        out = {"counts": result}
        if args.verify and not args.dry_run:
            out["verify"] = verify(sqlite_path, args.dsn, cipher)
            if not out["verify"]["match"]:
                out["warning"] = "source and target counts differ"
    except Exception as exc:
        print(f"migrate: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def _cmd_export(args) -> int:
    """Stream stored events to JSONL, OpenSearch bulk, or Parquet."""
    import os
    from pathlib import Path

    from . import config as config_mod
    from .pgstorage import open_storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    storage = open_storage(cfg)
    try:
        counted = _write_export(
            storage, args.output, args.format, args.index,
            args.since, args.until, force=args.force)
    except Exception as exc:
        print(f"export failed: {exc}", file=sys.stderr)
        return 1
    storage.audit(
        os.environ.get("USER") or "cli", "export",
        target=str(args.output) if args.output else "stdout",
        detail={"format": args.format, "count": counted,
                "since": args.since, "until": args.until},
    )
    print(f"exported {counted} event(s) to {args.output or 'stdout'}",
          file=sys.stderr if args.output else sys.stdout)
    return 0


def _cmd_replica(args) -> int:
    """Pull events into a read-only replica (not a multi-writer cluster)."""
    import os
    from pathlib import Path

    from . import config as config_mod
    from .replica import ReplicaError, run as replica_run
    from .storage import Storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    token = args.token or os.environ.get("OCULI_REPLICA_TOKEN", "")
    if not token:
        print("replica: provide --token or OCULI_REPLICA_TOKEN", file=sys.stderr)
        return 1
    from .pgstorage import open_storage
    storage = open_storage(cfg)
    try:
        replica_run(storage, args.peer, token, interval=args.interval,
                    limit=args.limit, cafile=args.cafile,
                    allow_http=args.allow_http, once=args.once)
    except ReplicaError as exc:
        print(f"replica: {exc}", file=sys.stderr)
        return 1
    storage.audit(os.environ.get("USER") or "cli", "replica_pull",
                  target=args.peer,
                  detail={"once": bool(args.once), "limit": args.limit})
    return 0


def _cmd_archive(args) -> int:
    """Move hot events older than a cutoff into a cold archive file."""
    import os
    from datetime import datetime, timezone
    from pathlib import Path

    from . import config as config_mod
    from .storage import Storage

    try:
        cfg = config_mod.load(args.config)
    except Exception as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 1
    try:
        dt = datetime.fromisoformat(str(args.before).replace("Z", "+00:00"))
    except ValueError:
        print("archive: --before must be an ISO date/datetime", file=sys.stderr)
        return 1
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    before = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    from .pgstorage import open_storage
    storage = open_storage(cfg)
    count = storage.count_events_before(before)
    if not count:
        print(f"archive: no events older than {before}")
        return 0
    if args.dry_run:
        print(f"archive: would move {count} event(s) older than {before}")
        return 0
    if not args.yes:
        print(f"archive: {count} event(s) would be removed from hot storage; "
              "re-run with --yes", file=sys.stderr)
        return 2
    outdir = Path(args.output_dir).expanduser()
    outdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(outdir, 0o700)
    except OSError:
        pass
    stamp = before.replace("-", "").replace(":", "").replace("T", "-").replace("Z", "")
    out = outdir / f"events-before-{stamp}.{args.format}"
    try:
        written = _write_export(
            storage, out, args.format, "oculi-events",
            None, before, force=False)
    except Exception as exc:
        print(f"archive failed: {exc}", file=sys.stderr)
        return 1
    removed = storage.delete_events_before(before)
    storage.audit(
        os.environ.get("USER") or "cli", "archive",
        target=str(out),
        detail={"events": written, "removed": removed, "before": before,
                "format": args.format},
    )
    print(f"archived {written} event(s) to {out}; removed {removed} from hot storage")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oculi", description="Oculi SIEM",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "everyday:\n"
            "  oculi up       start the stack (auto-init on first run)\n"
            "  oculi status   is anything wrong? verdict plus what needs attention\n"
            "  oculi doctor   every check with full detail and next steps\n"
            "  oculi install  install and enable the systemd units\n"
            "\n"
            "exit: 0 ok, 1 a check failed; --strict also fails on warnings\n"
            "more: config, tls, maintenance, keys, migrate, export, archive,\n"
            "      replica, content, rules, rollup, partitions, user, report, geoip\n"
            "  oculi <command> --help for each"
        ))
    parser.add_argument("--version", action="version", version=f"oculi {__version__}")
    sub = parser.add_subparsers(dest="command", required=False)

    p_init = sub.add_parser("init", help=argparse.SUPPRESS)
    p_init.add_argument("--role", choices=["server", "agent"], required=True)
    p_init.add_argument("--config-dir", default=None)
    p_init.add_argument("--out", default=None, type=str)
    p_init.add_argument("--shared", action="store_true",
                        help="multi-user host: TLS Web + system browser trust (root)")
    p_init.add_argument("--system-trust", action="store_true",
                        help="install CA/browser policies system-wide (root)")
    p_init.add_argument("--no-browser-trust", action="store_true",
                        help="do not install CA trust into local browser stores")
    p_init.set_defaults(func=_cmd_init)

    p_server = sub.add_parser("server", help=argparse.SUPPRESS)
    p_server.add_argument("--config", default=_config_path())
    p_server.set_defaults(func=_cmd_server)

    p_agent = sub.add_parser("agent", help=argparse.SUPPRESS)
    p_agent.add_argument("--config", default=_config_path("agent.json"))
    p_agent.set_defaults(func=_cmd_agent)

    p_geo = sub.add_parser("geoip", help=argparse.SUPPRESS)
    p_geo.add_argument("action", choices=["fetch", "backfill"])
    p_geo.add_argument("--url", default=None)
    p_geo.add_argument("--out", default=None)
    p_geo.add_argument("--config", default=_config_path())
    p_geo.add_argument("--db", default=None, help="MMDB path (default: enrichment.geoip_db)")
    p_geo.add_argument("--since", default=None, help="only events at or after this ISO timestamp")
    p_geo.add_argument("--batch-size", type=int, default=2000)
    p_geo.add_argument("--tenant", default=None)
    p_geo.set_defaults(func=_cmd_geoip)

    p_up = sub.add_parser("up", help="one command: auto-init + start server + agent + Web")
    p_up.add_argument("--config-dir", default=None)
    p_up.add_argument("--server-config", default=None)
    p_up.add_argument("--agent-config", default=None)
    p_up.add_argument("--no-browser-trust", action="store_true",
                      help="skip local browser trust installation")
    p_up.set_defaults(func=_cmd_up)

    p_user = sub.add_parser("user", help=argparse.SUPPRESS)
    usub = p_user.add_subparsers(dest="action", required=True)
    for action, help_text in (("add", "create a local breakglass user"),
                              ("passwd", "change a password"),
                              ("token", "issue a persistent API token"),
                              ("revoke-token", "revoke persistent API tokens"),
                              ("mfa", "enroll or manage local TOTP MFA"),
                              ("disable", "disable an account"),
                              ("enable", "re-enable an account"),
                              ("unlock", "clear an SSO login lock"),
                              ("list", "list accounts")):
        p = usub.add_parser(action, help=help_text)
        p.add_argument("--users-file", default=None)
        p.add_argument("--config", default=_config_path(),
                       help="server config (default: discovered)")
        p.add_argument("--sso", action="store_true",
                       help="use Keycloak instead of local users")
        if action != "list":
            p.add_argument("--username", required=True)
        if action == "add":
            p.add_argument("--password", default=None)
            p.add_argument("--role", choices=["admin", "analyst", "viewer", "agent"],
                           default="viewer")
            p.add_argument("--tenant", default="default",
                           help="tenant identifier (default: default)")
            p.add_argument("--force", action="store_true",
                           help="replace an existing local account")
        if action == "passwd":
            p.add_argument("--password", default=None)
            p.add_argument("--revoke-tokens", action="store_true",
                           help="also revoke all persistent tokens for this user")
        if action == "revoke-token":
            p.add_argument("--token", default=None)
            p.add_argument("--all", dest="all_tokens", action="store_true")
        if action == "mfa":
            p.add_argument("--disable", dest="disable_mfa", action="store_true",
                           help="disable MFA for the user")
            p.add_argument("--yes", dest="assume_yes", action="store_true",
                           help="enable without the saved-codes confirmation")
            p.add_argument("--new-recovery", action="store_true",
                           help="replace recovery codes (MFA stays enabled)")
        p.set_defaults(func=_cmd_user)

    p_report = sub.add_parser("report", help=argparse.SUPPRESS)
    rsub = p_report.add_subparsers(dest="action", required=True)
    p_imp = rsub.add_parser("import", help="import a report/SBOM JSON file")
    p_imp.add_argument("--file", required=True)
    p_imp.add_argument("--name", default=None)
    p_imp.add_argument("--config", default=_config_path())
    p_imp.set_defaults(func=_cmd_report)
    p_lst = rsub.add_parser("list", help="list stored reports")
    p_lst.add_argument("--config", default=_config_path())
    p_lst.set_defaults(func=_cmd_report)

    p_config = sub.add_parser("config", help=argparse.SUPPRESS)
    csub = p_config.add_subparsers(dest="config_action", required=True)
    p_migrate = csub.add_parser("migrate", help="upgrade or roll back the config schema")
    p_migrate.add_argument("--config", default=_config_path())
    p_migrate.add_argument("--dry-run", action="store_true")
    p_migrate.add_argument("--rollback", action="store_true",
                           help="restore the latest pre-migration backup")
    p_migrate.set_defaults(func=_cmd_config)

    p_install = sub.add_parser(
        "install", help="install and enable the systemd units")
    p_install.add_argument("--config", default=_config_path())
    p_install.add_argument("--agent-config", default=None)
    p_install.add_argument("--unit-dir", default=None, help=argparse.SUPPRESS)
    p_install.add_argument("--dry-run", action="store_true")
    p_install.add_argument("--no-enable", action="store_true")
    p_install.add_argument("--start", action="store_true")
    p_install.add_argument("--uninstall", action="store_true")
    p_install.add_argument("--force", action="store_true",
                           help="replace units that oculi install did not write")
    p_install.set_defaults(func=_cmd_install)
    p_doctor = sub.add_parser(
        "doctor", help="check config, TLS, identity, services and storage")
    p_doctor.add_argument("--config", default=_config_path(),
                          help="config to check (default: discovered)")
    p_doctor.add_argument("--json", action="store_true",
                          help="machine-readable checks")
    p_doctor.add_argument("--strict", action="store_true",
                          help="treat warnings as a failing exit code")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_upgrade = sub.add_parser("upgrade", help=argparse.SUPPRESS)
    p_upgrade.add_argument("--config", default=_config_path())
    p_upgrade.add_argument("--dry-run", action="store_true")
    p_upgrade.add_argument("--restart", action="store_true",
                           help="restart the user units afterwards")
    p_upgrade.set_defaults(func=_cmd_upgrade)

    p_demo = sub.add_parser("demo", help="run a throwaway instance with sample data")
    p_demo.add_argument("--dir", default=None,
                        help="demo directory (default: ~/.local/share/oculi-demo)")
    p_demo.add_argument("--port", type=int, default=7800,
                        help="Web UI port for the demo (default: 7800)")
    p_demo.add_argument("--no-start", action="store_true",
                        help="seed the data but do not start the server")
    p_demo.add_argument("--clear", action="store_true",
                        help="delete the demo directory and exit")
    p_demo.set_defaults(func=_cmd_demo)

    p_help = sub.add_parser("help", help="list commands (--all includes advanced)")
    p_help.add_argument("--all", action="store_true",
                        help="include commands hidden from the first screen")
    p_help.set_defaults(func=_cmd_help, parser=parser)

    p_status = sub.add_parser(
        "status", help="show server health and storage status")
    p_status.add_argument("--config", default=_config_path(),
                          help="config to check (default: discovered)")
    p_status.add_argument("--verbose", action="store_true",
                          help="print every check, not just what needs attention")
    p_status.add_argument("--json", action="store_true",
                          help="machine-readable checks")
    p_status.add_argument("--quiet", action="store_true",
                          help="print nothing; use the exit code")
    p_status.add_argument("--strict", action="store_true",
                          help="treat warnings as a failing exit code")
    p_status.set_defaults(func=_cmd_status)

    p_content = sub.add_parser("content", help=argparse.SUPPRESS)
    csub = p_content.add_subparsers(dest="content_action", required=True)
    p_cverify = csub.add_parser("verify", help=argparse.SUPPRESS)
    p_cverify.add_argument("--pack", required=True,
                           help="directory containing pack.json")
    p_cverify.add_argument("--public-key", default=None,
                           help="Ed25519 PEM public key for pack.json.sig")
    p_cverify.add_argument("--json", action="store_true")
    p_cverify.set_defaults(func=_cmd_content)

    p_cinstall = csub.add_parser("install", help=argparse.SUPPRESS)
    p_cinstall.add_argument("--pack", required=True,
                            help="directory containing pack.json")
    p_cinstall.add_argument("--public-key", default=None,
                            help="Ed25519 PEM public key for pack.json.sig")
    p_cinstall.add_argument("--config", default=_config_path())
    p_cinstall.add_argument("--actor", default=None)
    p_cinstall.add_argument("--replace", action="store_true",
                            help="replace the same pack version with a "
                                 "corrected digest")
    p_cinstall.add_argument("--json", action="store_true")
    p_cinstall.set_defaults(func=_cmd_content)

    p_cstatus = csub.add_parser("status", help=argparse.SUPPRESS)
    p_cstatus.add_argument("--config", default=_config_path())
    p_cstatus.add_argument("--json", action="store_true")
    p_cstatus.set_defaults(func=_cmd_content)

    p_crollback = csub.add_parser("rollback", help=argparse.SUPPRESS)
    p_crollback.add_argument("--name", required=True,
                             help="pack name, e.g. wyrmwood-sigma")
    p_crollback.add_argument("--version", required=True,
                             help="installed version to activate")
    p_crollback.add_argument("--config", default=_config_path())
    p_crollback.add_argument("--actor", default=None)
    p_crollback.add_argument("--json", action="store_true")
    p_crollback.set_defaults(func=_cmd_content)

    p_rules = sub.add_parser("rules", help=argparse.SUPPRESS)
    rsub = p_rules.add_subparsers(dest="rules_action", required=True)
    p_rtest = rsub.add_parser("test", help="replay stored events (no writes)")
    p_rtest.add_argument("--config", default=_config_path())
    p_rtest.add_argument("--limit", type=int, default=20000,
                         help="maximum events; 0 means all retained events")
    p_rtest.add_argument("--since", default=None,
                         help="inclusive RFC3339 lower bound")
    p_rtest.add_argument("--until", default=None,
                         help="inclusive RFC3339 upper bound")
    p_rtest.add_argument("--batch-size", type=int, default=2000,
                         help="streaming batch size (max 10000)")
    p_rtest.add_argument("--json", action="store_true")
    p_rtest.set_defaults(func=_cmd_rules)

    p_tls = sub.add_parser("tls", help=argparse.SUPPRESS)
    p_tls.add_argument("action", choices=["fingerprint", "trust", "pin", "rotate"])
    p_tls.add_argument("--config", default=_config_path())
    p_tls.add_argument("--system", action="store_true",
                       help="install/refresh CA and browser policies for all users (root)")
    p_tls.add_argument("--yes", action="store_true",
                       help="confirm CA rotation")
    p_tls.add_argument("--agent-config", default=None,
                       help="update this agent config's CA pin during rotation")
    p_tls.add_argument("--no-browser-trust", action="store_true",
                       help="do not update browser trust during rotation")
    p_tls.set_defaults(func=_cmd_tls)

    p_maint = sub.add_parser("maintenance", help=argparse.SUPPRESS)
    msub = p_maint.add_subparsers(dest="action", required=True)
    m_on = msub.add_parser("on")
    m_on.add_argument("--reason", default="")
    m_on.add_argument("--actor", default="")
    m_on.set_defaults(func=_cmd_maintenance)
    m_off = msub.add_parser("off")
    m_off.set_defaults(func=_cmd_maintenance)
    m_status = msub.add_parser("status")
    m_status.set_defaults(func=_cmd_maintenance)

    p_rollup = sub.add_parser("rollup", help=argparse.SUPPRESS)
    p_rollup.add_argument("--config", default=_config_path())
    p_rollup.add_argument("--full", action="store_true",
                          help="rebuild from the first retained event")
    p_rollup.set_defaults(func=_cmd_rollup)

    p_backup = sub.add_parser("backup", help="write a consistent database backup")
    p_backup.add_argument("--config", default=_config_path())
    p_backup.add_argument(
        "--out", default=None,
        help="file, or directory (default: ~/.local/state/oculi/backups)")
    p_backup.add_argument("--force", action="store_true",
                          help="replace an existing backup file")
    p_backup.add_argument("--keep", type=int, default=0, metavar="N",
                          help="keep only the newest N backups in the directory")
    p_backup.set_defaults(func=_cmd_backup)

    p_restore = sub.add_parser("restore", help="restore a verified database backup")
    p_restore.add_argument("--config", default=_config_path())
    p_restore.add_argument("--from", dest="from_path", required=True)
    p_restore.add_argument("--yes", action="store_true",
                           help="confirm replacement; stop oculi-server first")
    p_restore.set_defaults(func=_cmd_restore)

    p_keys = sub.add_parser("keys", help=argparse.SUPPRESS)
    ksub = p_keys.add_subparsers(dest="action", required=True)
    p_kstatus = ksub.add_parser("status", help="list tenant key ids")
    p_kstatus.add_argument("--config", default=_config_path())
    p_kstatus.set_defaults(func=_cmd_keys)
    p_krotate = ksub.add_parser("rotate", help="generate a new active tenant DEK")
    p_krotate.add_argument("--config", default=_config_path())
    p_krotate.add_argument("--tenant", default="default")
    p_krotate.set_defaults(func=_cmd_keys)

    p_partitions = sub.add_parser("partitions", help=argparse.SUPPRESS)
    psub = p_partitions.add_subparsers(dest="action", required=True)
    p_ensure = psub.add_parser("ensure", help="create future monthly partitions")
    p_ensure.add_argument("--dsn", required=True,
                          help="maintenance/admin PostgreSQL DSN")
    p_ensure.add_argument("--months", type=int, default=3)
    p_ensure.set_defaults(func=_cmd_partitions)

    p_migrate = sub.add_parser("migrate", help=argparse.SUPPRESS)
    msub = p_migrate.add_subparsers(dest="action", required=True)
    p_pg = msub.add_parser("postgres", help="migrate events/cases/audit to PostgreSQL")
    p_pg.add_argument("--config", default=_config_path())
    p_pg.add_argument("--dsn", required=True,
                      help="PostgreSQL DSN (use the admin role for migration)")
    p_pg.add_argument("--sqlite", default=None,
                      help="source database; defaults to storage.path")
    p_pg.add_argument("--key-file", default=None,
                      help="envelope KEK file; defaults to storage.encryption")
    p_pg.add_argument("--key-store", default=None,
                      help="wrapped tenant key store; defaults to storage.encryption")
    p_pg.add_argument("--dry-run", action="store_true")
    p_pg.add_argument("--verify", action="store_true",
                      help="compare source/target counts and decrypt a sample")
    p_pg.set_defaults(func=_cmd_migrate)

    p_export = sub.add_parser("export", help=argparse.SUPPRESS)
    p_export.add_argument("--config", default=_config_path())
    p_export.add_argument("--output", default=None, help="file path; default stdout")
    p_export.add_argument("--format", choices=["jsonl", "bulk", "parquet"],
                          default="jsonl")
    p_export.add_argument("--index", default="oculi-events",
                          help="OpenSearch index name for --format bulk")
    p_export.add_argument("--since", default=None,
                          help="inclusive RFC3339 lower bound")
    p_export.add_argument("--until", default=None,
                          help="inclusive RFC3339 upper bound")
    p_export.add_argument("--force", action="store_true",
                          help="replace an existing output file")
    p_export.set_defaults(func=_cmd_export)

    p_archive = sub.add_parser("archive", help=argparse.SUPPRESS)
    p_archive.add_argument("--config", default=_config_path())
    p_archive.add_argument("--before", required=True,
                           help="ISO cutoff; older events are archived")
    p_archive.add_argument("--output-dir", required=True)
    p_archive.add_argument("--format", choices=["jsonl", "parquet"],
                           default="jsonl")
    p_archive.add_argument("--dry-run", action="store_true")
    p_archive.add_argument("--yes", action="store_true",
                           help="confirm removal from hot storage")
    p_archive.set_defaults(func=_cmd_archive)

    p_replica = sub.add_parser("replica", help=argparse.SUPPRESS)
    p_replica.add_argument("--config", default=_config_path())
    p_replica.add_argument("--peer", required=True,
                           help="primary base URL, e.g. https://primary:6969")
    p_replica.add_argument("--token", default=None,
                           help="bearer token (or OCULI_REPLICA_TOKEN)")
    p_replica.add_argument("--interval", type=float, default=10)
    p_replica.add_argument("--limit", type=int, default=1000)
    p_replica.add_argument("--cafile", default=None,
                           help="CA bundle for the primary's TLS certificate")
    p_replica.add_argument("--allow-http", action="store_true",
                           help="allow loopback HTTP only (explicit)")
    p_replica.add_argument("--once", action="store_true")
    p_replica.set_defaults(func=_cmd_replica)

    # Keep the first screen small: the everyday and maintenance commands are
    # listed, everything else stays callable and is described in the epilog
    # and docs/REFERENCE.md.
    public = ("up", "install", "doctor", "demo", "help", "status", "backup",
              "restore")
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            action._choices_actions = [
                item for item in action._choices_actions
                if getattr(item, "dest", None) in public
            ]
            action.metavar = "{" + ",".join(
                item.dest for item in action._choices_actions) + "}"
    return parser


def _cmd_help(args) -> int:
    parser = getattr(args, "parser", None)
    if parser is None:
        return 0
    parser.print_help()
    if getattr(args, "all", False):
        sub = next((action for action in parser._actions
                    if isinstance(action, argparse._SubParsersAction)), None)
        if sub:
            print("\nall commands:")
            for name in sorted(sub._name_parser_map):
                print(f"  {name}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
