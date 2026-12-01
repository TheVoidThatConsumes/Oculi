"""``ocelli server`` — the retention/correlation/UI role.

TLS HTTP server backed by SQLite. Endpoints:

- ``GET  /``                serve the bundled Gossamer Web dashboard (same-origin)
- ``GET  /health``          liveness + event counts
- ``GET  /counts``          event_type histogram
- ``GET  /events``          query stored events (event_type/source/host/since/
  until/q full-text/limit)
- ``POST /ingest``          accept one event, or a JSON array
- ``POST /auth/login``      {username,password} -> {token}
- ``POST /auth/logout``
- ``GET  /api/searches``     list saved searches
- ``POST /api/searches``     save a search
- ``DELETE /api/searches/<id>``
- ``GET  /stream``          Server-Sent Events push of new events

Default bind is loopback. TLS + optional mTLS. RBAC when users are configured.

Retention (`retention_days`) is enforced automatically on a schedule.
Correlation rules (Sigma-shaped + built-in matcher) generate new `alert`
events. Offline GeoIP enrichment is applied when `geoip2` + a local MMDB exist.
"""
from __future__ import annotations

import json
import os
import queue
import ssl
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import config
from . import mitre
from . import sbom
from .schema import validate_event, ValidationError
from .storage import Storage
from .auth import Auth, RateLimiter
from .correlate import Correlator
from .enrich import enrich
from .alerting import emit as emit_alert
from . import sigma as sigma_engine

WEB_DIR = Path(__file__).parent / "web"   # resolved at runtime from gossamer-suite
STATIC_DIR = WEB_DIR / "static"
DASHBOARD = WEB_DIR / "dashboard.html"


def resolve_web_dir(cfg: dict | None = None) -> Path:
    """Resolve the Gossamer Web assets (owned by gossamer-suite).

    Web ships as the tiny ``gossamer-web`` package, so Ocelli can pull in the
    UI without the suite CLI or any suite member. Resolution order:
    config ``web.dir`` -> ``OCELLI_WEB_DIR`` -> installed ``gossamer-web`` ->
    legacy installed ``gossamer`` sibling ``web/`` -> dev source checkout ->
    local fallback.
    """
    cfg = cfg or {}
    here = Path(__file__).resolve()
    cands = []
    wd = (cfg.get("web") or {}).get("dir")
    if wd:
        cands.append(Path(wd).expanduser())
    env = os.environ.get("OCELLI_WEB_DIR")
    if env:
        cands.append(Path(env).expanduser())
    try:
        import gossamer_web  # the assets-only package (pip install gossamer-web)
        cands.append(Path(gossamer_web.WEB_DIR))
    except Exception:
        pass
    try:
        import gossamer  # legacy: suite installed with a sibling web/
        cands.append(Path(gossamer.__file__).resolve().parent.parent / "web")
    except Exception:
        pass
    # working from the Ocelli source checkout next to gossamer-suite
    cands.append(here.parent.parent.parent / "gossamer-suite" / "packages"
                 / "gossamer-web" / "gossamer_web" / "assets")
    cands.append(here.parent / "web")
    for c in cands:
        if (c / "dashboard.html").exists():
            return c
    return here.parent / "web"
_MIME = {".js": "application/javascript", ".css": "text/css", ".json": "application/json",
         ".svg": "image/svg+xml", ".html": "text/html; charset=utf-8", ".map": "application/json"}


def _normalize_ts(ts):
    """Return an RFC3339 UTC timestamp (Z) or the original value."""
    if not isinstance(ts, str) or not ts:
        return ts
    s = ts.strip()
    if s.endswith("Z"):
        try:
            datetime.fromisoformat(s[:-1] + "+00:00")
            return s
        except ValueError:
            return ts
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return ts
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    out = dt.astimezone(timezone.utc)
    timespec = "microseconds" if out.microsecond else "seconds"
    return out.isoformat(timespec=timespec).replace("+00:00", "Z")


class _Handler(BaseHTTPRequestHandler):
    server_version = "Ocelli/0.2"

    storage: Storage
    auth: Auth
    correlator: Correlator
    geoip_db: str | None = None
    cors: bool = False
    alerting_cfg: dict | None = None
    alerting_dir: Path | None = None
    sigma_rules: list | None = None
    mitre_map: list | None = None
    tls: bool = False
    started_at: float = 0.0
    ingest_stats: dict = {"accepted": 0, "rejected": 0, "alerts_generated": 0,
                          "last_reject": None, "last_reject_at": None}
    recent_rejects: list = []
    login_limiter: RateLimiter | None = None
    last_reject_alert_at: float = 0.0
    _ingest_lock = threading.Lock()

    # ---- output helpers ----
    def _json(self, code: int, obj: dict, headers: dict | None = None) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _cors(self) -> None:
        # CORS is OFF by default: the dashboard is served same-origin. Enable
        # `server.cors` only for a deliberately cross-origin deployment.
        if self.cors:
            self.send_header("Access-Control-Allow-Origin", "*")

    def _html(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_dashboard(self) -> None:
        if not DASHBOARD.exists():
            self._html(200, (
                "<!doctype html><meta charset=utf-8><body style=\"font-family:system-ui;"
                "background:#14171c;color:#dfe5ef;padding:40px\"><h2>Web is provided by gossamer-suite</h2>"
                "<p>Ocelli uses Web from the Gossamer suite. Install gossamer-suite, set "
                "<code>web.dir</code> in the server config, or export <code>OCELLI_WEB_DIR</code>.</p>"
                "</body>").encode())
            return
        body = DASHBOARD.read_bytes()
        # Brand the generic Gossamer Web shell for this server without forking
        # the shared gossamer-web assets.
        body = body.replace(b"<title>Web</title>", "<title>Ocelli · SIEM</title>".encode())
        body = body.replace(b'<div class="logo">Web</div>', b'<div class="logo">Ocelli</div>')
        self._html(200, body)

    # ---- auth ----
    def _token(self) -> str | None:
        h = self.headers.get("Authorization", "")
        if h.lower().startswith("bearer "):
            return h[7:].strip()
        # Browser session cookie (lets EventSource and window.open work).
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "ocelli_session" and value:
                return value
        # Explicit query token (tools that cannot set headers).
        qs = parse_qs(urlparse(self.path).query)
        return qs.get("token", [None])[0] or None

    def _ok(self, action: str) -> bool:
        return self.auth.authorized(self._token(), action)

    # ---- routing ----
    def _serve_static(self, rel: str) -> None:
        # safe join inside WEB_DIR (no traversal)
        target = (STATIC_DIR / rel).resolve()
        if STATIC_DIR.resolve() not in target.parents and target != STATIC_DIR.resolve():
            self._json(404, {"error": "not found"}); return
        if not target.is_file():
            self._json(404, {"error": "not found"}); return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", _MIME.get(target.suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache, must-revalidate")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            self._serve_dashboard()
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return
        if path == "/health":
            self._json(200, {"status": "ok", "counts": self.storage.counts(),
                             "auth_enforced": self.auth.enforced})
            return
        if path == "/auth/me":
            if not self.auth.enforced:
                self._json(200, {"username": "local", "role": "admin", "enforced": False})
                return
            session = self.auth.session(self._token())
            if not session:
                self._json(401, {"error": "unauthorized"})
                return
            self._json(200, {"username": session["username"], "role": session["role"],
                             "enforced": True})
            return

        if path == "/tabs":
            self._json(200, {"tabs": self._tabs()})
            return

        if not self._ok("read"):
            self._json(401, {"error": "unauthorized"})
            return

        if path == "/counts":
            self._json(200, {"counts": self.storage.counts()})
        elif path == "/events":
            qs = parse_qs(urlparse(self.path).query)
            events = self.storage.query(
                event_type=qs.get("event_type", [None])[0],
                source=qs.get("source", [None])[0],
                host=qs.get("host", [None])[0],
                since=qs.get("since", [None])[0],
                until=qs.get("until", [None])[0],
                q=qs.get("q", [None])[0],
                limit=int(qs.get("limit", ["100"])[0]),
            )
            self._json(200, {"events": events})
        elif path == "/stream":
            self._sse()
        elif path == "/api/searches":
            self._json(200, {"searches": self.storage.list_saved_searches()})
        elif path == "/api/report":
            self._serve_report()
        elif path == "/api/cases":
            self._json(200, {"cases": self.storage.cases()})
        elif path == "/api/mitre":
            self._json(200, mitre.aggregate(self.storage.alert_events(), self.mitre_map))
        elif path == "/api/status":
            self._json(200, self._status())
        elif path == "/api/alerts":
            self._json(200, self.storage.alert_summary())
        elif path == "/api/reports":
            self._json(200, {"reports": self.storage.list_reports()})
        elif path == "/api/reports/diff":
            qs = parse_qs(urlparse(self.path).query)
            try:
                base = int(qs.get("base", ["0"])[0])
                target = int(qs.get("target", ["0"])[0])
            except ValueError:
                self._json(400, {"error": "bad ids"}); return
            diff = self.storage.report_diff(base, target)
            if diff is None:
                self._json(404, {"error": "report not found"})
            else:
                self._json(200, diff)
        elif path.startswith("/api/reports/"):
            try:
                rid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            rep = self.storage.get_report(rid)
            if rep is None:
                self._json(404, {"error": "not found"})
            else:
                self._json(200, rep)
        elif path == "/api/fields":
            self._json(200, {"fields": self.storage.discover_fields()})
        elif path == "/api/objects":
            qs = parse_qs(urlparse(self.path).query)
            self._json(200, {"objects": self.storage.list_objects(qs.get("type", [None])[0])})
        elif path.startswith("/api/objects/"):
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            obj = self.storage.get_object(oid)
            if obj is None:
                self._json(404, {"error": "not found"})
            else:
                self._json(200, obj)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path

        if path == "/api/search":
            if not self._ok("read"):
                self._json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return
            import json as _j
            body = body if isinstance(body, dict) else {}
            res = self.storage.search(
                q=body.get("q"), event_type=body.get("event_type"),
                event_types=body.get("event_types"),
                source=body.get("source"), host=body.get("host"),
                since=body.get("since"), until=body.get("until"),
                size=int(body.get("size", 50)), offset=int(body.get("offset", 0)),
                sort=body.get("sort", "ts"), order=body.get("order", "desc"),
                aggs=body.get("aggs"), interval=int(body.get("interval", 60)),
                filters=body.get("filters"),
            )
            self._json(200, res)
            return

        if path == "/auth/login":
            self._login()
            return
        if path == "/auth/logout":
            self.auth.logout(self._token() or "")
            self._json(200, {"status": "ok"},
                       {"Set-Cookie": "ocelli_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                                      + ("; Secure" if self.tls else "")})
            return

        if path == "/ingest":
            if not self._ok("ingest"):
                self._json(401, {"error": "unauthorized"})
                return
            self._ingest()
            return

        if path.startswith("/api/cases/"):
            if not self._ok("alert_ack"):
                self._json(401, {"error": "unauthorized"}); return
            case_id = path.rsplit("/", 1)[1][:64]
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            try:
                state = self.storage.set_case_state(
                    case_id, body.get("status"), body.get("assignee"), body.get("note"))
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._json(200, state); return

        if path.startswith("/api/alerts/"):
            if not self._ok("alert_ack"):
                self._json(401, {"error": "unauthorized"}); return
            try:
                eid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            try:
                state = self.storage.set_alert_state(
                    eid, body.get("status"), body.get("assignee"), body.get("note"))
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._json(200, state); return

        if path == "/api/reports":
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            report = body.get("report") if isinstance(body, dict) and "report" in body else body
            if not isinstance(report, dict):
                self._json(400, {"error": "report object required"}); return
            report = sbom.normalize(report)
            rid = self.storage.save_report(report, body.get("name") if isinstance(body, dict) else None)
            self._json(200, {"id": rid}); return

        if path == "/api/objects":
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            oid = self.storage.save_object(body.get("type", "dashboard"), body.get("name", "untitled"), body.get("payload", {}))
            self._json(200, {"id": oid})
            return

        if path == "/api/searches":
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return
            name = body.get("name", "untitled")
            query = body.get("query", "")
            sid = self.storage.save_search(name, query)
            self._json(200, {"id": sid})
            return

        self._json(404, {"error": "not found"})

    def do_PUT(self):  # noqa: N802
        path = urlparse(self.path).path
        if path.startswith("/api/objects/"):
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"}); return
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            self._json(200, {"updated": self.storage.update_object(oid, body.get("payload"), body.get("name"))})
            return
        self._json(404, {"error": "not found"})

    def do_DELETE(self):  # noqa: N802
        path = urlparse(self.path).path
        if path.startswith("/api/objects/"):
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"}); return
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            self._json(200, {"removed": self.storage.delete_object(oid)})
            return
        if path.startswith("/api/reports/"):
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"}); return
            try:
                rid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            self._json(200, {"removed": self.storage.delete_report(rid)}); return
        if path.startswith("/api/searches/"):
            if not self._ok("save_search"):
                self._json(401, {"error": "unauthorized"})
                return
            try:
                sid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"})
                return
            self._json(200, {"removed": self.storage.delete_saved_search(sid)})
            return
        self._json(404, {"error": "not found"})

    # ---- handlers ----
    def _login(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"})
            return
        username = str(body.get("username", ""))
        ip = self.client_address[0] if self.client_address else "?"
        keys = (f"ip:{ip}", f"user:{ip}|{username.lower()}")
        limiter = self.login_limiter or RateLimiter()
        for key in keys:
            allowed, retry = limiter.allow(key)
            if not allowed:
                self._json(429, {"error": "too many login attempts", "retry_after": retry},
                           {"Retry-After": str(retry)})
                return
        token = self.auth.authenticate(username, body.get("password", ""))
        if not token:
            for key in keys:
                limiter.fail(key)
            self._json(401, {"error": "invalid credentials"})
            return
        for key in keys:
            limiter.reset(key)
        session = self.auth.session(token) or {}
        self._json(
            200,
            {"token": token, "username": session.get("username"),
             "role": session.get("role")},
            {"Set-Cookie": f"ocelli_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"
                           + ("; Secure" if self.tls else "")},
        )

    def _ingest(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"})
            return

        events = payload if isinstance(payload, list) else [payload]
        accepted, rejected, generated = 0, [], 0
        reject_records = []

        for ev in events:
            if isinstance(ev, dict):
                ev["timestamp"] = _normalize_ts(ev.get("timestamp"))
            try:
                validate_event(ev)
            except (ValidationError, TypeError) as exc:
                rejected.append({"error": str(exc)})
                rec = {
                    "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "error": str(exc)[:300],
                    "event_type": ev.get("event_type") if isinstance(ev, dict) else type(ev).__name__,
                    "source": ev.get("source") if isinstance(ev, dict) else None,
                    "host": ev.get("host") if isinstance(ev, dict) else None,
                }
                reject_records.append(rec)
                continue

            # enrichment (offline GeoIP; no-op if unavailable)
            ev = enrich(ev, self.geoip_db)
            if ev.get("event_type") == "alert":
                # Normalise the display/filter severity once, at ingest, so the
                # table, KPIs and filters all agree (metadata labels can be
                # "Informational"/"Unknown", not just numbers).
                try:
                    a = (ev.get("data") or {}).get("alert") or {}
                    ev.setdefault("data", {}).setdefault("alert", {})["severity_label"] = self.storage._sev(a)
                except Exception:
                    pass
            self.storage.insert(ev)
            accepted += 1

            # correlation -> generated alerts
            for alert in self.correlator.evaluate(ev):
                try:
                    validate_event(alert)
                    self.storage.insert(alert)
                    generated += 1
                    emit_alert(alert, self.alerting_cfg or {}, self.alerting_dir)
                except ValidationError:
                    pass

            # Sigma detection rules -> generated alerts
            for rule in (self.sigma_rules or []):
                try:
                    if sigma_engine.evaluate(rule, ev):
                        sa = sigma_engine.to_alert(rule, ev)
                        validate_event(sa)
                        self.storage.insert(sa)
                        generated += 1
                        emit_alert(sa, self.alerting_cfg or {}, self.alerting_dir)
                except (ValidationError, Exception):
                    pass

        last = reject_records[-1] if reject_records else None
        if reject_records:
            for rec in reject_records:
                self.storage.record_reject(rec)
            # Data-quality alert, throttled per server process. Generated alerts
            # are stored even when external alerting is disabled.
            now = time.time()
            if now - getattr(type(self), "last_reject_alert_at", 0.0) >= 60:
                try:
                    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
                    dq = {
                        "event_type": "alert", "timestamp": ts,
                        "source": "ocelli-ingest", "host": (last or {}).get("host") or "ocelli",
                        "data": {
                            "alert": {
                                "signature_id": 990001,
                                "signature": "Ingest rejected events (data quality)",
                                "category": "data-quality", "severity": 3,
                                "severity_label": "MEDIUM",
                                "metadata": {"signature_severity": ["Medium"],
                                             "ocelli_rule": ["DQ-REJECT"]},
                            },
                            "ingest": {"rejected": len(reject_records),
                                       "sample": (last or {}).get("error")},
                        },
                    }
                    validate_event(dq)
                    self.storage.insert(dq)
                    generated += 1
                    emit_alert(dq, self.alerting_cfg or {}, self.alerting_dir)
                    type(self).last_reject_alert_at = now
                except Exception:
                    pass
        self.storage.bump_ingest(
            accepted, len(rejected), generated,
            (last or {}).get("error"), (last or {}).get("time"),
        )
        self._json(200, {"accepted": accepted, "rejected": rejected, "alerts_generated": generated})

    def _status(self) -> dict:
        from . import __version__
        host, port = self.server.server_address[:2]
        ingest = self.storage.ingest_stats()
        ingest["recent_rejects"] = self.storage.recent_rejects(100)
        return {
            "version": __version__,
            "status": "ok",
            "uptime_seconds": int(time.time() - self.started_at) if self.started_at else 0,
            "counts": self.storage.counts(),
            "sources": self.storage.source_health(),
            "ingest": ingest,
            "config": {
                "listen": f"{host}:{port}",
                "tls": bool(self.tls),
                "auth_enforced": self.auth.enforced,
                "retention_days": self.storage.retention_days,
                "geoip": bool(self.geoip_db and Path(self.geoip_db).exists()),
                "sigma_rules": len(self.sigma_rules or []),
                "correlation_rules": len(self.correlator.rules),
                "database": str(self.storage.path),
                "web_dir": str(WEB_DIR),
            },
        }

    def _tabs(self) -> list[dict]:
        """Dynamic tabs. NO default tab.

        Ocelli is an SIEM with its own unique tab and CANNOT surface supply-
        chain findings. Supply-chain findings belong to gossamer-suite's own
        bundled Web, not Ocelli. Tools installed with no bundled Web get no tab.
        If Web is loaded with no tool requiring it, the UI shows blank +
        helpful install text (handled in the frontend).
        """
        return [{"id": "ocelli", "label": "Ocelli", "view": "siem",
                 "kind": "siem", "data": "/events"}]

    def _serve_report(self) -> None:
        from html import escape
        qs = parse_qs(urlparse(self.path).query)
        fmt = (qs.get("format", ["html"])[0] or "html").lower()
        q = qs.get("q", [None])[0]
        since = qs.get("since", [None])[0]
        until = qs.get("until", [None])[0]
        et = qs.get("event_type", [None])[0]
        aggs = [
            {"name": "by_type", "type": "terms", "field": "event_type", "size": 20},
            {"name": "by_source", "type": "terms", "field": "data.src_ip", "size": 10},
            {"name": "by_alert", "type": "terms", "field": "data.alert.signature", "size": 10},
            {"name": "src_card", "type": "cardinality", "field": "data.src_ip"},
            {"name": "host_card", "type": "cardinality", "field": "host"},
        ]
        res = self.storage.search(q=q, event_type=et, since=since, until=until, size=1, aggs=aggs)
        cases = self.storage.cases()
        sevcount = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for c in cases:
            sevcount[c["severity"]] = sevcount.get(c["severity"], 0) + 1
        report = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "window": {"since": since, "until": until, "q": q, "event_type": et},
            "summary": {
                "events": res["total"],
                "sources": res["aggregations"]["src_card"]["value"],
                "hosts": res["aggregations"]["host_card"]["value"],
                "cases": len(cases),
                "severity_cases": sevcount,
            },
            "by_type": res["aggregations"]["by_type"]["buckets"],
            "by_source": res["aggregations"]["by_source"]["buckets"],
            "by_alert": res["aggregations"]["by_alert"]["buckets"],
            "cases": [{"title": c["title"], "host": c["host"], "severity": c["severity"],
                       "count": c["count"], "first": c["first"], "last": c["last"]} for c in cases],
        }
        if fmt == "json":
            self._json(200, report)
            return
        e = escape
        def bars(items):
            if not items:
                return "<p class=dim>none</p>"
            mx = max(1, max(i["count"] for i in items))
            return "".join(
                f"<div class=bar><span class=nm>{e(str(i['key']))}</span>"
                f"<span class=tk><span class=fl style='width:{round(i['count']/mx*100)}%'></span></span>"
                f"<span class=vl>{i['count']}</span></div>" for i in items)
        rows_cases = "".join(
            f"<tr><td><span class='sev s-{e(c['severity'])}'>{e(c['severity'])}</span></td>"
            f"<td>{e(c['title'])}</td><td>{e(c['host'])}</td><td>{c['count']}</td>"
            f"<td>{e(c['first'] or '')}</td><td>{e(c['last'] or '')}</td></tr>" for c in report["cases"]) or "<tr><td colspan=6 class=dim>none</td></tr>"
        sev = report["summary"]["severity_cases"]
        html = f"""<!doctype html><html><head><meta charset=utf-8><title>Ocelli — Security Report</title>
<style>
body{{font-family:Inter,system-ui,-apple-system,'Segoe UI',Arial,sans-serif;color:#1b1f27;background:#fff;margin:0;padding:32px;}}
h1{{font-size:22px;margin:0 0 4px;}} .sub{{color:#5b6472;font-size:12px;margin-bottom:20px;}}
.cards{{display:flex;gap:12px;margin:18px 0;flex-wrap:wrap;}}
.card{{border:1px solid #d7dce5;border-radius:6px;padding:12px 16px;min-width:120px;}}
.card .l{{font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;color:#6b7280;}}
.card .v{{font-size:24px;font-weight:700;}}
h2{{font-size:13px;letter-spacing:.05em;text-transform:uppercase;color:#6b7280;margin:26px 0 8px;border-bottom:1px solid #e3e7ee;padding-bottom:4px;}}
table{{width:100%;border-collapse:collapse;font-size:12px;}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #eef1f5;}}
th{{color:#6b7280;font-weight:600;}}
.sev{{padding:1px 7px;border-radius:3px;font-size:10px;font-weight:700;}}
.s-CRITICAL{{background:#fbe9e7;color:#b23b2e;}} .s-HIGH{{background:#fdf0e3;color:#a15a12;}} .s-MEDIUM{{background:#fbf6d9;color:#8a6d0b;}} .s-LOW{{background:#e8f5ef;color:#1f7a5a;}} .s-INFO{{background:#e8effa;color:#2c5c9c;}}
.bar{{display:flex;align-items:center;gap:8px;margin:3px 0;font-size:12px;}} .nm{{width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}} .tk{{flex:1;height:9px;background:#eef1f5;border-radius:2px;overflow:hidden;}} .fl{{display:block;height:100%;background:#3f76c9;}} .vl{{width:40px;text-align:right;}}
.dim{{color:#8a93a2;}}
@media print{{body{{padding:0;}} .card{{break-inside:avoid;}}}}
</style></head><body>
<h1>Ocelli — Security Report</h1>
<div class=sub>Generated {e(report['generated_at'])} · window {e(str(since or 'all'))} → {e(str(until or 'now'))}{(' · q='+e(q)) if q else ''}</div>
<div class=cards>
  <div class=card><div class=l>Events</div><div class=v>{report['summary']['events']}</div></div>
  <div class=card><div class=l>Sources</div><div class=v>{report['summary']['sources']}</div></div>
  <div class=card><div class=l>Hosts</div><div class=v>{report['summary']['hosts']}</div></div>
  <div class=card><div class=l>Cases</div><div class=v>{report['summary']['cases']}</div></div>
  <div class=card><div class=l>Critical cases</div><div class=v>{sev.get('CRITICAL',0)}</div></div>
  <div class=card><div class=l>High cases</div><div class=v>{sev.get('HIGH',0)}</div></div>
</div>
<h2>Events by type</h2>{bars(report['by_type'])}
<h2>Top sources</h2>{bars(report['by_source'])}
<h2>Top alert signatures</h2>{bars(report['by_alert'])}
<h2>Cases</h2>
<table><thead><tr><th>Severity</th><th>Case</th><th>Host</th><th>Alerts</th><th>First</th><th>Last</th></tr></thead><tbody>{rows_cases}</tbody></table>
</body></html>"""
        self._html(200, html.encode())

    def _sse(self) -> None:
        q = self.storage.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            while True:
                try:
                    ev = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                self.wfile.write(f"event: ocelli\ndata: {json.dumps(ev)}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ValueError):
            pass
        finally:
            self.storage.unsubscribe(q)

    def log_message(self, *args) -> None:
        pass


def _build_handler(storage: Storage, auth: Auth, correlator: Correlator,
                   geoip_db: str | None, cors: bool,
                   alerting_cfg: dict | None = None, alerting_dir=None, sigma_rules=None):
    class Handler(_Handler):
        pass
    Handler.storage = storage
    Handler.auth = auth
    Handler.correlator = correlator
    Handler.geoip_db = geoip_db
    Handler.cors = cors
    Handler.alerting_cfg = alerting_cfg
    Handler.alerting_dir = alerting_dir
    Handler.sigma_rules = sigma_rules or []
    return Handler


def _retention_loop(storage: Storage, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            storage.prune()
        except Exception:
            pass
        stop.wait(300)  # re-run every 5 minutes


def run(config_path: str) -> None:
    cfg = config.load(config_path)
    storage_cfg = cfg.get("storage", {})
    storage = Storage(
        storage_cfg.get("path", "/var/lib/ocelli/events.db"),
        storage_cfg.get("retention_days", 90),
    )

    global WEB_DIR, STATIC_DIR, DASHBOARD
    WEB_DIR = resolve_web_dir(cfg)
    STATIC_DIR = WEB_DIR / "static"
    DASHBOARD = WEB_DIR / "dashboard.html"

    listen = cfg.get("listen", "127.0.0.1:8443")
    host, _, port = listen.partition(":")
    port = int(port or 8443)

    auth_cfg = cfg.get("auth", {})
    auth = Auth(
        users_file=auth_cfg.get("users_file"),
        require_auth=bool(auth_cfg.get("rbac", False) or auth_cfg.get("require_auth", False)),
    )

    corr_cfg = cfg.get("correlation", {}) or {}
    bundled_sigma = Path(__file__).parent / "rules" / "sigma"
    configured_sigma = corr_cfg.get("sigma_dir") or (cfg.get("rules") or {}).get("sigma_dir")

    correlator = Correlator.from_dir(
        rules_dir=corr_cfg.get("rules_dir"),
        sigma_dir=configured_sigma or str(bundled_sigma),
    )

    # The bundled rules are always active; a configured directory is additive.
    # This keeps detection working when the config points at an empty path
    # (the old behaviour silently loaded zero rules).
    sigma_rules = sigma_engine.load_rules(bundled_sigma)
    if configured_sigma and Path(configured_sigma).resolve() != bundled_sigma.resolve():
        sigma_rules += sigma_engine.load_rules(configured_sigma)
    if sigma_rules:
        unique = {}
        for rule in sigma_rules:
            unique[rule.get("id") or rule.get("title") or id(rule)] = rule
        sigma_rules = list(unique.values())

    enrich_cfg = cfg.get("enrichment", {}) or {}
    geoip_db = enrich_cfg.get("geoip_db")

    cors = bool(cfg.get("server", {}).get("cors", False) or cfg.get("cors", False))
    alerting_cfg = cfg.get("alerting", {}) or {}
    alerting_dir = Path(storage_cfg.get("path", "/var/lib/ocelli/events.db")).parent

    handler = _build_handler(storage, auth, correlator, geoip_db, cors,
                             alerting_cfg, alerting_dir, sigma_rules)
    handler.mitre_map = corr_cfg.get("mitre_map") or []
    handler.started_at = time.time()
    handler.ingest_stats = {"accepted": 0, "rejected": 0, "alerts_generated": 0,
                            "last_reject": None, "last_reject_at": None}
    handler.recent_rejects = []
    handler.login_limiter = RateLimiter()
    tls = cfg.get("tls", {}) or {}
    handler.tls = bool(tls.get("cert") and tls.get("key"))
    server = ThreadingHTTPServer((host, port), handler)

    tls = cfg.get("tls", {})
    if tls.get("cert") and tls.get("key"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls["cert"], tls["key"])
        if tls.get("client_auth") and tls.get("ca"):
            ctx.load_verify_locations(tls["ca"])
            ctx.verify_mode = ssl.CERT_REQUIRED
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    stop = threading.Event()
    t = threading.Thread(target=_retention_loop, args=(storage, stop), daemon=True)
    t.start()

    print(f"ocelli server listening on {'https' if tls.get('cert') else 'http'}://{listen}")
    print(f"  web: {WEB_DIR}")
    print(f"  auth enforced: {auth.enforced}; corr rules: {len(correlator.rules)}; sigma: {len(sigma_rules)}; "
          f"retention_days: {storage.retention_days}; geoip: {bool(geoip_db)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        storage.close()
