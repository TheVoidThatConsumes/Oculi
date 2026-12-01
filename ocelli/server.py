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
import queue
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import config
from .schema import validate_event, ValidationError
from .storage import Storage
from .auth import Auth
from .correlate import Correlator
from .enrich import enrich
from .alerting import emit as emit_alert
from . import sigma as sigma_engine

WEB_DIR = Path(__file__).parent / "web"
STATIC_DIR = WEB_DIR / "static"
DASHBOARD = WEB_DIR / "dashboard.html"
_MIME = {".js": "application/javascript", ".css": "text/css", ".json": "application/json",
         ".svg": "image/svg+xml", ".html": "text/html; charset=utf-8", ".map": "application/json"}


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

    # ---- output helpers ----
    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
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
        self.end_headers()
        self.wfile.write(body)

    def _serve_dashboard(self) -> None:
        if not DASHBOARD.exists():
            self._json(404, {"error": "dashboard.html not bundled"})
            return
        self._html(200, DASHBOARD.read_bytes())

    # ---- auth ----
    def _token(self) -> str | None:
        h = self.headers.get("Authorization", "")
        if h.lower().startswith("bearer "):
            return h[7:].strip()
        return None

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
        elif path == "/api/cases":
            self._json(200, {"cases": self.storage.cases()})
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
        elif path == "/tabs":
            self._json(200, {"tabs": self._tabs()})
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
            )
            self._json(200, res)
            return

        if path == "/auth/login":
            self._login()
            return
        if path == "/auth/logout":
            self.auth.logout(self._token() or "")
            self._json(200, {"status": "ok"})
            return

        if path == "/ingest":
            if not self._ok("ingest"):
                self._json(401, {"error": "unauthorized"})
                return
            self._ingest()
            return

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
        token = self.auth.authenticate(body.get("username", ""), body.get("password", ""))
        if not token:
            self._json(401, {"error": "invalid credentials"})
            return
        self._json(200, {"token": token})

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

        for ev in events:
            try:
                validate_event(ev)
            except (ValidationError, TypeError) as exc:
                rejected.append({"error": str(exc)})
                continue

            # enrichment (offline GeoIP; no-op if unavailable)
            ev = enrich(ev, self.geoip_db)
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

        self._json(200, {"accepted": accepted, "rejected": rejected, "alerts_generated": generated})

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

    listen = cfg.get("listen", "127.0.0.1:8443")
    host, _, port = listen.partition(":")
    port = int(port or 8443)

    auth_cfg = cfg.get("auth", {})
    auth = Auth(
        users_file=auth_cfg.get("users_file"),
        require_auth=bool(auth_cfg.get("rbac", False) or auth_cfg.get("require_auth", False)),
    )

    corr_cfg = cfg.get("correlation", {}) or {}
    correlator = Correlator.from_dir(
        rules_dir=corr_cfg.get("rules_dir"),
        sigma_dir=corr_cfg.get("sigma_dir") or cfg.get("rules", {}).get("sigma_dir"),
    )

    sigma_dir = (corr_cfg.get("sigma_dir") or (cfg.get("rules") or {}).get("sigma_dir")
                 or (Path(__file__).parent / "rules" / "sigma"))
    sigma_rules = sigma_engine.load_rules(sigma_dir)

    enrich_cfg = cfg.get("enrichment", {}) or {}
    geoip_db = enrich_cfg.get("geoip_db")

    cors = bool(cfg.get("server", {}).get("cors", False) or cfg.get("cors", False))
    alerting_cfg = cfg.get("alerting", {}) or {}
    alerting_dir = Path(storage_cfg.get("path", "/var/lib/ocelli/events.db")).parent

    handler = _build_handler(storage, auth, correlator, geoip_db, cors,
                             alerting_cfg, alerting_dir, sigma_rules)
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
