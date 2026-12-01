"""``ocelli server`` — the retention/correlation/UI role.

TLS HTTP server backed by SQLite. Endpoints:

- ``GET  /``                serve the bundled Gossamer Web dashboard (same-origin)
- ``GET  /health``          liveness + event counts
- ``GET  /counts``          event_type histogram
- ``GET  /events``          query stored events (event_type/source/host/since/
  until/q full-text/limit)
- ``GET  /gossamer/audit``  gossamer aggregate-report shape for Gossamer Web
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
from .gossamer import suricata_alert_to_finding, events_to_aggregate_report
from .auth import Auth
from .correlate import Correlator
from .enrich import enrich
from .alerting import emit as emit_alert

WEB_DIR = Path(__file__).parent / "web"
DASHBOARD = WEB_DIR / "dashboard.html"


class _Handler(BaseHTTPRequestHandler):
    server_version = "Ocelli/0.2"

    storage: Storage
    auth: Auth
    correlator: Correlator
    geoip_db: str | None = None
    cors: bool = False
    alerting_cfg: dict | None = None
    alerting_dir: Path | None = None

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
    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            self._serve_dashboard()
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
        elif path == "/gossamer/audit":
            self._serve_gossamer_audit()
        elif path == "/stream":
            self._sse()
        elif path == "/api/searches":
            self._json(200, {"searches": self.storage.list_saved_searches()})
        elif path == "/tabs":
            self._json(200, {"tabs": self._tabs()})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path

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

    def do_DELETE(self):  # noqa: N802
        path = urlparse(self.path).path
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

        self._json(200, {"accepted": accepted, "rejected": rejected, "alerts_generated": generated})

    def _tabs(self) -> list[dict]:
        """Dynamic tabs. NO default tab. Each tool that ships bundled Web gets
        its own tab on Web load; a tool without bundled Web gets none (it is
        visualized *inside* the tool that owns the Web).

        Survey of the Gossamer suite (see the repos):
        - Ocelli        -> bundled Web, SIEM findings/events      -> Ocelli tab (SIEM)
        - gossamer-suite-> bundled Web, supply-chain findings      -> Supply Chain tab
        - tokenwatch / pipewatch / vsac / molt -> findings, but NO bundled Web;
          their findings render *inside* the gossamer-suite Supply Chain tab
          (per-tool ID prefix), so they get no tab of their own.
        - Web installed with no tool requiring it -> [] -> blank + helpful text.
        """
        import importlib.util
        import shutil

        def _present(module: str, cmd: str) -> bool:
            # installed package (works even when its bin/ isn't on PATH) or CLI on PATH
            try:
                if importlib.util.find_spec(module) is not None:
                    return True
            except (ImportError, ValueError):
                pass
            return shutil.which(cmd) is not None

        tabs: list[dict] = []

        # Ocelli: this server, bundled Web, SIEM only (cannot surface supply chain)
        tabs.append({"id": "ocelli", "label": "Ocelli", "view": "siem",
                     "kind": "siem", "data": "/events"})

        # gossamer-suite: bundled Web, supply-chain findings
        if _present("gossamer", "gossamer"):
            tabs.append({"id": "gossamer-suite", "label": "Supply Chain",
                         "view": "supply-chain", "kind": "supply-chain",
                         "data": "/gossamer/audit"})
        return tabs

    def _serve_gossamer_audit(self) -> None:
        host = self.headers.get("Host", "ocelli")
        findings: list[dict] = []
        for ev in self.storage.query(event_type="finding", limit=10000):
            findings.append(ev.get("data", {}))
        for ev in self.storage.query(event_type="alert", limit=10000):
            findings.append(suricata_alert_to_finding(ev.get("data", ev)))
        report = events_to_aggregate_report(findings, host=host)
        self._json(200, report)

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
                   alerting_cfg: dict | None = None, alerting_dir=None):
    class Handler(_Handler):
        pass
    Handler.storage = storage
    Handler.auth = auth
    Handler.correlator = correlator
    Handler.geoip_db = geoip_db
    Handler.cors = cors
    Handler.alerting_cfg = alerting_cfg
    Handler.alerting_dir = alerting_dir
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

    enrich_cfg = cfg.get("enrichment", {}) or {}
    geoip_db = enrich_cfg.get("geoip_db")

    cors = bool(cfg.get("server", {}).get("cors", False) or cfg.get("cors", False))
    alerting_cfg = cfg.get("alerting", {}) or {}
    alerting_dir = Path(storage_cfg.get("path", "/var/lib/ocelli/events.db")).parent

    handler = _build_handler(storage, auth, correlator, geoip_db, cors,
                             alerting_cfg, alerting_dir)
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
    print(f"  auth enforced: {auth.enforced}; rules: {len(correlator.rules)}; "
          f"retention_days: {storage.retention_days}; geoip: {bool(geoip_db)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        storage.close()
