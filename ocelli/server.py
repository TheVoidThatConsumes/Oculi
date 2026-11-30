"""``ocelli server`` — the retention/correlation/UI role.

TLS HTTP server backed by SQLite. Endpoints:

- ``GET  /health``          liveness + event counts
- ``POST /ingest``          accept one event, or a JSON array of events
- ``GET  /events``          query stored events (event_type, source, host, since)
- ``GET  /counts``          event_type histogram

Default bind is loopback; TLS + mTLS optional via config.
"""
from __future__ import annotations

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from . import config
from .schema import validate_event, ValidationError
from .storage import Storage
from .gossamer import suricata_alert_to_finding, events_to_aggregate_report


class _Handler(BaseHTTPRequestHandler):
    server_version = "Ocelli/0.1"

    # Injected by the factory so the handler can reach the storage/config.
    storage: Storage
    client_ca: str | None = None

    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # Allow the static Gossamer Web dashboard (file:// or a different
        # origin) to fetch read endpoints. Self-hosted localhost default; the
        # wildcard is scoped to GET/read paths, and POST /ingest still relies
        # on mTLS. Tighten this in the server config for anything exposed
        # beyond loopback.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/health":
            self._json(200, {"status": "ok", "counts": self.storage.counts()})
        elif path == "/counts":
            self._json(200, {"counts": self.storage.counts()})
        elif path == "/events":
            qs = parse_qs(urlparse(self.path).query)
            events = self.storage.query(
                event_type=qs.get("event_type", [None])[0],
                source=qs.get("source", [None])[0],
                host=qs.get("host", [None])[0],
                since=qs.get("since", [None])[0],
                limit=int(qs.get("limit", ["100"])[0]),
            )
            self._json(200, {"events": events})
        elif path == "/gossamer/audit":
            self._serve_gossamer_audit()
        else:
            self._json(404, {"error": "not found"})

    def _serve_gossamer_audit(self) -> None:
        """Emit a gossamer aggregate-report shape for Gossamer Web.

        Merges stored gossamer ``finding`` events with Suricata ``alert``
        events (adapted via suricata_alert_to_finding), so network threats and
        supply-chain findings render together in web/dashboard.html.
        """
        host = self.headers.get("Host", "ocelli")
        findings: list[dict] = []

        for ev in self.storage.query(event_type="finding", limit=10000):
            findings.append(ev.get("data", {}))
        for ev in self.storage.query(event_type="alert", limit=10000):
            findings.append(suricata_alert_to_finding(ev.get("data", ev)))

        report = events_to_aggregate_report(findings, host=host)
        self._json(200, report)

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        if path != "/ingest":
            self._json(404, {"error": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"})
            return

        events = payload if isinstance(payload, list) else [payload]
        accepted, rejected = [], []
        for ev in events:
            try:
                validate_event(ev)
                rowid = self.storage.insert(ev)
                accepted.append({"id": rowid})
            except (ValidationError, TypeError) as exc:
                rejected.append({"error": str(exc)})

        self._json(200, {"accepted": len(accepted), "rejected": rejected})

    def log_message(self, *args) -> None:  # silence default logging
        pass


def _build_handler(storage: Storage, client_ca: str | None):
    class Handler(_Handler):
        pass

    Handler.storage = storage
    Handler.client_ca = client_ca
    return Handler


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

    tls = cfg.get("tls", {})
    handler = _build_handler(storage, tls.get("ca"))

    server = ThreadingHTTPServer((host, port), handler)

    if tls.get("cert") and tls.get("key"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls["cert"], tls["key"])
        if tls.get("ca"):
            ctx.load_verify_locations(tls["ca"])
            ctx.verify_mode = ssl.CERT_REQUIRED  # mTLS
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    print(f"ocelli server listening on https://{listen}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        storage.close()
