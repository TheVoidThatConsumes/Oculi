"""``oculi server`` — the retention/correlation/UI role.

TLS HTTP server backed by SQLite (edge default) or PostgreSQL (enterprise,
``storage.backend=postgres``). Endpoints:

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

import base64
import binascii
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import posixpath
import queue
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse, parse_qs, quote

from . import config
from . import content as content_pack
from . import control
from . import maintenance
from . import protectionsecrets
from . import recoverykit
from . import setupdraft
from . import suppressions
from . import mitre
from . import risk
from . import sanitize
from . import sbom
from .init import secure_tls_permissions
from .wyrm_control import WyrmControl, WyrmControlError
from .schema import validate_event, ValidationError
from .contracts import validate_event_contract, validate_producer_identity
from .storage import Storage, MAX_ATTACHMENT_BYTES
from .envelope import EnvelopeCipher, EnvelopeError
from .pgstorage import PostgresStorage, PostgresKeyStore
from .auth import Auth, RateLimiter, TokenBucketLimiter
from .oidc import OIDCClient, OIDCError
from .keycloak_admin import KeycloakAdmin, KeycloakAdminError, last_admin_blocked
from .saml import SAMLClient, SAMLError
from .scim import SCIM, SCIMError, BASE as SCIM_BASE
from .correlate import Correlator
from .enrich import enrich
from .alerting import emit as emit_alert
from . import sigma as sigma_engine

WEB_DIR = Path(__file__).parent / "web"   # resolved at runtime from gossamer-suite
STATIC_DIR = WEB_DIR / "static"
DASHBOARD = WEB_DIR / "dashboard.html"

# Static assets are read, hashed, and gzipped once per (path, mtime, size),
# then served from memory. Bounded so a pathological file layout cannot grow it
# without limit; clearing on overflow is correct because the files are small
# and re-cached on demand.
_STATIC_CACHE: dict[tuple, tuple] = {}
_STATIC_CACHE_MAX = 256

# Device-side enrollment page. Self-contained on purpose: the device may
# be a tablet with no session, and the page must never load third-party code.
_ENROLL_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>Device enrollment</title>
<style>
  :root{color-scheme:dark}
  [hidden]{display:none!important}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
    background:#0b1220;color:#e2e8f0;font:15px/1.5 system-ui,sans-serif}
  main{width:min(680px,92vw);padding:24px}
  h1{font-size:20px;margin:0 0 4px}
  .meta{color:#94a3b8;font-size:12.5px;margin:0 0 18px}
  label{display:block;font-size:12px;color:#94a3b8;margin:0 0 6px}
  input{width:100%;box-sizing:border-box;font:inherit;letter-spacing:.12em;
    text-transform:uppercase;padding:10px 12px;border-radius:8px;
    border:1px solid #334155;background:#111827;color:#e2e8f0}
  button{font:inherit;margin-top:12px;padding:10px 16px;border-radius:8px;border:0;
    background:#3b82f6;color:#fff;cursor:pointer}
  button:disabled{opacity:.6;cursor:default}
  pre{white-space:pre-wrap;word-break:break-word;background:#111827;
    border:1px solid #334155;border-radius:8px;padding:14px;font-size:12.5px}
  #err{color:#fca5a5}
  .pills{display:flex;gap:8px;margin:14px 0 4px}
  .pill{padding:7px 12px;border-radius:99px;border:1px solid #334155;
    background:transparent;color:#cbd5e1;font:inherit;font-size:13px;cursor:pointer}
  .pill[aria-pressed="true"]{background:#1d4ed8;border-color:#1d4ed8;color:#fff}
  #qr{display:block;width:200px;height:200px;margin:12px auto;background:#fff;
    padding:8px;border-radius:8px}
  h2{font-size:14px;margin:24px 0 4px}
  .dl{display:inline-block;margin:6px 0;padding:9px 14px;border-radius:8px;
    border:1px solid #334155;color:#93c5fd;text-decoration:none}
</style>
</head>
<body>
<main>
  <h1>Device credentials</h1>
  <p class="meta">Enter the enrollment code shown on the Oculi console. A code works once and expires quickly.</p>
  <form id="claim">
    <label for="code">Enrollment code</label>
    <input id="code" name="code" autocomplete="one-time-code" spellcheck="false"
           placeholder="ABCD-EFGH" required>
    <button type="submit">Show credentials</button>
  </form>
  <pre id="out" hidden></pre>
  <div class="pills" id="platform" hidden>
    <button type="button" class="pill" data-platform="ios" aria-pressed="false">iPhone / iPad</button>
    <button type="button" class="pill" data-platform="android" aria-pressed="false">Android</button>
  </div>
  <img id="qr" alt="WireGuard configuration QR code" hidden>
  <a id="dl" class="dl" hidden></a>
  <p id="howto" class="meta"></p>
  <p id="err" role="alert"></p>
  <h2 id="ca">Browser certificate</h2>
  <p class="meta">The console presents a certificate from the local Oculi CA.
    Android must install it separately; an Apple VPN profile can carry it.</p>
  <a class="dl" href="/ca.crt" download="oculi-ca.crt">Download the Oculi CA</a>
  <p class="meta">Android: Settings &rarr; Security &rarr; Install a certificate
    &rarr; CA certificate. iPhone/iPad: install the profile, then enable full
    trust in Certificate Trust Settings.</p>
</main>
<script nonce="__NONCE__">
  const form = document.getElementById('claim');
  const input = document.getElementById('code');
  const btn = form.querySelector('button');
  const out = document.getElementById('out');
  const err = document.getElementById('err');
  const fromHash = new URLSearchParams(location.hash.slice(1)).get('c');
  if (fromHash) input.value = fromHash;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    btn.disabled = true;
    err.textContent = '';
    try {
      const res = await fetch('/enroll/claim', {
        method: 'POST', cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: input.value }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || ('Request failed (HTTP ' + res.status + ')'));
      const content = data.content || '';
      const kind = String(data.kind || '');
      const ext = kind === 'wireguard' ? 'conf'
        : kind.indexOf('sswan') >= 0 ? 'sswan'
          : kind.indexOf('ikev2') === 0 ? 'mobileconfig' : 'txt';
      const filename = (String(data.name || 'device')
        .replace(/[^A-Za-z0-9_.-]+/g, '-') || 'device') + '.' + ext;
      out.textContent = content;
      out.hidden = false;
      const dl = document.getElementById('dl');
      dl.download = filename;
      dl.href = URL.createObjectURL(new Blob([content]));
      dl.textContent = 'Download ' + filename;
      dl.hidden = false;
      let platform = /Android/i.test(navigator.userAgent) ? 'android' : 'ios';
      const isWg = kind === 'wireguard';
      const isApple = kind === 'ikev2-psk';
      const isSswan = kind.indexOf('sswan') >= 0;
      const qr = document.getElementById('qr');
      if (isWg && data.qr) { qr.src = data.qr; qr.hidden = false; }
      const platformBox = document.getElementById('platform');
      platformBox.hidden = false;
      const render = () => {
        const ios = platform === 'ios';
        document.getElementById('howto').textContent = isWg
          ? 'Install the WireGuard app, then scan the QR or import the file.'
          : ios
            ? (isApple
              ? 'Open the file in Safari, then install it in Settings. The VPN appears automatically.'
              : 'This profile was built for Android. On iOS use an Apple IKEv2 profile or enter the settings by hand.')
            : (isSswan
              ? 'Open the file with the strongSwan app on Android.'
              : 'On Android create an IKEv2 VPN in Settings, or import the file with the strongSwan app.');
        document.querySelectorAll('[data-platform]').forEach((b) => {
          b.setAttribute('aria-pressed', String(b.dataset.platform === platform));
        });
      };
      platformBox.querySelectorAll('[data-platform]').forEach((b) => {
        b.addEventListener('click', () => { platform = b.dataset.platform; render(); });
      });
      render();
      out.hidden = false;
      form.hidden = true;
      history.replaceState(null, '', '/enroll');
    } catch (e) {
      err.textContent = String((e && e.message) || e);
      btn.disabled = false;
    }
  });
</script>
</body>
</html>
"""


class _OculiHTTPServer(ThreadingHTTPServer):
    """Threaded server that treats client disconnects as normal."""

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, BrokenPipeError,
                            ConnectionResetError, ConnectionAbortedError,
                            TimeoutError)):
            return
        super().handle_error(request, client_address)


def resolve_web_dir(cfg: dict | None = None) -> Path:
    """Resolve the Gossamer Web assets (owned by gossamer-suite).

    The vendored assets are authoritative.  The PyPI ``gossamer-web`` name is
    an unrelated project, so an installed package is only considered when the
    operator explicitly sets ``web.allow_external``.  Resolution order:
    config ``web.dir`` -> ``OCULI_WEB_DIR`` -> explicit external package ->
    local vendored ``oculi/web`` -> dev source checkout -> local fallback.
    """
    cfg = cfg or {}
    web_cfg = cfg.get("web") or {}
    here = Path(__file__).resolve()
    cands = []
    wd = web_cfg.get("dir")
    if wd:
        cands.append(Path(wd).expanduser())
    env = os.environ.get("OCULI_WEB_DIR")
    if env:
        cands.append(Path(env).expanduser())
    if bool(web_cfg.get("allow_external", False)):
        try:
            import gossamer_web  # explicit opt-in only
            cands.append(Path(gossamer_web.WEB_DIR))
        except Exception:
            pass
        try:
            import gossamer  # legacy: suite installed with a sibling web/
            cands.append(Path(gossamer.__file__).resolve().parent.parent / "web")
        except Exception:
            pass
    # Vendored assets are safe and always available in a normal install.
    cands.append(here.parent / "web")
    # Working from the Oculi source checkout next to gossamer-suite.
    cands.append(here.parent.parent.parent / "gossamer-suite" / "packages"
                 / "gossamer-web" / "gossamer_web" / "assets")
    for c in cands:
        if (c / "dashboard.html").exists():
            return c
    return here.parent / "web"
_MIME = {".js": "application/javascript", ".css": "text/css", ".json": "application/json",
         ".svg": "image/svg+xml", ".webp": "image/webp", ".png": "image/png",
         ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
         ".html": "text/html; charset=utf-8", ".map": "application/json"}


def _qr_data_url(text: str) -> str:
    """A QR code for a short config, as a data URL (empty if qrcode is absent)."""
    try:
        import base64

        import qrcode
    except ImportError:
        return ""
    qr = qrcode.QRCode(border=1, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(text)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)
    cells = "".join(
        f'<rect x="{x}" y="{y}" width="1" height="1"/>'
        for y, row in enumerate(matrix) for x, on in enumerate(row) if on)
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" '
           f'shape-rendering="crispEdges"><rect width="{n}" height="{n}" '
           f'fill="#fff"/><g fill="#000">{cells}</g></svg>')
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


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


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_IDP_PATH_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@/-]+$")
def _idp_prefixes(issuer: str | None = None) -> tuple[str, ...]:
    """Paths the IdP proxy may expose, derived from the configured issuer.

    The realm comes from the issuer rather than a hardcoded name, so a realm
    rename needs no code change. The historical realm paths stay accepted:
    a rename must never lock everyone out of the only login path.
    """
    prefixes = ["/signin/resources"]
    path = urlparse(issuer or "").path.rstrip("/")
    if path.startswith("/signin/"):
        prefixes.insert(0, path)
    prefixes.extend(("/signin/realms/ocelli", "/signin/realms/oculi"))
    return tuple(dict.fromkeys(prefixes))


def _node_inventory(sources, server_host: str, version: str,
                    now: str | None = None) -> list[dict]:
    """Deployed nodes visible in one status snapshot.

    The server process is always a node. An agent is a node while its
    heartbeat source is fresh; stale or non-agent sources are not counted.
    """
    now = now or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    nodes = [{"id": f"{server_host}:server", "role": "server",
              "host": server_host, "version": version, "last": now,
              "active": True}]
    seen: set[str] = set()
    for row in sources or []:
        if row.get("source") != "oculi-agent" or row.get("stale"):
            continue
        host = str(row.get("host") or "").strip()
        if not host or host in seen:
            continue
        seen.add(host)
        nodes.append({"id": f"{host}:agent", "role": "agent", "host": host,
                      "version": None, "last": row.get("last"),
                      "active": True})
    return nodes


def _safe_next_path(raw: str | None, default: str = "/") -> str:
    """Return a relative post-login path or the safe default.

    The value reaches a ``Location`` header, so reject control characters
    before and after query decoding, along with absolute and scheme-relative
    URLs.
    """
    value = str(raw or "")
    if not value or not value.startswith("/") or value.startswith("//"):
        return default
    decoded = unquote(value)
    if (_CONTROL_RE.search(value) or _CONTROL_RE.search(decoded)
            or "\\" in value or "\\" in decoded
            or not decoded.startswith("/") or decoded.startswith("//")):
        return default
    parsed = urlparse(decoded)
    if parsed.scheme or parsed.netloc:
        return default
    return value


def _safe_idp_path(raw_path: str, issuer: str | None = None) -> str | None:
    """Return a normalized Keycloak proxy path, or None when not allowed.

    Only the Oculi realm and its theme resources are published. Encoded
    traversal, the master realm, and the admin console are rejected.
    """
    decoded = unquote(raw_path or "")
    if (not decoded or _CONTROL_RE.search(decoded) or "\\" in decoded
            or "%" in decoded or not _IDP_PATH_RE.fullmatch(decoded)):
        return None
    normalized = posixpath.normpath(decoded)
    if decoded.rstrip("/") != normalized.rstrip("/"):
        return None
    if not any(normalized == prefix or normalized.startswith(prefix + "/")
               for prefix in _idp_prefixes(issuer)):
        return None
    return normalized


def _client_is_loopback(address: str | None) -> bool:
    try:
        return ipaddress.ip_address(str(address or "")).is_loopback
    except ValueError:
        return False


_COMPRESSIBLE = {".js", ".css", ".json", ".svg", ".html", ".map"}


def _accepts_gzip(headers) -> bool:
    value = str(headers.get("Accept-Encoding", "")).lower()
    return "gzip" in value and "gzip;q=0" not in value


def strict_applies(strict_all: bool, strict_sources, source) -> bool:
    """True when the producer identity contract applies to this event."""
    if strict_all:
        return True
    return source in (strict_sources or ())


def privacy_mode_for(cfg: dict | None, tenant: str | None) -> str:
    """Effective metadata-masking mode; unknown values fail safe to standard."""
    cfg = cfg or {}
    mode = str(cfg.get("metadata_masking", "standard")).lower()
    override = (cfg.get("tenants") or {}).get(tenant or "default")
    if override:
        mode = str(override).lower()
    return "off" if mode == "off" else "standard"


def _query_timed_out(exc: BaseException) -> bool:
    name = exc.__class__.__name__.lower()
    text = str(exc).lower()
    return ("querycanceled" in name or "statement timeout" in text
            or "canceling statement" in text)


_PROFILE_SUFFIX_BY_TYPE = (
    ("application/x-apple-aspen-config", ".mobileconfig"),
    ("application/vnd.strongswan.profile", ".sswan"),
    ("application/x-wireguard-profile", ".conf"),
)
_SAFE_PROFILE_SUFFIX = re.compile(r"^\.[A-Za-z0-9]{1,10}$")


def profile_artifact_filename(profile_id: str, ctype: str, disposition: str) -> str:
    """Pick a safe download name, preferring the upstream filename suffix.

    Wyrmwood issues more than Apple mobileconfigs (Android IKEv2 setup sheets
    and strongSwan ``.sswan`` profiles).  The upstream filename is the
    authoritative format; MIME type is only a fallback for older servers.
    """
    suffix = None
    match = re.search(
        r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', disposition or "", re.I)
    if match:
        name = os.path.basename(match.group(1).strip())
        candidate = os.path.splitext(name)[1]
        if _SAFE_PROFILE_SUFFIX.fullmatch(candidate):
            suffix = candidate
    if suffix is None:
        lowered = (ctype or "").lower()
        for prefix, extension in _PROFILE_SUFFIX_BY_TYPE:
            if lowered.startswith(prefix):
                suffix = extension
                break
    if suffix is None:
        # Legacy WireGuard artifacts are text/plain without a filename.
        suffix = ".conf" if (ctype or "").lower().startswith("text/plain") else ".txt"
    return f"wyrm-{profile_id[:8]}{suffix}"


class _Handler(BaseHTTPRequestHandler):
    server_version = "Oculi"
    strict_contracts = False
    strict_sources = frozenset()
    privacy = {}
    sys_version = ""
    MAX_BODY = 16 * 1024 * 1024
    # Bound the work one ingest request can force: sigma/correlation evaluation
    # runs inline on the request thread, so a single huge batch would hold that
    # thread (and the unbounded ThreadingHTTPServer thread pool) for seconds.
    MAX_EVENTS_PER_BATCH = 2000
    # Cap the buffered identity-provider response (login page/theme) that the
    # /signin proxy holds on a request thread.
    _IDP_MAX_RESPONSE = 16 * 1024 * 1024
    timeout = 15  # slow/idle request sockets are closed

    storage: Storage
    auth: Auth
    correlator: Correlator
    geoip_db: str | None = None
    cors: list[str] = []
    allowed_hosts: set[str] | None = None
    agent_only: bool = False
    # A LAN listener that only serves the device enrollment page and claim.
    enroll_only: bool = False
    canonical_host: str | None = None
    idp_upstream: str | None = None
    alerting_cfg: dict | None = None
    alerting_dir: Path | None = None
    sigma_rules: list | None = None
    sigma_agg = None
    risk_engine = None
    mitre_map: list | None = None
    tls: bool = False
    ca_file: str | None = None
    health_stale_after: int = 900
    hsts: bool = False
    started_at: float = 0.0
    ingest_stats: dict = {"accepted": 0, "rejected": 0, "alerts_generated": 0,
                          "last_reject": None, "last_reject_at": None}
    recent_rejects: list = []
    login_limiter: RateLimiter | None = None
    request_limiter: TokenBucketLimiter | None = None
    ingest_limiter: TokenBucketLimiter | None = None
    tenancy_enabled: bool = False
    tenant_max_events: int = 0
    tenant_quotas: dict = {}
    oidc: OIDCClient | None = None
    keycloak_admin: KeycloakAdmin | None = None
    saml: SAMLClient | None = None
    scim: SCIM | None = None
    last_reject_alert_at: float = 0.0
    _ingest_lock = threading.Lock()
    # Guards the check-then-write of last_reject_alert_at (a class attribute
    # shared across the agent and web listener clones).
    _reject_alert_lock = threading.Lock()

    # ---- output helpers ----
    _CSP = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )

    def _security_headers(self, *, html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy",
                         "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if html:
            self.send_header("Content-Security-Policy", self._CSP)
        # HSTS is host-scoped and ignores ports. Enabling it on the HTTPS
        # listener while the local Web is HTTP on the same host would force
        # http://host:7777 to https://host:7777 and break the UI. Off by
        # default; opt in only for a TLS-only remote deployment.
        if self.tls and self.hsts:
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _body_ok(self) -> bool:
        # A chunked body is not decoded here: it would be left unread on a
        # keep-alive socket and parsed as the next request. Refuse ambiguous
        # framing instead of desynchronizing.
        if self.headers.get("Transfer-Encoding"):
            self._json(400, {"error": "chunked request bodies are not supported"})
            return False
        lengths = self.headers.get_all("Content-Length") or []
        if len({value.strip() for value in lengths}) > 1:
            self._json(400, {"error": "conflicting Content-Length headers"})
            return False
        try:
            length = int((lengths[0] if lengths else "0") or 0)
        except (TypeError, ValueError):
            self._json(400, {"error": "invalid Content-Length"})
            return False
        if length < 0:
            self._json(400, {"error": "invalid Content-Length"})
            return False
        if length > self.MAX_BODY:
            self._json(413, {"error": "request body too large"})
            return False
        return True

    def _rate_ok(self, path: str) -> bool:
        limiter = self.ingest_limiter if path == "/ingest" else self.request_limiter
        if limiter is None:
            return True
        ip = self.client_address[0] if self.client_address else "?"
        allowed, retry = limiter.allow(ip)
        if not allowed:
            self._json(
                429,
                {"error": "rate limit exceeded", "retry_after": retry},
                {"Retry-After": str(retry)},
            )
            return False
        return True

    def _json(self, code: int, obj: dict, headers: dict | None = None) -> None:
        body = json.dumps(obj).encode()
        compressed = len(body) >= 1024 and _accepts_gzip(self.headers)
        if compressed:
            # Fastest level: dynamic JSON is re-compressed on the request
            # thread, so the default level-6 CPU cost isn't worth it. Static
            # assets are cached (see _serve_static); a reverse proxy can do the
            # heavy compression if desired.
            body = gzip.compress(body, compresslevel=1, mtime=0)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if compressed:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self._security_headers()
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self._cors()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _safe_search(self, **kwargs) -> dict | None:
        """Run a storage search and turn a database timeout into JSON."""
        try:
            return self.storage.search(**kwargs)
        except Exception as exc:  # noqa: BLE001
            if _query_timed_out(exc):
                self._audit("search_timeout", target="search",
                            detail={"timeout": True})
                self._json(504, {
                    "error": "search timed out; narrow the time range or query",
                })
                return None
            raise

    def _redirect(self, location: str,
                  headers: dict | list[tuple[str, str]] | None = None) -> None:
        location = str(location or "/")
        if _CONTROL_RE.search(location):
            # Never let a caller turn a redirect into response splitting.
            location = "/"
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        items = headers.items() if isinstance(headers, dict) else (headers or [])
        for k, v in items:
            self.send_header(k, v)
        self._cors()
        self.end_headers()

    def _bytes(self, code: int, body: bytes, content_type: str,
               headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self._cors()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _origin_ok(self) -> bool:
        """Reject cross-site state-changing requests from browsers.

        Agents/CLI clients send no Origin. Same-origin browser POSTs send the
        exact scheme+host. Configured CORS origins are allowed explicitly.
        """
        origin = self.headers.get("Origin")
        if origin in (self.cors or []):
            return True
        fetch_site = self.headers.get("Sec-Fetch-Site", "").lower()
        if fetch_site in ("cross-site", "same-site"):
            return False
        if not origin:
            return True
        host = self.headers.get("Host", "")
        scheme = "https" if self.tls else "http"
        if origin.rstrip("/") == f"{scheme}://{host}":
            return True
        # Device enrollment is served through a LAN proxy, so the browser's
        # origin is the proxy address rather than the loopback upstream.
        base = getattr(self, "enroll_base_url", None)
        return bool(base) and origin.rstrip("/") == str(base).rstrip("/")

    def _host_ok(self) -> bool:
        """Host allowlist for the loopback Web listener (DNS rebinding)."""
        if self.allowed_hosts is None:
            return True
        host = self.headers.get("Host", "").strip().lower()
        if not host:
            return True  # non-browser HTTP/1.0 client
        return host in self.allowed_hosts

    def _on_canonical_host(self) -> bool:
        if not self.canonical_host:
            return True
        host = self.headers.get("Host", "").strip().lower()
        if not host:
            return True
        name = host.split(":", 1)[0].strip("[]")
        return name == self.canonical_host.lower()

    def _guard_state_change(self) -> bool:
        """Apply the Host/canonical/Origin boundary to every mutation."""
        if not self._host_ok():
            self._json(403, {"error": "host not allowed"})
            return False
        if not self._on_canonical_host():
            self._json(421, {"error": "use the canonical dashboard hostname"})
            return False
        if not self._origin_ok():
            self._json(403, {"error": "cross-origin request rejected"})
            return False
        return True

    def _canonical_location(self) -> str | None:
        if self._on_canonical_host():
            return None
        port = self.server.server_address[1]
        scheme = "https" if self.tls else "http"
        parsed = urlparse(self.path)
        target = f"{scheme}://{self.canonical_host}:{port}{parsed.path}"
        if parsed.query:
            target += "?" + parsed.query
        return target

    def _cors(self) -> None:
        # CORS is OFF by default: the dashboard is served same-origin. A
        # deliberate cross-origin deployment must list its exact origins;
        # wildcard CORS on an authenticated API is not supported.
        origin = self.headers.get("Origin")
        if origin and origin in (self.cors or []):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods",
                             "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers",
                             "Authorization, Content-Type")

    def do_OPTIONS(self):  # noqa: N802
        if not self._host_ok():
            self._json(403, {"error": "host not allowed"})
            return
        if not self._on_canonical_host():
            self._json(421, {"error": "use the canonical dashboard hostname"})
            return
        if self.agent_only:
            self._json(404, {"error": "not found"})
            return
        origin = self.headers.get("Origin")
        if not origin or origin not in (self.cors or []):
            self._json(403, {"error": "origin not allowed"})
            return
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _html(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers(html=True)
        self.end_headers()
        self.wfile.write(body)

    def _serve_dashboard(self) -> None:
        if not DASHBOARD.exists():
            self._html(200, (
                "<!doctype html><meta charset=utf-8><body style=\"font-family:system-ui;"
                "background:#14171c;color:#dfe5ef;padding:40px\"><h2>Web is provided by gossamer-suite</h2>"
                "<p>Oculi uses Web from the Gossamer suite. Install gossamer-suite, set "
                "<code>web.dir</code> in the server config, or export <code>OCULI_WEB_DIR</code>.</p>"
                "</body>").encode())
            return
        body = DASHBOARD.read_bytes()
        # Brand the generic Gossamer Web shell for this server without forking
        # the shared gossamer-web assets.
        body = body.replace(b"<title>Web</title>", "<title>Oculi · SIEM</title>".encode())
        body = body.replace(b'<div class="logo">Web</div>', b'<div class="logo">Oculi</div>')
        self._html(200, body)

    def _serve_headless(self) -> None:
        target = WEB_DIR / "headless.html"
        if not target.is_file():
            self._html(200, (
                "<!doctype html><meta charset=utf-8><title>OCULI</title>"
                "<body style='background:#000;color:#eee;font-family:system-ui;"
                "padding:40px'><h1>OCULI</h1><p>Headless mode. Use the API or CLI."
                "</p></body>").encode())
            return
        self._html(200, target.read_bytes())

    # ---- device-side enrollment -----------------------------------------

    def _enroll_store(self):
        from . import enroll
        return enroll.EnrollStore(
            Path(str(self.auth.users_file)).parent / "enroll-codes.json")

    def _serve_enroll_page(self) -> None:
        import secrets
        nonce = secrets.token_urlsafe(16)
        body = _ENROLL_PAGE.replace("__NONCE__", nonce).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; "
            f"script-src 'nonce-{nonce}'; connect-src 'self'; img-src data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self._security_headers()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _client_ip(self) -> str:
        """Client address, trusting X-Forwarded-For only from a loopback proxy."""
        peer = str(self.client_address[0])
        if _client_is_loopback(peer):
            forwarded = self.headers.get("X-Forwarded-For", "")
            first = forwarded.split(",")[0].strip()
            if first:
                try:
                    ipaddress.ip_address(first)
                    return first
                except ValueError:
                    pass
        return peer

    def _claim_enroll(self) -> None:
        from . import enroll
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > 4096:
            self._json(413, {"error": "request too large"}); return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"}); return
        if not isinstance(body, dict):
            self._json(400, {"error": "JSON object required"}); return
        code = str(body.get("code") or "")
        try:
            record = self._enroll_store().lookup(
                code, ip=self._client_ip())
        except enroll.EnrollError as exc:
            status = (410 if exc.reason in ("used", "expired")
                      else 403 if exc.reason == "address" else 404)
            self._json(status, {"error": str(exc)}); return
        client = getattr(self, "wyrm_control", None)
        if not client or not client.configured:
            self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
        profile_id = str(record.get("p"))
        try:
            self._audit("wyrm_profile_enroll_view", target=profile_id,
                        critical=True)
        except Exception:  # noqa: BLE001 - never fetch without an audit entry
            self._json(500, {"error": "audit write failed; credentials not fetched"}); return
        # Claim the code before fetching: two concurrent requests must not
        # both receive the same one-time profile.
        if not self._enroll_store().consume(code):
            self._json(410, {"error": "this code was already used"}); return
        try:
            upstream = client.open_artifact(profile_id)
        except WyrmControlError as exc:
            self._json(exc.status or 503, {"error": str(exc)}); return
        try:
            data = upstream.read(1_000_000)
        finally:
            upstream.close()
        content = data.decode("utf-8", "replace")
        kind = record.get("k") or ""
        self._json(200, {"name": record.get("n"), "kind": kind,
                         "content": content,
                         "qr": _qr_data_url(content) if kind == "wireguard" else ""})

    def _proxy_idp(self) -> None:
        """Serve the identity-provider login under the Oculi origin.

        Keeping Keycloak behind /signin gives users one origin and one cookie
        scope without publishing a second web application. Only the Oculi
        realm and its theme resources are exposed; the master realm and the
        admin console stay blocked.
        """
        parsed = urlparse(self.path)
        target_path = _safe_idp_path(
            parsed.path, self.oidc.issuer if self.oidc else None)
        if target_path is None:
            self._json(404, {"error": "not found"})
            return
        if not self._rate_ok(parsed.path):
            return
        upstream = urlparse(self.idp_upstream or "")
        if upstream.scheme != "http" or not upstream.hostname:
            self._json(502, {"error": "identity provider proxy is misconfigured"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._json(400, {"error": "invalid Content-Length"}); return
        if length < 0 or length > self.MAX_BODY:
            self._json(413, {"error": "request body too large"}); return
        body = self.rfile.read(length) if length else b""
        hop = {
            "connection", "keep-alive", "proxy-authenticate",
            "proxy-authorization", "te", "trailer", "transfer-encoding",
            "upgrade", "content-length", "accept-encoding",
        }
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in hop}
        app_cookies = {"oculi_session", "oculi_oidc",
                       "oculi_oidc_retry", "oculi_saml"}
        for name in list(headers):
            lower = name.lower()
            if lower == "authorization":
                headers.pop(name)
            elif lower == "cookie":
                kept = []
                for part in headers[name].split(";"):
                    cookie_name = part.strip().partition("=")[0]
                    if cookie_name and cookie_name not in app_cookies:
                        kept.append(part.strip())
                if kept:
                    headers[name] = "; ".join(kept)
                else:
                    headers.pop(name)
        host = self.headers.get("Host", "localhost:7777")
        headers["Host"] = host
        headers["X-Forwarded-Host"] = host
        headers["X-Forwarded-Proto"] = "https" if self.tls else "http"
        headers["X-Forwarded-For"] = (
            self.client_address[0] if self.client_address else "?")
        headers["Connection"] = "close"
        if body:
            headers["Content-Length"] = str(len(body))
        target = target_path
        if parsed.query:
            target += "?" + parsed.query
        attempts = 2 if self.command in ("GET", "HEAD") else 1
        last_exc = None
        for attempt in range(attempts):
            try:
                conn = http.client.HTTPConnection(
                    upstream.hostname, upstream.port or 80, timeout=30)
                conn.request(self.command, target, body=body or None,
                             headers=headers)
                resp = conn.getresponse()
                # Cap the buffered body: login pages/themes run on the request
                # thread, so an unbounded read() could pin it on a large asset.
                data = resp.read(self._IDP_MAX_RESPONSE)
                last_exc = None
                break
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(0.05)
        if last_exc is not None:
            print(f"oculi: idp proxy failed: {last_exc}", file=sys.stderr)
            self._json(502, {"error": "identity provider unavailable"}); return
        self.send_response(resp.status, resp.reason)
        for key, value in resp.getheaders():
            if key.lower() in hop:
                continue
            self.send_header(key, value)
        if self.command != "HEAD" and resp.status not in (204, 304):
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD" and data:
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    # ---- OIDC flow cookies ----
    _OIDC_COOKIE = "oculi_oidc"
    _OIDC_RETRY_COOKIE = "oculi_oidc_retry"
    _OIDC_MAX_STATES = 8

    def _cookie_map(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name:
                out[name] = value
        return out

    def _oidc_states(self) -> list[str]:
        raw = self._cookie_map().get(self._OIDC_COOKIE, "")
        return [state for state in raw.split(".") if state]

    def _oidc_cookie(self, states: list[str], max_age: int = 600) -> str:
        value = ".".join(states[-self._OIDC_MAX_STATES:])
        cookie = (f"{self._OIDC_COOKIE}={value}; HttpOnly; SameSite=Lax; "
                  f"Path=/; Max-Age={max_age}")
        if self.tls:
            cookie += "; Secure"
        return cookie

    def _oidc_retry_or_error(self, state: str = "") -> None:
        """Recover once from a stale/overwritten flow, then show a clean page."""
        # The state prefix is a cookie-independent loop guard for browsers
        # that drop the retry cookie between redirects.
        if (state.startswith("retry-")
                or self._cookie_map().get(self._OIDC_RETRY_COOKIE)):
            self._oidc_error_page()
            return
        retry = (f"{self._OIDC_RETRY_COOKIE}=1; HttpOnly; SameSite=Lax; "
                 f"Path=/; Max-Age=30")
        if self.tls:
            retry += "; Secure"
        self._redirect("/auth/oidc/start?next=%2F&retry=1",
                       {"Set-Cookie": retry})

    def _oidc_error_page(self) -> None:
        body = """<!doctype html><meta charset=utf-8><title>OCULI</title>
<style>
html,body{margin:0;min-height:100%;background:#000;color:#f1f1ee;
font-family:Inter,system-ui,sans-serif}
main{min-height:100vh;display:flex;flex-direction:column;align-items:center;
justify-content:center;gap:12px;text-align:center;padding:24px}
img{width:84px;height:84px;border-radius:50%}
h1{font-size:18px;margin:8px 0 0;letter-spacing:.22em;text-indent:.22em}
p{color:#9a9b96;font-size:13px;max-width:360px;line-height:1.5;margin:0}
a{display:inline-block;margin-top:10px;padding:10px 24px;background:#b5544f;
color:#fff;text-decoration:none;text-transform:uppercase;letter-spacing:.12em;
font-size:11px;font-weight:700}
a:hover{background:#fff;color:#000}
</style><main><img src="/static/icons/spider-face.svg" alt="">
<h1>OCULI</h1><p>Sign-in could not be completed because the login session
expired or was interrupted.</p><a href="/auth/oidc/start?next=%2F">Sign in again</a>
</main>"""
        self._html(401, body.encode())

    # ---- auth ----
    def _token(self) -> str | None:
        h = self.headers.get("Authorization", "")
        if h.lower().startswith("bearer "):
            return h[7:].strip()
        # Browser session cookie (lets EventSource and window.open work).
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "oculi_session" and value:
                return value
        # Explicit query token is limited to the SSE endpoint.  EventSource
        # cannot set an Authorization header; every other caller (including
        # state-changing methods) must use a Bearer header or the HttpOnly
        # session cookie, so tokens do not leak through arbitrary URLs.
        if urlparse(self.path).path == "/stream":
            qs = parse_qs(urlparse(self.path).query)
            return qs.get("token", [None])[0] or None
        return None

    def _ok(self, action: str) -> bool:
        return self.auth.authorized(self._token(), action)

    def _session(self) -> dict:
        return self.auth.session(self._token()) or {}

    def _deny(self) -> None:
        """401 without a session, 403 when the session's role is insufficient."""
        if self._session():
            self._json(403, {"error": "forbidden"})
        else:
            self._json(401, {"error": "unauthorized"})

    def _actor(self) -> str:
        session = self._session()
        return session.get("username", "local") if session else "local"

    def _tenant_filter(self) -> str | None:
        """Return the tenant filter for this request; None means all."""
        if not self.tenancy_enabled:
            return None
        session = self._session()
        if not session:
            return "default"
        if session.get("role") == "admin":
            qs = parse_qs(urlparse(self.path).query)
            requested = qs.get("tenant", [""])[0]
            return requested[:64] if requested and requested != "*" else None
        return session.get("tenant", "default")

    def _tenant_quota(self, tenant: str | None) -> int:
        if not self.tenancy_enabled or not tenant:
            return 0
        try:
            return int(self.tenant_quotas.get(tenant,
                                              self.tenant_max_events) or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _case_uuid_ok(case_id: str) -> bool:
        return bool(re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            str(case_id or "")))

    def _case_ok(self, case_id: str) -> bool:
        """Reject cross-tenant case IDs when tenancy is enabled."""
        if not self.tenancy_enabled:
            return True
        tenant = self._tenant_filter()
        if tenant is None:
            return True
        state = self.storage.get_case_state(case_id, tenant=self._tenant_filter())
        if state.get("tenant"):
            return state["tenant"] == tenant
        if self.storage.get_case(case_id, tenant=tenant):
            return True
        # Legacy dynamically-grouped case ids: bounded early-exit check instead
        # of building the whole cases() group map (which decodes up to 50k
        # payloads twice per case-scoped request).
        for window in (0, self.case_window_seconds):
            if self.storage.case_group_exists(
                    case_id, tenant=tenant, window_seconds=window):
                return True
        return False

    def _guard_sso_last_admin(self, user: dict) -> bool:
        """Refuse an SSO deletion/disable that removes the last admin."""
        if not self.oidc or not self.keycloak_admin:
            return True
        admin_emails = set(getattr(self.oidc, "admin_emails", set()) or set())
        if not admin_emails:
            return True
        local_admin_count = sum(
            1 for item in self.auth.list_users()
            if item.get("role") == "admin" and not item.get("disabled"))
        try:
            sso_users = self.keycloak_admin.list_users(500)
        except KeycloakAdminError as exc:
            self._json(502, {
                "error": "cannot verify the administrator count",
                "detail": str(exc)[:200],
            })
            return False
        if last_admin_blocked(user, admin_emails, local_admin_count,
                              sso_users):
            self._json(400, {
                "error": "cannot remove the last Oculi administrator"})
            return False
        return True

    def _audit(self, action: str, target: str | None = None, detail=None,
               actor: str | None = None, *, critical: bool = False) -> None:
        try:
            self.storage.audit(actor or self._actor(), action, target, detail,
                               tenant=self._tenant_filter() or "default")
        except Exception as exc:  # noqa: BLE001
            # An audit write failure is a security event.  Non-critical
            # telemetry can continue, but privileged state changes must not
            # silently lose their audit trail.
            print(f"oculi: audit write failed for {action!r}: {exc}",
                  file=sys.stderr)
            if critical:
                raise

    # ---- routing ----
    def _serve_ca(self) -> None:
        """Offer the local CA so devices can trust this console once."""
        try:
            body = Path(self.ca_file).read_bytes() if self.ca_file else b""
        except OSError:
            body = b""
        if not body:
            self._json(404, {"error": "no local CA is configured"}); return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-x509-ca-cert")
        self.send_header("Content-Disposition",
                         'attachment; filename="oculi-ca.crt"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _serve_static(self, rel: str) -> None:
        # safe join inside WEB_DIR (no traversal)
        target = (STATIC_DIR / rel).resolve()
        if STATIC_DIR.resolve() not in target.parents and target != STATIC_DIR.resolve():
            self._json(404, {"error": "not found"}); return
        try:
            st = target.stat()
        except OSError:
            self._json(404, {"error": "not found"}); return
        if not target.is_file():
            self._json(404, {"error": "not found"}); return
        suffix = target.suffix.lower()
        key = (str(target), st.st_mtime_ns, st.st_size)
        cached = _STATIC_CACHE.get(key)
        if cached is None:
            raw = target.read_bytes()
            etag = '"' + hashlib.sha256(raw).hexdigest()[:32] + '"'
            gz = (gzip.compress(raw, compresslevel=6, mtime=0)
                  if suffix in _COMPRESSIBLE and len(raw) >= 1024 else None)
            cached = (etag, raw, gz)
            if len(_STATIC_CACHE) >= _STATIC_CACHE_MAX:
                _STATIC_CACHE.clear()
            _STATIC_CACHE[key] = cached
        etag, raw, gz = cached
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache, must-revalidate")
            self._security_headers()
            self.end_headers()
            return
        compress = gz is not None and _accepts_gzip(self.headers)
        body = gz if compress else raw
        self.send_response(200)
        self.send_header("Content-Type", _MIME.get(suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        if rel == "sw.js":
            # The worker lives under /static but must control the whole app.
            self.send_header("Service-Worker-Allowed", "/")
        self.send_header("Cache-Control", "no-cache, must-revalidate")
        self.send_header("ETag", etag)
        if suffix in _COMPRESSIBLE:
            self.send_header("Vary", "Accept-Encoding")
        if compress:
            self.send_header("Content-Encoding", "gzip")
        self._security_headers()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _scim(self, method: str) -> None:
        """Dispatch a SCIM 2.0 request after bearer-token authentication."""
        if not self.scim or not self.scim.authorized(self.headers):
            self._json(401, {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "detail": "unauthorized", "status": "401",
            }, {"WWW-Authenticate": "Bearer"})
            return
        path = urlparse(self.path).path
        body = None
        if method in ("POST", "PUT", "PATCH"):
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                self._json(400, {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                    "detail": "invalid JSON", "status": "400",
                })
                return
        try:
            status, payload, headers = self.scim.handle(
                method, path, parse_qs(urlparse(self.path).query), body)
        except SCIMError as exc:
            err = {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "detail": exc.detail,
                "status": str(exc.status),
            }
            if exc.scim_type:
                err["scimType"] = exc.scim_type
            self._json(exc.status, err)
            return
        if method in ("POST", "PUT", "PATCH", "DELETE") and status < 300:
            target = ""
            if isinstance(payload, dict):
                target = str(payload.get("userName") or "")
            if not target:
                target = path.rstrip("/").rsplit("/", 1)[-1][:64]
            self._audit(f"scim_{method.lower()}", target=target,
                        detail={"status": status}, actor="scim", critical=True)
        if status == 204:
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            self._cors()
            self.end_headers()
            return
        self._json(status, payload, headers)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if not self._host_ok():
            self._json(403, {"error": "host not allowed"})
            return
        if self.agent_only and path not in ("/health", "/auth/me"):
            self._json(404, {"error": "not found"})
            return
        if path == "/ca.crt":
            self._serve_ca()
            return
        if self.enroll_only and path != "/enroll":
            self._json(404, {"error": "not found"})
            return
        if path != "/health":
            location = self._canonical_location()
            if location:
                self.send_response(301)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
        if self.idp_upstream and (path == "/signin" or path.startswith("/signin/")):
            self._proxy_idp()
            return
        if not self._rate_ok(path):
            return
        if path.startswith(SCIM_BASE):
            self._scim("GET")
            return

        if path in ("/", "/index.html"):
            self._serve_dashboard()
            return
        if path in ("/headless", "/headless.html"):
            self._serve_headless()
            return
        if path == "/enroll":
            self._serve_enroll_page()
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return
        if path == "/health":
            # Liveness only. Counts and auth state can identify a SIEM without
            # authentication, so they stay behind /api/status.
            self._json(200, {"status": "ok"})
            return
        if path == "/auth/me":
            if not self.auth.enforced:
                self._json(200, {"username": "local", "role": "admin", "enforced": False})
                return
            session = self.auth.session(self._token())
            if not session:
                self._json(401, {"error": "unauthorized"})
                return
            self._json(200, {"username": session["username"],
                             "role": session["role"],
                             "tenant": session.get("tenant", "default"),
                             "enforced": True,
                             "external": bool(session.get("external")),
                             "provider": "oidc" if session.get("external") else "local",
                             "password_change": bool(self.keycloak_admin)})
            return

        if path == "/tabs":
            self._json(200, {"tabs": self._tabs()})
            return

        if path.startswith("/api/v1/"):
            self._control_get(path)
            return

        if path == "/api/auth":
            self._json(200, {
                "local": not bool((self.oidc and
                                   self.oidc.cfg.get("disable_local"))
                                  or (self.saml and
                                      self.saml.cfg.get("disable_local"))),
                "oidc": self.oidc.public_config() if self.oidc else
                        {"enabled": False},
                "saml": self.saml.public_config() if self.saml else
                        {"enabled": False},
                "password_change": bool(self.keycloak_admin),
            })
            return
        elif path == "/auth/saml/metadata":
            if not self.saml:
                self._json(404, {"error": "SAML is not configured"}); return
            body = self.saml.metadata().encode()
            self._bytes(200, body, "application/samlmetadata+xml")
        elif path == "/auth/saml/start":
            if not self.saml:
                self._json(404, {"error": "SAML is not configured"}); return
            qs = parse_qs(urlparse(self.path).query)
            next_path = _safe_next_path(qs.get("next", ["/"])[0])
            flow = self.saml.start(next_path)
            # SAML HTTP-POST comes from the IdP as a cross-site POST; Lax
            # cookies are not sent on that request. Use None+Secure on TLS.
            same_site = "None" if self.tls else "Lax"
            cookie = (f"oculi_saml={flow['state']}; HttpOnly; "
                      f"SameSite={same_site}; Path=/; Max-Age=600")
            if self.tls:
                cookie += "; Secure"
            self._redirect(flow["url"], {"Set-Cookie": cookie})
        elif path == "/auth/oidc/start":
            if not self.oidc:
                self._json(404, {"error": "OIDC is not configured"}); return
            qs = parse_qs(urlparse(self.path).query)
            next_path = _safe_next_path(qs.get("next", ["/"])[0])
            retry = qs.get("retry", [""])[0] == "1"
            try:
                flow = self.oidc.start(
                    next_path, state_prefix="retry-" if retry else "")
            except OIDCError:
                self._json(503, {"error": "OIDC provider unavailable"}); return
            states = [s for s in self._oidc_states() if s != flow["state"]]
            states.append(flow["state"])
            self._redirect(flow["url"],
                           {"Set-Cookie": self._oidc_cookie(states)})
        elif path == "/auth/oidc/callback":
            if not self.oidc:
                self._json(404, {"error": "OIDC is not configured"}); return
            qs = parse_qs(urlparse(self.path).query)
            state = qs.get("state", [""])[0]
            states = self._oidc_states()
            if not state or state not in states:
                self._audit("login_oidc_state_mismatch", target="oidc",
                            detail={"state_present": bool(state)},
                            actor="anonymous")
                self._oidc_retry_or_error(state); return
            try:
                pending = self.oidc.consume(state)
            except OIDCError as exc:
                self._audit("login_oidc_state_expired", target="oidc",
                            detail={"error": str(exc)[:200]},
                            actor="anonymous")
                self._oidc_retry_or_error(state); return
            code = qs.get("code", [""])[0]
            if not code:
                self._audit("login_oidc_failed", target="oidc",
                            detail={"error": "provider returned no code"},
                            actor="anonymous")
                self._oidc_error_page(); return
            try:
                claims = self.oidc.exchange(
                    code, pending["verifier"], pending["nonce"])
                identity = self.oidc.identity(claims)
            except OIDCError as exc:
                self._audit("login_oidc_failed", target="oidc",
                            detail={"error": str(exc)[:200]},
                            actor="anonymous")
                self._oidc_error_page(); return
            try:
                token = self.auth.external_login(
                    identity["username"], identity["role"], identity["tenant"],
                    subject=str(claims.get("sub") or "") or None,
                    sid=str(claims.get("sid") or "") or None)
            except ValueError:
                self._audit("login_oidc_disabled",
                            target=identity["username"], actor="anonymous")
                self._json(403, {"error": "user is disabled"})
                return
            session = self.auth.session(token) or {}
            max_age = self.auth.session_ttl if self.auth.session_ttl > 0 else 86400
            cookie = (f"oculi_session={token}; HttpOnly; SameSite=Lax; "
                      f"Path=/; Max-Age={max_age}")
            if self.tls:
                cookie += "; Secure"
            self._audit("login_oidc", target=identity["username"],
                        detail={"ip": self.client_address[0]
                                if self.client_address else "?"},
                        actor=identity["username"])
            remaining = [s for s in states if s != state]
            retry_clear = (f"{self._OIDC_RETRY_COOKIE}=; HttpOnly; "
                           f"SameSite=Lax; Path=/; Max-Age=0")
            if self.tls:
                retry_clear += "; Secure"
            set_cookies = [
                cookie,
                self._oidc_cookie(remaining, max_age=600 if remaining else 0),
                retry_clear,
            ]
            self._redirect(pending["next"],
                           [("Set-Cookie", c) for c in set_cookies])

        if not self._ok("read"):
            self._deny()
            return

        if path == "/counts":
            self._json(200, {"counts": self.storage.counts(
                tenant=self._tenant_filter())})
        elif path == "/events":
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = int(qs.get("limit", ["100"])[0])
            except (TypeError, ValueError):
                self._json(400, {"error": "limit must be an integer"})
                return
            limit = max(0, min(limit, 1000))
            q = qs.get("q", [None])[0]
            if q is not None and len(q) > 2000:
                self._json(400, {"error": "q must be at most 2000 characters"})
                return
            try:
                events = self.storage.query(
                    event_type=qs.get("event_type", [None])[0],
                    source=qs.get("source", [None])[0],
                    host=qs.get("host", [None])[0],
                    since=qs.get("since", [None])[0],
                    until=qs.get("until", [None])[0],
                    q=q,
                    ack_status=qs.get("ack_status", [None])[0],
                    limit=limit,
                    tenant=self._tenant_filter(),
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            self._json(200, {"events": events})
        elif path == "/stream":
            self._sse()
        elif path == "/api/searches":
            self._json(200, {"searches": self.storage.list_saved_searches(
                tenant=self._tenant_filter())})
        elif path == "/api/report":
            self._serve_report()
        elif path == "/api/cases":
            qs = parse_qs(urlparse(self.path).query)
            try:
                window = int(qs.get("window_seconds", [self.case_window_seconds])[0])
            except (TypeError, ValueError):
                window = self.case_window_seconds
            # 0 groups across all retained alerts; cap at 30 days.
            window = max(0, min(window, 30 * 86400))
            # Bound the dynamic-group scan to the retention window so a case
            # list never re-decodes alerts that retention has already aged out.
            since = (datetime.now(timezone.utc)
                     - timedelta(days=max(1, self.storage.retention_days))).strftime(
                         "%Y-%m-%dT%H:%M:%SZ")
            self._json(200, {"window_seconds": window,
                             "cases": self.storage.cases(
                                 window_seconds=window,
                                 tenant=self._tenant_filter(),
                                 since=since)})
        elif path.startswith("/api/cases/") and path.endswith("/timeline"):
            if not self._ok("read"):
                self._deny(); return
            case_id = path[len("/api/cases/"):-len("/timeline")][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = int(qs.get("limit", ["200"])[0])
            except (TypeError, ValueError):
                self._json(400, {"error": "limit must be an integer"}); return
            timeline = self.storage.case_timeline(
                case_id, limit=limit, tenant=self._tenant_filter())
            if timeline is None:
                self._json(404, {"error": "case host not found"}); return
            self._json(200, timeline)
        elif path.startswith("/api/cases/") and path.endswith("/related"):
            if not self._ok("read"):
                self._deny(); return
            case_id = path[len("/api/cases/"):-len("/related")][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = int(qs.get("limit", ["50"])[0])
            except (TypeError, ValueError):
                self._json(400, {"error": "limit must be an integer"}); return
            related = self.storage.case_related(
                case_id, limit=limit, tenant=self._tenant_filter())
            if related is None:
                self._json(404, {"error": "case host not found"}); return
            self._json(200, related)
        elif path.startswith("/api/cases/") and "/attachments" in path:
            if not self._ok("read"):
                self._deny(); return
            rest = path[len("/api/cases/"):]
            if rest.endswith("/attachments"):
                case_id = rest[:-len("/attachments")][:64]
                if not case_id or "/" in case_id or not self._case_ok(case_id):
                    self._json(404, {"error": "not found"}); return
                self._json(200, {"attachments":
                                 self.storage.case_attachments(case_id, tenant=self._tenant_filter())})
            elif "/attachments/" in rest:
                case_id, raw_id = rest.split("/attachments/", 1)
                case_id = case_id[:64]
                if not self._case_ok(case_id):
                    self._json(404, {"error": "not found"}); return
                try:
                    attachment_id = int(raw_id)
                except ValueError:
                    self._json(400, {"error": "bad attachment id"}); return
                attachment = self.storage.get_case_attachment(
                    case_id, attachment_id, tenant=self._tenant_filter())
                if attachment is None:
                    self._json(404, {"error": "attachment not found"}); return
                self._audit("case_attachment_download", target=case_id,
                            detail={"attachment_id": attachment_id})
                name = quote(str(attachment["filename"]), safe="")
                self._bytes(
                    200, attachment["data"], "application/octet-stream",
                    {"Content-Disposition":
                     f"attachment; filename=\"attachment\"; filename*=UTF-8''{name}"},
                )
            else:
                self._json(404, {"error": "not found"})
        elif path.startswith("/api/cases/") and path.endswith("/export"):
            if not self._ok("read"):
                self._deny(); return
            case_id = path[len("/api/cases/"):-len("/export")][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            self._json(200, {
                "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "case": self.storage.get_case_state(case_id, tenant=self._tenant_filter()),
                "comments": self.storage.case_comments(case_id, tenant=self._tenant_filter()),
                "evidence": self.storage.case_evidence(case_id, tenant=self._tenant_filter()),
                "attachments": self.storage.case_attachments(case_id, tenant=self._tenant_filter()),
                "activity": self.storage.case_activity(case_id, tenant=self._tenant_filter()),
            })
        elif path.startswith("/api/cases/"):
            if not self._ok("read"):
                self._deny(); return
            case_id = path[len("/api/cases/"):][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            self._json(200, {
                "case": self.storage.get_case_state(case_id, tenant=self._tenant_filter()),
                "comments": self.storage.case_comments(case_id, tenant=self._tenant_filter()),
                "evidence": self.storage.case_evidence(case_id, tenant=self._tenant_filter()),
                "attachments": self.storage.case_attachments(case_id, tenant=self._tenant_filter()),
                "activity": self.storage.case_activity(case_id, tenant=self._tenant_filter()),
            })
        elif path == "/api/mitre":
            self._json(200, mitre.aggregate(
                self.storage.alert_meta_events(tenant=self._tenant_filter()),
                self.mitre_map))
        elif path == "/api/detections":
            if not self._ok("read"):
                self._deny(); return
            items = []
            for rule in (self.sigma_rules or []):
                items.append({
                    "id": rule.get("id") or rule.get("title") or "sigma",
                    "title": rule.get("title") or "Sigma rule",
                    "type": "sigma",
                    "level": str(rule.get("level", "medium")).upper(),
                    "tags": [str(t) for t in (rule.get("tags") or [])],
                    "description": str(rule.get("description") or ""),
                    "timeframe": bool((rule.get("detection") or {}).get("timeframe")),
                })
            for rule in (self.correlator.rules or []):
                items.append({
                    "id": rule.get("id") or rule.get("title") or "correlation",
                    "title": rule.get("title") or rule.get("id") or "Correlation rule",
                    "type": str(rule.get("type") or "match"),
                    "level": str(rule.get("severity", "MEDIUM")).upper(),
                    "tags": [],
                    "description": str(rule.get("description") or ""),
                    "timeframe": bool(rule.get("threshold") or rule.get("sequence")),
                })
            items.sort(key=lambda r: (r["type"], r["title"].lower()))
            coverage = mitre.rule_coverage(self.sigma_rules or [])
            coverage["correlation_rules"] = sum(
                1 for x in items if x["type"] != "sigma")
            self._json(200, {"detections": items,
                             "sigma": sum(1 for x in items if x["type"] == "sigma"),
                             "correlation": sum(1 for x in items if x["type"] != "sigma"),
                             "coverage": coverage})
        elif path == "/api/status":
            self._json(200, self._status())
        elif path == "/api/wyrm/actions/capabilities":
            if not self._ok("admin"):
                self._deny(); return
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(200, {"capabilities": [], "configured": False,
                                 "error": "Wyrmwood local control API is not configured"}); return
            try:
                caps = client.action_capabilities()
            except WyrmControlError as exc:
                self._json(501 if exc.status in (0, 404, 405, 501) else (exc.status or 503),
                           {"capabilities": [], "configured": True,
                            "error": str(exc)}); return
            self._json(200, {"capabilities": caps, "configured": True}); return
        elif path.startswith("/api/wyrm/actions/") and path != "/api/wyrm/actions/":
            if not self._ok("admin"):
                self._deny(); return
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            action_id = path[len("/api/wyrm/actions/"):].strip("/")
            try:
                result = client.action_status(action_id)
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)}); return
            self._json(200, result); return
        elif path == "/api/wyrm/profiles":
            if not self._ok("read"):
                self._deny(); return
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                # Capability discovery, not a server failure: the Web UI can
                # render an explicit not-configured state without a console
                # error on every Settings visit.
                self._json(200, {
                    "profiles": [],
                    "configured": False,
                    "error": "Wyrmwood local control API is not configured",
                }); return
            try:
                self._json(200, {"profiles": client.list_profiles(),
                                 "configured": True})
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)})
        elif path.startswith("/api/wyrm/profiles/") and path.endswith("/artifact"):
            if not self._ok("admin"):
                self._deny(); return
            profile_id = path[len("/api/wyrm/profiles/"):-len("/artifact")]
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            # Audit the intent before the upstream one-time artifact is
            # consumed.  If the audit write fails, no artifact is fetched.
            try:
                self._audit("wyrm_profile_download", target=profile_id,
                            critical=True)
            except Exception:
                self._json(500, {"error": "audit write failed; artifact not fetched"})
                return
            try:
                upstream = client.open_artifact(profile_id)
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)}); return
            try:
                ctype = upstream.headers.get("Content-Type") or "application/octet-stream"
                filename = profile_artifact_filename(
                    profile_id, ctype,
                    upstream.headers.get("Content-Disposition") or "")
                length = upstream.headers.get("Content-Length")
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{filename}"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Pragma", "no-cache")
                self._security_headers()
                self._cors()
                if length:
                    self.send_header("Content-Length", length)
                self.end_headers()
                while True:
                    chunk = upstream.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                upstream.close()
        elif path == "/api/audit":
            if not self._ok("audit"):
                self._deny(); return
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = int(qs.get("limit", ["500"])[0])
            except (TypeError, ValueError):
                self._json(400, {"error": "limit must be an integer"}); return
            self._json(200, {"audit": self.storage.list_audit(
                limit, tenant=self._tenant_filter())})
        elif path == "/api/risk":
            if not self._ok("read"):
                self._deny(); return
            self._json(200, self.risk_engine.snapshot(
                           20, tenant=self._tenant_filter())
                       if self.risk_engine else
                       {"entities": [], "total_alerts": 0, "scope": "process"})
        elif path == "/api/alerts/review-candidates":
            if not self._ok("read"):
                self._deny(); return
            self._json(200, {"candidates":
                             self.storage.alert_review_candidates(
                                 tenant=self._tenant_filter())})
        elif path == "/api/alerts":
            qs = parse_qs(urlparse(self.path).query)
            try:
                summary = self.storage.alert_summary(
                    tenant=self._tenant_filter(),
                    since=qs.get("since", [None])[0],
                    until=qs.get("until", [None])[0])
            except ValueError:
                self._json(400, {"error": "invalid since or until"})
                return
            self._json(200, summary)
        elif path == "/api/reports":
            self._json(200, {"reports": self.storage.list_reports(
                tenant=self._tenant_filter())})
        elif path == "/api/reports/diff":
            qs = parse_qs(urlparse(self.path).query)
            try:
                base = int(qs.get("base", ["0"])[0])
                target = int(qs.get("target", ["0"])[0])
            except ValueError:
                self._json(400, {"error": "bad ids"}); return
            diff = self.storage.report_diff(
                base, target, tenant=self._tenant_filter())
            if diff is None:
                self._json(404, {"error": "report not found"})
            else:
                self._json(200, diff)
        elif path.startswith("/api/reports/"):
            try:
                rid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            rep = self.storage.get_report(rid, tenant=self._tenant_filter())
            if rep is None:
                self._json(404, {"error": "not found"})
            else:
                self._json(200, rep)
        elif path == "/api/fields":
            try:
                fields = self.storage.discover_fields()
            except Exception as exc:  # noqa: BLE001
                if _query_timed_out(exc):
                    self._json(504, {"error": "field discovery timed out"})
                    return
                raise
            self._json(200, {"fields": fields})
        elif path == "/api/objects":
            qs = parse_qs(urlparse(self.path).query)
            self._json(200, {"objects": self.storage.list_objects(
                qs.get("type", [None])[0], tenant=self._tenant_filter())})
        elif path.startswith("/api/objects/"):
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            obj = self.storage.get_object(oid, tenant=self._tenant_filter())
            if obj is None:
                self._json(404, {"error": "not found"})
            else:
                self._json(200, obj)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        if not self._host_ok():
            self._json(403, {"error": "host not allowed"})
            return
        if not self._on_canonical_host():
            self._json(421, {"error": "use the canonical dashboard hostname"})
            return
        if self.idp_upstream and (path == "/signin" or path.startswith("/signin/")):
            self._proxy_idp()
            return
        if self.agent_only and path != "/ingest":
            self._json(404, {"error": "not found"})
            return
        if self.enroll_only and path != "/enroll/claim":
            self._json(404, {"error": "not found"})
            return
        if path == "/ingest":
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._json(415, {"error": "ingest requires Content-Type: application/json"})
                return
        if not self.tls and path == "/ingest":
            self._json(426, {"error": "event ingest requires the TLS listener"})
            return
        # SAML ACS and OIDC back-channel logout are cross-site POSTs from the
        # IdP; their signed assertion/logout token is the authenticity control.
        # SCIM is server-to-server and uses its own bearer token.
        if path not in ("/auth/saml/acs", "/auth/oidc/logout",
                        "/auth/backchannel-logout") and not self._origin_ok():
            self._json(403, {"error": "cross-origin request rejected"})
            return
        if not self._rate_ok(path) or not self._body_ok():
            return
        if path.startswith(SCIM_BASE):
            self._scim("POST")
            return

        if path == "/auth/saml/acs":
            self._saml_acs()
            return
        if path in ("/auth/oidc/logout", "/auth/backchannel-logout"):
            self._oidc_logout()
            return

        if path.startswith("/api/v1/"):
            self._control_post(path)
            return

        if path == "/api/search":
            if not self._ok("read"):
                self._deny()
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return
            body = body if isinstance(body, dict) else {}
            if (body.get("q") is not None
                    and len(str(body.get("q"))) > 2000):
                self._json(400, {"error": "q must be at most 2000 characters"})
                return
            try:
                res = self._safe_search(
                    q=body.get("q"), event_type=body.get("event_type"),
                    event_types=body.get("event_types"),
                    source=body.get("source"), host=body.get("host"),
                    since=body.get("since"), until=body.get("until"),
                    size=body.get("size", 50), offset=body.get("offset", 0),
                    sort=body.get("sort", "ts"), order=body.get("order", "desc"),
                    aggs=body.get("aggs"), interval=body.get("interval", 60),
                    filters=body.get("filters"),
                    ack_status=body.get("ack_status"),
                    assignee=(str(body.get("assignee")).strip() or None)
                    if body.get("assignee") else None,
                    unassigned=bool(body.get("unassigned")),
                    search_after=body.get("search_after"),
                    count=bool(body.get("count", True)),
                    tenant=self._tenant_filter(),
                )
            except (TypeError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
                return
            if res is None:
                return
            # Attach the entity's decayed risk to each alert hit, so the queue
            # can show it without knowing about the engine.
            if self.risk_engine:
                for hit in res.get("hits") or []:
                    if hit.get("event_type") != "alert":
                        continue
                    data = hit.get("data") or {}
                    entry = self.risk_engine.score_for(
                        data.get("src_ip"), data.get("dest_ip"), hit.get("host"),
                        tenant=str(hit.get("tenant")
                                   or self._tenant_filter() or "default"))
                    if entry:
                        hit["entity_risk"] = entry
            self._json(200, res)
            return

        if path == "/enroll/claim":
            self._claim_enroll()
            return

        if path == "/auth/login":
            self._login()
            return
        if path == "/auth/password":
            self._change_password()
            return
        if path == "/auth/logout":
            self._audit("logout")
            self.auth.logout(self._token() or "")
            self._json(200, {"status": "ok"},
                       {"Set-Cookie": "oculi_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
                                      + ("; Secure" if self.tls else "")})
            return

        if path == "/ingest":
            if not self._ok("ingest"):
                self._deny()
                return
            self._ingest()
            return

        if path.startswith("/api/cases/") and path.endswith("/attachments"):
            if not self._ok("case_edit"):
                self._deny(); return
            case_id = path[len("/api/cases/"):-len("/attachments")][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid JSON"}); return
            raw = body.get("content_b64")
            if not isinstance(raw, str):
                self._json(400, {"error": "content_b64 is required"}); return
            try:
                data = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                self._json(400, {"error": "invalid base64 content"}); return
            if len(data) > MAX_ATTACHMENT_BYTES:
                self._json(413, {"error": "attachment too large"}); return
            try:
                attachment = self.storage.add_case_attachment(
                    case_id, self._actor(), body.get("filename", ""), data,
                    body.get("note"), tenant=self._tenant_filter())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("case_attachment", target=case_id,
                        detail={"attachment_id": attachment["id"],
                                "size": attachment["size"],
                                "sha256": attachment["sha256"]})
            self._json(200, attachment); return

        if path.startswith("/api/cases/") and path.endswith("/merge"):
            if not self._ok("case_edit"):
                self._deny(); return
            target = path[len("/api/cases/"):-len("/merge")][:64]
            if not target or "/" in target or not self._case_ok(target):
                self._json(404, {"error": "not found"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid JSON"}); return
            source_id = str(body.get("source", ""))[:64]
            if not self._case_ok(source_id):
                self._json(404, {"error": "not found"}); return
            try:
                merged = self.storage.merge_cases(
                    target, source_id, tenant=self._tenant_filter(),
                    actor=self._actor())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("case_merge", target=target,
                        detail={"source": merged["source"],
                                "comments": merged["comments"],
                                "evidence": merged["evidence"],
                                "attachments": merged["attachments"]})
            self._json(200, merged); return

        if path.startswith("/api/cases/") and path.endswith("/evidence"):
            if not self._ok("case_edit"):
                self._deny(); return
            case_id = path[len("/api/cases/"):-len("/evidence")][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            try:
                evidence = self.storage.add_case_evidence(
                    case_id, self._actor(), (body or {}).get("kind", ""),
                    (body or {}).get("value", ""), (body or {}).get("note"),
                    tenant=self._tenant_filter(),
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("case_evidence", target=case_id,
                        detail={"evidence_id": evidence["id"],
                                "kind": evidence["kind"]})
            self._json(200, evidence); return

        if path.startswith("/api/cases/") and path.endswith("/comments"):
            if not self._ok("case_edit"):
                self._deny(); return
            case_id = path[len("/api/cases/"):-len("/comments")][:64]
            if not case_id or "/" in case_id or not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            try:
                comment = self.storage.add_case_comment(
                    case_id, self._actor(), (body or {}).get("body", ""),
                    tenant=self._tenant_filter())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("case_comment", target=case_id,
                        detail={"comment_id": comment["id"]})
            self._json(200, comment); return

        if path.startswith("/api/cases/"):
            if not self._ok("case_edit"):
                self._deny(); return
            case_id = path.rsplit("/", 1)[1][:64]
            if not self._case_ok(case_id):
                self._json(404, {"error": "not found"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            try:
                state = self.storage.set_case_state(
                    case_id, body.get("status"), body.get("assignee"),
                    body.get("note"), body.get("due"), body.get("title"),
                    body.get("host"), self._tenant_filter(),
                    body.get("severity"), body.get("category"), self._actor())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("case_state", target=case_id, detail=state)
            self._json(200, state); return

        if path.startswith("/api/alerts/"):
            if not self._ok("alert_ack"):
                self._deny(); return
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
                assignee = body.get("assignee")
                if assignee is None and str(body.get("status") or "").lower() == "ack":
                    # Acknowledging claims the alert for the person doing it.
                    assignee = self._actor()
                state = self.storage.set_alert_state(
                    eid, body.get("status"), assignee,
                    body.get("note"), reason=body.get("reason"),
                    tenant=self._tenant_filter())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("alert_state", target=str(eid), detail=state)
            self._json(200, state); return

        if path == "/api/wyrm/profiles":
            if not self._ok("admin"):
                self._deny(); return
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid JSON"}); return
            try:
                profile = client.issue_profile(
                    body.get("name"), body.get("kind"),
                    int(body.get("ttl_seconds", 86400)))
            except (TypeError, ValueError):
                self._json(400, {"error": "invalid ttl_seconds"}); return
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)}); return
            self._audit("wyrm_profile_issue", target=str(profile.get("id") or ""),
                        detail={"name": profile.get("name"),
                                "kind": profile.get("kind")}, critical=True)
            self._json(201, {"profile": profile}); return

        if path.startswith("/api/wyrm/profiles/") and path.endswith("/rotate"):
            if not self._ok("admin"):
                self._deny(); return
            profile_id = path[len("/api/wyrm/profiles/"):-len("/rotate")]
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid JSON"}); return
            try:
                result = client.rotate_profile(
                    profile_id, int(body.get("ttl_seconds", 86400)))
            except (TypeError, ValueError):
                self._json(400, {"error": "invalid ttl_seconds"}); return
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)}); return
            self._audit("wyrm_profile_rotate", target=profile_id,
                        detail={"new_id": (result.get("profile") or {}).get("id")},
                        critical=True)
            self._json(201, result); return

        if path.startswith("/api/wyrm/profiles/") and path.endswith("/enroll"):
            if not self._ok("admin"):
                self._deny(); return
            profile_id = path[len("/api/wyrm/profiles/"):-len("/enroll")]
            if not re.fullmatch(r"[a-f0-9]{32}", profile_id):
                self._json(400, {"error": "invalid profile id"}); return
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid JSON"}); return
            name = str(body.get("name") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9_. -]{1,64}", name):
                self._json(400, {"error": "invalid device name"}); return
            try:
                ttl = int(body.get("ttl_seconds", 600))
            except (TypeError, ValueError):
                self._json(400, {"error": "invalid ttl_seconds"}); return
            ttl = max(60, min(ttl, 3600))
            bound_ip = str(body.get("ip") or "").strip() or None
            if bound_ip:
                try:
                    ipaddress.ip_address(bound_ip)
                except ValueError:
                    self._json(400, {"error": "invalid ip"}); return
            kind = str(body.get("kind") or "").strip().lower()
            if kind not in ("", "wireguard", "ikev2-psk", "ikev2-psk-android",
                            "ikev2-psk-sswan"):
                kind = ""
            try:
                code, expires = self._enroll_store().mint(
                    profile_id, name, ttl=ttl, ip=bound_ip, kind=kind)
            except OSError as exc:
                self._json(500, {"error": f"enrollment delivery is unavailable: {exc}"}); return
            host = self.headers.get("Host") or "localhost"
            scheme = "https" if self.tls else "http"
            # A device reaches the delivery page through its LAN address, not
            # the console's loopback origin.
            base = getattr(self, "enroll_base_url", None) or f"{scheme}://{host}"
            url = f"{base.rstrip('/')}/enroll#c={code}"
            svg = ""
            try:
                import io
                import qrcode
                import qrcode.image.svg
                image = qrcode.make(
                    url, image_factory=qrcode.image.svg.SvgPathImage,
                    box_size=8, border=2)
                buffer = io.BytesIO()
                image.save(buffer)
                svg = buffer.getvalue().decode("utf-8")
            except Exception:  # noqa: BLE001 - the code alone is enough
                svg = ""
            self._audit("wyrm_profile_enroll_link", target=profile_id,
                        detail={"ttl_seconds": ttl, "ip_bound": bool(bound_ip)},
                        critical=True)
            self._json(201, {
                "url": url,
                "code": code,
                "svg": svg,
                "name": name,
                "profile_id": profile_id,
                "expires_at": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
            }); return

        if path.startswith("/api/wyrm/actions/"):
            if not self._ok("admin"):
                self._deny(); return
            kind = path[len("/api/wyrm/actions/"):].strip("/")
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            if not isinstance(body, dict):
                self._json(400, {"error": "JSON object required"}); return
            try:
                result = client.start_action(kind, body)
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)}); return
            self._audit("wyrm_action", target=str(result.get("action_id") or kind),
                        critical=True,
                        detail={"kind": kind, "device": result.get("target"),
                                "state": result.get("state")})
            self._json(200, result); return

        if path == "/api/reports":
            if not self._ok("save_search"):
                self._deny(); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            report = body.get("report") if isinstance(body, dict) and "report" in body else body
            if not isinstance(report, dict):
                self._json(400, {"error": "report object required"}); return
            report = sbom.normalize(report)
            rid = self.storage.save_report(
                report, body.get("name") if isinstance(body, dict) else None,
                tenant=self._tenant_filter() or "default")
            self._audit("report_save", target=str(rid), detail={"name": body.get("name")})
            self._json(200, {"id": rid}); return

        if path == "/api/objects":
            if not self._ok("save_search"):
                self._deny(); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            oid = self.storage.save_object(
                body.get("type", "dashboard"), body.get("name", "untitled"),
                body.get("payload", {}),
                tenant=self._tenant_filter() or "default")
            self._audit("object_save", target=str(oid),
                        detail={"type": body.get("type"), "name": body.get("name")})
            self._json(200, {"id": oid})
            return

        if path == "/api/searches":
            if not self._ok("save_search"):
                self._deny()
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return
            name = body.get("name", "untitled")
            query = body.get("query", "")
            sid = self.storage.save_search(
                name, query, tenant=self._tenant_filter() or "default")
            self._audit("search_save", target=str(sid), detail={"name": name})
            self._json(200, {"id": sid})
            return

        self._json(404, {"error": "not found"})

    def do_PUT(self):  # noqa: N802
        path = urlparse(self.path).path
        if not self._guard_state_change():
            return
        if path.startswith("/api/v1/"):
            if not self._rate_ok(path) or not self._body_ok():
                return
            self._control_post(path)
            return
        if not self._rate_ok(path) or not self._body_ok():
            return
        if path.startswith(SCIM_BASE):
            self._scim("PUT")
            return
        if path.startswith("/api/objects/"):
            if not self._ok("save_search"):
                self._deny(); return
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"}); return
            updated = self.storage.update_object(
                oid, body.get("payload"), body.get("name"),
                tenant=self._tenant_filter())
            self._audit("object_update", target=str(oid), detail={"updated": updated})
            self._json(200, {"updated": updated})
            return
        self._json(404, {"error": "not found"})

    def do_PATCH(self):  # noqa: N802
        path = urlparse(self.path).path
        if not self._guard_state_change():
            return
        if not self._rate_ok(path) or not self._body_ok():
            return
        if path.startswith(SCIM_BASE):
            self._scim("PATCH")
            return
        self._json(404, {"error": "not found"})

    def do_DELETE(self):  # noqa: N802
        path = urlparse(self.path).path
        if not self._guard_state_change():
            return
        if path.startswith("/api/v1/"):
            if not self._rate_ok(path) or not self._body_ok():
                return
            self._control_delete(path)
            return
        if not self._rate_ok(path):
            return
        if path.startswith(SCIM_BASE):
            self._scim("DELETE")
            return
        if path.startswith("/api/wyrm/profiles/"):
            if not self._ok("admin"):
                self._deny(); return
            profile_id = path.rsplit("/", 1)[-1]
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"error": "Wyrmwood local control API is not configured"}); return
            try:
                result = client.delete_profile(profile_id)
            except WyrmControlError as exc:
                self._json(exc.status or 503, {"error": str(exc)}); return
            self._audit("wyrm_profile_revoke", target=profile_id,
                        critical=True)
            self._json(200, result); return
        if path.startswith("/api/objects/"):
            if not self._ok("save_search"):
                self._deny(); return
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            removed = self.storage.delete_object(
                oid, tenant=self._tenant_filter())
            self._audit("object_delete", target=str(oid), detail={"removed": removed})
            self._json(200, {"removed": removed})
            return
        if path.startswith("/api/reports/"):
            if not self._ok("save_search"):
                self._deny(); return
            try:
                rid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"}); return
            removed = self.storage.delete_report(
                rid, tenant=self._tenant_filter())
            self._audit("report_delete", target=str(rid), detail={"removed": removed})
            self._json(200, {"removed": removed}); return
        if path.startswith("/api/searches/"):
            if not self._ok("save_search"):
                self._deny()
                return
            try:
                sid = int(path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"})
                return
            removed = self.storage.delete_saved_search(
                sid, tenant=self._tenant_filter())
            self._audit("search_delete", target=str(sid), detail={"removed": removed})
            self._json(200, {"removed": removed})
            return
        self._json(404, {"error": "not found"})

    # ---- handlers ----
    def _oidc_logout(self) -> None:
        """OIDC back-channel logout endpoint (IdP -> Oculi)."""
        if not self.oidc:
            self._json(404, {"error": "OIDC is not configured"})
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        token = ""
        if ctype == "application/x-www-form-urlencoded":
            token = (parse_qs(raw.decode("utf-8", "replace"))
                     .get("logout_token", [""])[0])
        elif ctype == "application/json":
            try:
                payload = json.loads(raw or b"{}")
                token = str((payload or {}).get("logout_token") or "")
            except json.JSONDecodeError:
                token = ""
        try:
            claims = self.oidc.verify_logout_token(token)
        except OIDCError as exc:
            self._audit("logout_oidc_backchannel_failed", target="oidc",
                        detail={"error": str(exc)[:200]}, actor="idp")
            self._json(400, {"error": "invalid logout token"})
            return
        removed = self.auth.logout_external(
            subject=str(claims.get("sub") or "") or None,
            sid=str(claims.get("sid") or "") or None)
        self._audit(
            "logout_oidc_backchannel",
            target=str(claims.get("sub") or claims.get("sid") or "oidc"),
            detail={"sessions": removed}, actor="idp")
        self._json(200, {"status": "ok", "sessions": removed})

    def _saml_acs(self) -> None:
        if not self.saml:
            self._json(404, {"error": "SAML is not configured"}); return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        try:
            form = parse_qs(raw.decode())
        except UnicodeDecodeError:
            self._json(400, {"error": "invalid SAML form"}); return
        state = (form.get("RelayState") or [""])[0]
        cookie_state = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "oculi_saml":
                cookie_state = value
        if not state or not hmac.compare_digest(cookie_state, state):
            self._json(401, {"error": "SAML state mismatch"}); return
        try:
            pending = self.saml.consume(state)
            encoded = (form.get("SAMLResponse") or [""])[0]
            xml_bytes = base64.b64decode(encoded, validate=True)
            claims = self.saml.verify_response(
                xml_bytes, pending["request_id"])
            identity = self.saml.identity(claims)
        except (SAMLError, binascii.Error, ValueError) as exc:
            self._audit("login_saml_failed", target="saml",
                        detail={"error": str(exc)[:200]},
                        actor="anonymous")
            self._json(401, {"error": "SAML login failed"}); return
        token = self.auth.external_login(
            identity["username"], identity["role"], identity["tenant"],
            subject=identity.get("subject") or None)
        max_age = self.auth.session_ttl if self.auth.session_ttl > 0 else 86400
        cookie = (f"oculi_session={token}; HttpOnly; SameSite=Lax; "
                  f"Path=/; Max-Age={max_age}")
        if self.tls:
            cookie += "; Secure"
        self._audit("login_saml", target=identity["username"],
                    detail={"ip": self.client_address[0]
                            if self.client_address else "?"},
                    actor=identity["username"])
        self._redirect(pending["next"], {"Set-Cookie": cookie})

    def _login(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"})
            return
        if not isinstance(body, dict):
            self._json(400, {"error": "invalid JSON"})
            return
        username = str(body.get("username", ""))[:200]
        ip = self.client_address[0] if self.client_address else "?"
        keys = (f"ip:{ip}", f"user:{ip}|{username.lower()}")
        limiter = self.login_limiter or RateLimiter()
        for key in keys:
            allowed, retry = limiter.allow(key)
            if not allowed:
                self._json(429, {"error": "too many login attempts", "retry_after": retry},
                           {"Retry-After": str(retry)})
                return
        local_disabled = bool(
            (self.oidc and self.oidc.cfg.get("disable_local"))
            or (self.saml and self.saml.cfg.get("disable_local")))
        if local_disabled:
            if self.oidc and self.oidc.password_login:
                self._oidc_password_login(body, username, ip, keys, limiter)
                return
            self._json(403, {"error": "local login is disabled; use SSO"})
            return
        status, token = self.auth.authenticate_ex(
            username, body.get("password", ""), body.get("otp"))
        if status == "mfa_required":
            # Password was correct; do not consume a failed-attempt slot.
            self._audit("login_mfa_required", target=username, detail={"ip": ip},
                        actor=username)
            self._json(401, {"error": "mfa_required"})
            return
        if not token:
            for key in keys:
                limiter.fail(key)
            self._audit("login_failed", target=username,
                        detail={"ip": ip, "mfa": status == "invalid_otp"},
                        actor=username or "anonymous")
            self._json(401, {"error": "invalid credentials"})
            return
        for key in keys:
            limiter.reset(key)
        self._audit("login", target=username, detail={"ip": ip}, actor=username)
        session = self.auth.session(token) or {}
        max_age = self.auth.session_ttl if self.auth.session_ttl > 0 else 86400
        self._json(
            200,
            {"token": token, "username": session.get("username"),
             "role": session.get("role")},
            {"Set-Cookie": f"oculi_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
                           + ("; Secure" if self.tls else "")},
        )

    def _change_password(self) -> None:
        """Change the signed-in SSO user's Keycloak password.

        The current password is verified by a Direct Access Grant (including
        OTP when enrolled).  The actual reset uses the dedicated Keycloak
        service account, never the master-realm admin password.
        """
        session = self._session()
        if not session:
            self._json(401, {"error": "unauthorized"}); return
        if not session.get("external"):
            self._json(403, {"error": "password change is managed by the identity provider"}); return
        if not self.keycloak_admin or not self.oidc:
            self._json(501, {"error": "password change is not configured"}); return
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"}); return
        if not isinstance(body, dict):
            self._json(400, {"error": "JSON object required"}); return
        current = str(body.get("current_password") or "")
        new = str(body.get("new_password") or "")
        confirm = str(body.get("confirm_password") or body.get("confirmation") or "")
        otp = str(body.get("otp") or "").strip() or None
        if not current or not new:
            self._json(400, {"error": "current and new password are required"}); return
        if len(new) < 12:
            self._json(400, {"error": "new password must be at least 12 characters"}); return
        if new != confirm:
            self._json(400, {"error": "new passwords do not match"}); return
        username = str(session.get("username") or "")
        try:
            claims = self.oidc.password_grant(username, current, otp)
        except OIDCError as exc:
            message = str(exc)
            lowered = message.lower()
            self._audit("password_change_failed", target=username,
                        detail={"error": message[:200]})
            if ("otp" in lowered or "one-time" in lowered
                    or "fully set up" in lowered or "mfa" in lowered):
                self._json(403, {"error": "authenticator code required",
                                 "mfa_required": True}); return
            self._json(403, {"error": "current password or code is invalid"}); return
        subject = str(claims.get("sub") or session.get("subject") or "")
        if session.get("subject") and subject and subject != session["subject"]:
            self._json(403, {"error": "identity mismatch"}); return
        try:
            user = self.keycloak_admin.get_user(subject) if subject else None
            if not user:
                user = self.keycloak_admin.find_user(username)
            if not user:
                self._json(404, {"error": "identity not found in Keycloak"}); return
            self.keycloak_admin.reset_password(user["id"], new)
        except KeycloakAdminError as exc:
            self._audit("password_change_failed", target=username,
                        detail={"error": str(exc)[:200]})
            status = 400 if exc.status in (400, 409) else 502
            self._json(status, {"error": "Keycloak rejected the password change",
                                "detail": str(exc)[:200]}); return
        provider_revoked = True
        try:
            self.keycloak_admin.logout_user(str(user["id"]))
        except KeycloakAdminError:
            provider_revoked = False
        revoked = self.auth.logout_external(subject=subject or None)
        self._audit("password_change", target=username, critical=True,
                    detail={"sessions_revoked": revoked,
                            "provider_sessions_revoked": provider_revoked})
        self._json(200, {"changed": True, "username": username,
                         "sessions_revoked": revoked,
                         "provider_sessions_revoked": provider_revoked})

    def _oidc_password_login(self, body: dict, username: str, ip: str,
                             keys: tuple[str, str], limiter) -> None:
        """Authenticate through Keycloak's Direct Access Grant.

        Keycloak remains the credential authority and role/tenant mapper. A
        successful grant produces an Oculi session without sending the
        browser to the identity-provider login page.
        """
        if not self.oidc:
            self._json(403, {"error": "OIDC is not configured"})
            return
        try:
            claims = self.oidc.password_grant(
                username, body.get("password", ""), body.get("otp"))
            identity = self.oidc.identity(claims)
            token = self.auth.external_login(
                identity["username"], identity["role"], identity["tenant"],
                subject=str(claims.get("sub") or "") or None,
                sid=str(claims.get("sid") or "") or None)
        except ValueError:
            self._json(403, {"error": "user is disabled"})
            return
        except OIDCError as exc:
            message = str(exc)
            lowered = message.lower()
            # A slow or restarting Keycloak must not look like a bad password
            # (or consume the operator's failed-login budget).
            unavailable = any(part in lowered for part in (
                "timed out", "timeout", "connection", "unreachable",
                "temporarily", "network", "ssl", "certificate"))
            if unavailable:
                self._audit("login_oidc_unavailable", target=username,
                            detail={"ip": ip, "error": message[:200]},
                            actor=username or "anonymous")
                self._json(503, {"error": "identity provider temporarily unavailable"})
                return
            for key in keys:
                limiter.fail(key)
            self._audit("login_oidc_password_failed", target=username,
                        detail={"ip": ip, "error": message[:200]},
                        actor=username or "anonymous")
            if ("otp" in lowered or "one-time" in lowered
                    or "fully set up" in lowered or "mfa" in lowered):
                self._json(401, {"error": "mfa_required"})
            else:
                self._json(401, {"error": "invalid credentials"})
            return
        for key in keys:
            limiter.reset(key)
        session = self.auth.session(token) or {}
        max_age = self.auth.session_ttl if self.auth.session_ttl > 0 else 86400
        self._audit("login_oidc_password", target=identity["username"],
                    detail={"ip": ip}, actor=identity["username"])
        self._json(
            200,
            {"token": token, "username": session.get("username"),
             "role": session.get("role"), "provider": "oidc"},
            {"Set-Cookie": f"oculi_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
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
        if len(events) > self.MAX_EVENTS_PER_BATCH:
            self._json(413, {
                "error": "too many events in one request",
                "limit": self.MAX_EVENTS_PER_BATCH,
            })
            return
        accepted, rejected, generated, duplicates, suppressed = 0, [], 0, 0, 0
        reject_records = []
        session = self._session()
        tenant = (session.get("tenant", "default")
                  if self.tenancy_enabled else None)
        is_admin = session.get("role") == "admin"

        valid = []
        for ev in events:
            if isinstance(ev, dict):
                ev = sanitize.sanitize_event(ev)
                ev["timestamp"] = _normalize_ts(ev.get("timestamp"))
                if tenant is not None and not is_admin:
                    event_tenant = str(ev.get("tenant") or tenant)[:64]
                    if event_tenant != tenant:
                        rejected.append({"error": "tenant mismatch",
                                         "id": ev.get("id")})
                        reject_records.append({
                            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "error": "tenant mismatch",
                            "event_type": ev.get("event_type"),
                            "source": ev.get("source"),
                            "host": ev.get("host"),
                            "tenant": tenant or "default",
                        })
                        continue
                    ev["tenant"] = tenant
                elif self.tenancy_enabled and is_admin:
                    ev["tenant"] = str(ev.get("tenant") or "default")[:64]
            try:
                validate_event_contract(ev)
                if strict_applies(self.strict_contracts,
                                  self.strict_sources, ev.get("source")):
                    validate_producer_identity(
                        ev, check_registry=self.strict_contracts)
            except (ValidationError, TypeError) as exc:
                rejected.append({
                    "error": str(exc),
                    "id": ev.get("id") if isinstance(ev, dict) else None,
                })
                rec = {
                    "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "error": str(exc)[:300],
                    "event_type": ev.get("event_type") if isinstance(ev, dict) else type(ev).__name__,
                    "source": ev.get("source") if isinstance(ev, dict) else None,
                    "host": ev.get("host") if isinstance(ev, dict) else None,
                    "tenant": tenant or "default",
                }
                reject_records.append(rec)
                continue

            # enrichment (offline GeoIP; no-op if unavailable)
            ev = enrich(ev, self.geoip_db)
            if ev.get("event_type") == "dns":
                # Suricata stores DNS names under data.dns.queries[]; expose
                # the first qname as data.dns.query for search/aggregations.
                dns = (ev.get("data") or {}).get("dns")
                if isinstance(dns, dict) and not dns.get("query"):
                    queries = dns.get("queries")
                    if (isinstance(queries, list) and queries
                            and isinstance(queries[0], dict)
                            and queries[0].get("rrname")):
                        dns["query"] = str(queries[0]["rrname"])[:512]
            if ev.get("event_type") == "alert":
                # Normalise the display/filter severity once, at ingest, so the
                # table, KPIs and filters all agree (metadata labels can be
                # "Informational"/"Unknown", not just numbers).
                try:
                    a = (ev.get("data") or {}).get("alert") or {}
                    ev.setdefault("data", {}).setdefault("alert", {})["severity_label"] = self.storage._sev(a)
                except Exception:
                    pass
            valid.append(ev)

        # The quota check and the write share one critical section:
        # otherwise two parallel batches both pass the check.
        with self._ingest_lock:
            if tenant is not None and not is_admin:
                quota = self._tenant_quota(tenant)
                batch_count = sum(
                    1 for ev in valid
                    if str(ev.get("tenant") or "default") == tenant)
                if quota and (self.storage.count_tenant_events(tenant)
                              + batch_count > quota):
                    self._json(429, {
                        "error": "tenant event quota exceeded",
                        "tenant": tenant,
                        "limit": quota,
                    }, {"Retry-After": "60"})
                    return

            # One transaction for the whole batch: per-event commits force a WAL
            # fsync per event and dominate ingest latency on slow disks.
            try:
                rowids = self.storage.insert_many(valid)
            except sqlite3.OperationalError as exc:
                # A full disk is a retryable server condition, not a reason to
                # drop the connection: tell the agent so it can back off and keep
                # its spool instead of treating this as an ambiguous transport
                # failure.
                if "full" not in str(exc).lower():
                    raise
                self._json(507, {"error": "storage is full; event was not stored",
                                 "detail": str(exc)[:200]})
                return
        for ev, rowid in zip(valid, rowids):
            if not rowid:
                duplicates += 1
                continue
            accepted += 1
            if ev.get("event_type") == "alert" and self.risk_engine:
                self.risk_engine.observe(ev)

            # correlation -> generated alerts
            for alert in self.correlator.evaluate(ev):
                try:
                    if suppressions.match(alert):
                        suppressed += 1
                        continue
                    if ev.get("tenant"):
                        alert["tenant"] = ev["tenant"]
                    validate_event(alert)
                    if self.storage.insert(alert):
                        generated += 1
                        if self.risk_engine:
                            self.risk_engine.observe(alert)
                        emit_alert(alert, self.alerting_cfg or {}, self.alerting_dir)
                except ValidationError:
                    pass

            # Sigma detection rules -> generated alerts.  Flatten once per
            # event; otherwise every rule repeats the same nested traversal.
            flat = sigma_engine.flatten(ev)
            for rule in (self.sigma_rules or []):
                try:
                    if self.sigma_agg.matches(rule, ev, flat=flat):
                        sa = sigma_engine.to_alert(rule, ev)
                        if suppressions.match(sa):
                            suppressed += 1
                            continue
                        if ev.get("tenant"):
                            sa["tenant"] = ev["tenant"]
                        validate_event(sa)
                        if self.storage.insert(sa):
                            generated += 1
                            if self.risk_engine:
                                self.risk_engine.observe(sa)
                            emit_alert(sa, self.alerting_cfg or {}, self.alerting_dir)
                except (ValidationError, Exception):
                    pass

        last = reject_records[-1] if reject_records else None
        if reject_records:
            self.storage.record_rejects(reject_records)
            # Data-quality alert, throttled per server process. Generated alerts
            # are stored even when external alerting is disabled.
            now = time.time()
            with self._reject_alert_lock:
                if now - getattr(type(self), "last_reject_alert_at", 0.0) >= 60:
                    try:
                        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
                        dq = {
                            "event_type": "alert", "timestamp": ts,
                            "source": "oculi-ingest", "host": (last or {}).get("host") or "oculi",
                            "tenant": tenant or "default",
                            "data": {
                                "alert": {
                                    "signature_id": 990001,
                                    "signature": "Ingest rejected events (data quality)",
                                    "category": "data-quality", "severity": 3,
                                    "severity_label": "MEDIUM",
                                    "metadata": {"signature_severity": ["Medium"],
                                                 "oculi_rule": ["DQ-REJECT"]},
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
        self._json(200, {"accepted": accepted, "rejected": rejected,
                         "duplicates": duplicates, "alerts_generated": generated,
                         "suppressed": suppressed})

    def _status(self) -> dict:
        from . import __version__
        host, port = self.server.server_address[:2]
        ingest = self.storage.ingest_stats()
        ingest["recent_rejects"] = self.storage.recent_rejects(
            100, tenant=self._tenant_filter())
        try:
            sources = self.storage.source_health(
                stale_after=self.health_stale_after,
                tenant=self._tenant_filter(),
                # The shell asks for status on every route; six hours is
                # ample for liveness and bounds the scan.
                lookback_seconds=6 * 3600)
        except Exception:
            # A slow source-health query must not fail the entire status
            # response used by the shell and the alerts/case headers.
            sources = []
        return {
            "version": __version__,
            "status": "ok",
            "uptime_seconds": int(time.time() - self.started_at) if self.started_at else 0,
            "counts": self.storage.counts(tenant=self._tenant_filter()),
            "sources": sources,
            "nodes": _node_inventory(sources, socket.gethostname(),
                                     __version__),
            "ingest": ingest,
            "risk": self.risk_engine.snapshot(
                8, tenant=self._tenant_filter()) if self.risk_engine else
                    {"entities": [], "total_alerts": 0, "scope": "process"},
            "config": {
                "listen": f"{host}:{port}",
                "tls": bool(self.tls),
                "auth_enforced": self.auth.enforced,
                "retention_days": self.storage.retention_days,
                "geoip": bool(self.geoip_db and Path(self.geoip_db).exists()),
                "rate_limit": bool(self.request_limiter),
                "sigma_rules": len(self.sigma_rules or []),
                "correlation_rules": len(self.correlator.rules),
                "database": str(self.storage.path),
                "web_dir": str(WEB_DIR),
                "privacy": {"metadata_masking": self.privacy_mode()},
            },
        }

    def privacy_mode(self) -> str:
        """Effective metadata-masking mode for the requesting tenant."""
        return privacy_mode_for(self.privacy, self._tenant_filter())

    def _tabs(self) -> list[dict]:
        """Dynamic tabs. NO default tab.

        Oculi is an SIEM with its own unique tab and CANNOT surface supply-
        chain findings. Supply-chain findings belong to gossamer-suite's own
        bundled Web, not Oculi. Tools installed with no bundled Web get no tab.
        If Web is loaded with no tool requiring it, the UI shows blank +
        helpful install text (handled in the frontend).
        """
        tabs = [{"id": "oculi", "label": "Oculi", "view": "siem",
                 "kind": "siem", "data": "/events"}]
        # Edge features are advertised from configuration, not from whether
        # telemetry happens to exist: VPN profile management must stay
        # reachable while the sensor is quiet or offline.
        client = getattr(self, "wyrm_control", None)
        if client is not None and client.configured:
            tabs.append({"id": "wyrmwood", "label": "Wyrmwood",
                         "view": "wyrmwood", "kind": "edge"})
        return tabs

    def _control_get(self, path: str) -> None:
        if path == "/api/v1/devices/labels":
            if not self._ok("read"):
                self._deny(); return
            from .devicelabels import DeviceLabels
            store = DeviceLabels(
                Path(str(self.auth.users_file)).parent / "device-labels.json")
            self._json(200, {"labels": store.load()}); return
        if path == "/api/v1/cases":
            if not self._ok("read"):
                self._deny(); return
            qs = parse_qs(urlparse(self.path).query)
            status = qs.get("status", [""])[0] or None
            try:
                limit = int(qs.get("limit", ["200"])[0])
            except (TypeError, ValueError):
                self._json(400, {"error": "limit must be an integer"}); return
            try:
                cases = self.storage.list_cases(
                    tenant=self._tenant_filter(), status=status, limit=limit)
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._json(200, {"cases": cases}); return
        if path.startswith("/api/v1/cases/"):
            if not self._ok("read"):
                self._deny(); return
            case_id = path[len("/api/v1/cases/"):].strip("/")
            if not self._case_uuid_ok(case_id):
                self._json(404, {"error": "not found"}); return
            case = self.storage.get_case(
                case_id, tenant=self._tenant_filter())
            if not case:
                self._json(404, {"error": "not found"}); return
            self._json(200, case); return
        if path == "/api/v1/content/packs":
            if not self._ok("read"):
                self._deny(); return
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = int(qs.get("limit", ["50"])[0])
            except (TypeError, ValueError):
                self._json(400, {"error": "limit must be an integer"}); return
            self._json(200, self.storage.content_registry(limit))
            return
        if path == "/api/v1/system/capabilities":
            self._json(200, {"capabilities": control.capabilities(self)})
            return
        if path == "/api/v1/system/setup":
            self._json(200, control.setup_state(self))
            return
        if path == "/api/v1/system/maintenance":
            self._json(200, maintenance.status()); return
        if path == "/api/v1/system/setup/draft":
            if self.auth.enforced and not self._ok("admin"):
                self._deny(); return
            try:
                self._json(200, {"draft": setupdraft.load()})
            except (OSError, ValueError) as exc:
                self._json(500, {"error": str(exc)})
            return
        if path.startswith("/api/v1/admin/"):
            if not self._ok("admin"):
                self._deny(); return
        if path == "/api/v1/admin/protection":
            self._json(200, control.protection()); return
        if path == "/api/v1/admin/identity/users":
            self._json(200, {"users": self.auth.list_users()}); return
        if path == "/api/v1/admin/identity/sso-users":
            if not self.keycloak_admin:
                self._json(501, {"error": "Keycloak user management is not configured"}); return
            try:
                users = self.keycloak_admin.list_users(200)
            except KeycloakAdminError as exc:
                self._json(502, {"error": "Keycloak user directory unavailable",
                                 "detail": str(exc)[:200]}); return
            self._json(200, {"users": [{
                "id": str(u.get("id") or ""),
                "username": str(u.get("username") or ""),
                "email": str(u.get("email") or ""),
                "enabled": u.get("enabled") is True,
            } for u in users if isinstance(u, dict)]}); return
        if path == "/api/v1/admin/detections/suppressions":
            try:
                self._json(200, {"suppressions": suppressions.list_all()})
            except (OSError, ValueError) as exc:
                self._json(500, {"error": str(exc)})
            return
        if path == "/api/v1/admin/protection/snapshots":
            self._json(200, {"snapshots": control.protection()["snapshots"]})
            return
        if path == "/api/v1/admin/protection/live-restore":
            self._json(200, control.live_restore_status())
            return
        if path.startswith("/api/v1/admin/protection/recovery-kit/"):
            token = path.rsplit("/", 1)[-1][:128]
            kit = recoverykit.consume(token, self._actor())
            if kit is None:
                self._json(404, {"error": "recovery kit token expired"}); return
            self._audit("recovery_kit_download", target=kit.name, critical=True)
            self._bytes(200, kit.read_bytes(), "application/octet-stream",
                        {"Content-Disposition":
                         f'attachment; filename="{kit.name}"'})
            return
        if path.startswith("/api/v1/admin/jobs/"):
            job_id = path.rsplit("/", 1)[-1][:64]
            job = control.job(job_id)
            if job is None:
                self._json(404, {"error": "job not found"}); return
            self._json(200, job); return
        self._json(404, {"error": "not found"})

    def _step_up_ok(self, body: dict, allow_fresh: bool = True,
                    fresh_seconds: int = 900) -> bool:
        if not self.auth.enforced:
            return True
        session = self._session()
        if allow_fresh:
            try:
                if session and time.time() - float(session.get("created", 0)) \
                        <= max(1, int(fresh_seconds)):
                    return True
            except (TypeError, ValueError):
                pass
        reauth = body.get("reauth") if isinstance(body.get("reauth"), dict) else {}
        password = str(reauth.get("password", ""))
        otp = str(reauth.get("otp", "")) or None
        if not password:
            return False
        if session and session.get("external") and self.oidc:
            # SSO users have no local password: prove the credential with the
            # IdP's direct grant, exactly like the password-change flow.
            try:
                self.oidc.password_grant(
                    str(session.get("username") or ""), password, otp)
                return True
            except OIDCError:
                return False
        return bool(self.auth.authenticate(self._actor(), password, otp))

    def _control_post(self, path: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"}); return
        if not isinstance(body, dict):
            self._json(400, {"error": "JSON object required"}); return
        if path == "/api/v1/system/setup":
            if self.auth.has_users:
                self._json(409, {"error": "setup already complete"}); return
            if not _client_is_loopback(self.client_address[0]):
                self._json(403, {
                    "error": "first-admin setup must run from the server host",
                })
                return
            username = str(body.get("admin_username", "admin")).strip()[:64]
            password = str(body.get("password", ""))
            if not username or len(password) < 12:
                self._json(400, {"error":
                                 "admin_username and a 12+ character password are required"})
                return
            try:
                self.auth.add_user(username, password, role="admin")
                self.auth.save_users()
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("setup_admin", target=username, critical=True)
            self._json(200, control.setup_state(self)); return

        if path == "/api/v1/alerts/ack":
            if not self._ok("alert_ack"):
                self._deny(); return
            try:
                ack_status = str(body.get("status") or "ack").strip().lower()
                assignee = body.get("assignee")
                if assignee is None and ack_status == "ack":
                    assignee = self._actor()
                result = self.storage.set_alert_states(
                    body.get("ids"), status=ack_status, assignee=assignee,
                    note=body.get("note"), reason=body.get("reason"),
                    tenant=self._tenant_filter())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("alert_ack_bulk", target=str(result["updated"]),
                        detail={"status": result["status"],
                                "requested": result["requested"]})
            self._json(200, result); return

        if path == "/api/v1/cases":
            if not self._ok("save_search"):
                self._deny(); return
            try:
                case = self.storage.create_case(
                    body.get("title"),
                    tenant=self._tenant_filter(),
                    summary=body.get("summary"),
                    severity=body.get("severity"),
                    category=body.get("category"),
                    assignee=body.get("assignee"),
                    alert_ids=body.get("alert_ids") or [],
                    observables=body.get("observables") or [],
                    sla_due_at=body.get("sla_due_at"),
                    idempotency_key=(body.get("idempotency_key")
                                     or self.headers.get("Idempotency-Key")),
                    actor=self._actor())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("case_create", target=case["id"],
                        detail={"severity": case.get("severity"),
                                "category": case.get("category")})
            self._json(201, case); return

        if path.startswith("/api/v1/cases/"):
            if not self._ok("save_search"):
                self._deny(); return
            rest = path[len("/api/v1/cases/"):].strip("/")
            if rest.endswith("/observables"):
                case_id = rest[:-len("/observables")]
                if not self._case_uuid_ok(case_id):
                    self._json(404, {"error": "not found"}); return
                try:
                    case = self.storage.add_case_observable(
                        case_id, tenant=self._tenant_filter(),
                        kind=body.get("type") or body.get("kind"),
                        value=body.get("value"),
                        source=body.get("source"),
                        confidence=body.get("confidence"),
                        first_seen=body.get("first_seen"),
                        last_seen=body.get("last_seen"),
                        actor=self._actor())
                except ValueError as exc:
                    self._json(400, {"error": str(exc)}); return
                if not case:
                    self._json(404, {"error": "not found"}); return
                self._audit("case_observable_add", target=case_id)
                self._json(200, case); return
            case_id = rest
            if not self._case_uuid_ok(case_id):
                self._json(404, {"error": "not found"}); return
            try:
                case = self.storage.update_case(
                    case_id, tenant=self._tenant_filter(),
                    status=body.get("status"),
                    assignee=body.get("assignee"),
                    severity=body.get("severity"),
                    category=body.get("category"),
                    summary=body.get("summary"),
                    title=body.get("title"),
                    sla_due_at=body.get("sla_due_at"),
                    actor=self._actor())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            if not case:
                self._json(404, {"error": "not found"}); return
            self._audit("case_update", target=case_id,
                        detail={"status": case.get("status")})
            self._json(200, case); return

        if path == "/api/v1/wyrm/vpn/verify":
            if not self._ok("save_search"):
                self._deny(); return
            client = getattr(self, "wyrm_control", None)
            if not client or not client.configured:
                self._json(501, {"supported": False,
                                 "error": "Wyrmwood local control API is not configured"}); return
            try:
                result = client.verify_vpn()
            except WyrmControlError as exc:
                supported = exc.status not in (404, 405, 501)
                self._json(501 if not supported else (exc.status or 503),
                           {"supported": False,
                            "error": ("Wyrmwood does not expose live VPN "
                                      "verification yet" if not supported
                                      else str(exc))}); return
            state = str(result.get("live_state") or result.get("state") or "")
            self._audit("wyrm_vpn_verify", target="vpn",
                        detail={"live_state": state,
                                "sa_count": result.get("sa_count"),
                                "peer_count": result.get("peer_count")})
            self._json(200, {"supported": True, **result,
                             "verified": state == "up",
                             "checked_at": result.get("checked_at") or
                             time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            return

        if not self._ok("admin"):
            self._deny(); return
        if path.startswith("/api/v1/devices/labels/"):
            if not self._ok("save_search"):
                self._deny(); return
            mac = path[len("/api/v1/devices/labels/"):].strip("/")
            from .devicelabels import DeviceLabels
            store = DeviceLabels(
                Path(str(self.auth.users_file)).parent / "device-labels.json")
            try:
                record = store.set(
                    mac, label=body.get("label"), allow=body.get("allow"),
                    actor=self._actor())
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            self._audit("device_label_set", target=mac[:100],
                        detail={"allow": record.get("allow"),
                                "label": record.get("label")})
            self._json(200, {"mac": mac.lower(), "label": record}); return
        if path == "/api/v1/system/setup/draft":
            try:
                self._json(200, {"draft": setupdraft.save(body)})
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
            return
        if path == "/api/v1/system/setup/draft/apply":
            config_path = getattr(self, "config_path", None)
            if not config_path:
                self._json(501, {"error": "server config path is unknown"})
                return
            try:
                report = setupdraft.apply_to_config(
                    setupdraft.load(), config_path)
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
                return
            self._audit("setup_draft_apply", target="config", critical=True,
                        detail={"applied": report["applied"],
                                "skipped": report["skipped"]})
            self._json(200, report)
            return
        live_cutover = path == "/api/v1/admin/protection/live-restore"
        sensitive = (path == "/api/v1/admin/identity/users"
                     or path == "/api/v1/admin/protection/restore"
                     or path == "/api/v1/admin/protection/recovery-kit"
                     or path == "/api/v1/admin/protection/credentials"
                     or path == "/api/v1/admin/detections/suppressions"
                     or live_cutover
                     or "/identity/users/" in path
                     or path == "/api/v1/admin/identity/sso-users"
                     or "/identity/sso-users/" in path)
        if sensitive and not self._step_up_ok(
                body, fresh_seconds=300 if live_cutover else 900):
            self._json(403, {"error": "step-up authentication required",
                             "step_up": True}); return
        if path == "/api/v1/admin/protection/recovery-kit":
            try:
                kit = recoverykit.issue(self._actor())
                self._audit("recovery_kit_issue", target=kit["id"],
                            critical=True)
                self._json(200, {"recovery_kit": kit})
            except (OSError, FileNotFoundError) as exc:
                self._json(404, {"error": str(exc)})
            return
        if path == "/api/v1/admin/identity/sso-users":
            if not self.keycloak_admin:
                self._json(501, {"error": "Keycloak user management is not configured"}); return
            username = str(body.get("username") or "").strip()
            email = str(body.get("email") or "").strip()
            password = str(body.get("password") or "")
            if not re.fullmatch(r"[A-Za-z0-9._-]{2,64}", username):
                self._json(400, {"error": "invalid username"}); return
            if len(password) < 12:
                self._json(400, {"error": "password must be at least 12 characters"}); return
            try:
                user = self.keycloak_admin.create_user(
                    username, email, password, bool(body.get("enabled", True)))
            except KeycloakAdminError as exc:
                status = 400 if exc.status in (400, 409) else 502
                self._json(status, {"error": "Keycloak rejected the account",
                                    "detail": str(exc)[:200]}); return
            self._audit("identity_sso_create", target=username, critical=True)
            self._json(200, {"user": {"id": user.get("id"),
                                      "username": user.get("username"),
                                      "email": user.get("email") or "",
                                      "enabled": user.get("enabled") is True}}); return
        if path.startswith("/api/v1/admin/identity/sso-users/") and not path.endswith("/password"):
            if not self.keycloak_admin:
                self._json(501, {"error": "Keycloak user management is not configured"}); return
            rest = path[len("/api/v1/admin/identity/sso-users/"):].strip("/")
            user_id, _, action = rest.rpartition("/")
            user_id = user_id[:200]
            if not user_id or action not in ("disable", "enable", "delete"):
                self._json(404, {"error": "not found"}); return
            try:
                user = self.keycloak_admin.get_user(user_id)
                if not user:
                    self._json(404, {"error": "SSO user not found"}); return
                if action in ("delete", "disable") \
                        and not self._guard_sso_last_admin(user):
                    return
                if action == "delete":
                    self.keycloak_admin.delete_user(user_id)
                else:
                    self.keycloak_admin.set_enabled(user_id, action == "enable")
                if action in ("delete", "disable"):
                    self.auth.logout_external(subject=user_id)
            except KeycloakAdminError as exc:
                self._json(502, {"error": "Keycloak rejected the change",
                                 "detail": str(exc)[:200]}); return
            self._audit(f"identity_sso_{action}", target=str(user.get("username") or user_id),
                        critical=True)
            self._json(200, {"ok": True}); return
        if path.startswith("/api/v1/admin/identity/sso-users/") and path.endswith("/password"):
            if not self.keycloak_admin:
                self._json(501, {"error": "Keycloak user management is not configured"}); return
            user_id = path[len("/api/v1/admin/identity/sso-users/"):-len("/password")].strip("/")[:200]
            password = str(body.get("password") or "")
            if not user_id or len(password) < 12:
                self._json(400, {"error": "a user id and a 12+ character password are required"}); return
            try:
                self.keycloak_admin.reset_password(user_id, password)
            except KeycloakAdminError as exc:
                status = 400 if exc.status in (400, 409) else 502
                self._json(status, {"error": "Keycloak rejected the password reset",
                                    "detail": str(exc)[:200]}); return
            provider_revoked = True
            try:
                self.keycloak_admin.logout_user(user_id)
            except KeycloakAdminError:
                provider_revoked = False
            revoked = self.auth.logout_external(subject=user_id)
            self._audit("identity_sso_password_reset", target=user_id,
                        critical=True,
                        detail={"sessions_revoked": revoked,
                                "provider_sessions_revoked": provider_revoked})
            self._json(200, {"ok": True, "sessions_revoked": revoked,
                             "provider_sessions_revoked": provider_revoked}); return
        if path == "/api/v1/admin/protection/live-restore/preflight":
            try:
                result = control.live_restore_preflight(
                    str(body.get("snapshot") or ""))
                self._json(200, result)
            except (OSError, RuntimeError, ValueError) as exc:
                self._json(400, {"ok": False, "error": str(exc)})
            return
        if path == "/api/v1/admin/protection/live-restore":
            try:
                result = control.start_live_restore(
                    self._actor(), str(body.get("snapshot") or ""),
                    str(body.get("confirm") or ""))
                self._audit("protection_restore_live",
                            target=str(body.get("snapshot") or "")[:100],
                            critical=True)
                self._json(202, result)
            except (OSError, RuntimeError, ValueError) as exc:
                self._json(400, {"ok": False, "error": str(exc)})
            return
        if path == "/api/v1/admin/detections/suppressions":
            try:
                entry = suppressions.add(body, actor=self._actor())
                self._audit("detection_suppression_add", target=entry["id"],
                            detail={"rule_id": entry["rule_id"]}, critical=True)
                self._json(200, {"ok": True, "suppression": entry})
            except (OSError, ValueError) as exc:
                self._json(400, {"ok": False, "error": str(exc)})
            return
        if path == "/api/v1/admin/protection/credentials":
            kind = str(body.get("kind") or "").strip().lower()
            try:
                stored = protectionsecrets.save(kind, body.get("credentials"))
                self._audit("protection_credentials_store", target=kind,
                            critical=True)
                self._json(200, {"ok": True, "kind": kind, "status": stored})
            except (OSError, ValueError) as exc:
                self._json(400, {"ok": False, "error": str(exc)})
            return
        if path == "/api/v1/admin/identity/users":
            user = body.get("user") if isinstance(body.get("user"), dict) else body
            username = str(user.get("username") or user.get("id") or "").strip()[:64]
            if not username or not re.fullmatch(r"[A-Za-z0-9._-]{2,64}", username):
                self._json(400, {"error": "valid username required"}); return
            password = str(user.get("password") or "")
            role = str(user.get("role") or "viewer")
            enabled = user.get("enabled", True)
            try:
                existing = next((u for u in self.auth.list_users()
                                 if u["username"] == username), None)
                if existing is None:
                    if len(password) < 12:
                        self._json(400, {"error": "initial password must be at least 12 characters"})
                        return
                    self.auth.add_user(username, password, role=role)
                elif password:
                    if len(password) < 12:
                        self._json(400, {"error": "password must be at least 12 characters"})
                        return
                    self.auth.set_password(username, password)
                self.auth.update_user(
                    username, role=role,
                    tenant=str(user.get("tenant") or "default"),
                    email=str(user.get("email") or ""),
                    display_name=str(user.get("display_name") or ""),
                    disabled=not bool(enabled))
                self._audit("identity_user_update", target=username,
                            detail={"created": existing is None},
                            critical=True)
                self._json(200, {"ok": True, "user": self.auth.scim_user(username)})
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
            return
        if path.startswith("/api/v1/admin/identity/users/"):
            rest = path[len("/api/v1/admin/identity/users/"):].strip("/")
            username, _, action = rest.partition("/")
            username = username[:64]
            if not username or not action:
                self._json(404, {"error": "not found"}); return
            try:
                if action == "mfa/enable":
                    result = self.auth.enroll_mfa(username)
                    self._audit("identity_mfa_enable", target=username,
                                critical=True)
                    self._json(200, {"mfa": result}); return
                if action == "mfa/disable":
                    self.auth.disable_mfa(username)
                    self._audit("identity_mfa_disable", target=username,
                                critical=True)
                    self._json(200, {"ok": True}); return
                if action == "mfa/recovery":
                    codes = self.auth.regenerate_recovery(username)
                    self._audit("identity_mfa_recovery", target=username,
                                critical=True)
                    self._json(200, {"recovery_codes": codes}); return
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)}); return
            self._json(404, {"error": "not found"}); return
        if path == "/api/v1/admin/protection":
            try:
                self._json(200, control.save_protection(body))
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
            return
        if path == "/api/v1/admin/protection/test":
            try:
                result = control.test_target(
                    body.get("target") if isinstance(body.get("target"), dict) else None)
            except NotImplementedError as exc:
                self._json(501, {"ok": False, "error": str(exc)})
                return
            except ValueError as exc:
                self._json(400, {"ok": False, "error": str(exc)})
                return
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                self._json(503, {"ok": False, "error": str(exc)})
                return
            self._json(200 if result.get("ok") else 400, result)
            return
        if path == "/api/v1/admin/protection/backup":
            try:
                self._audit("protection_backup", target="backup", critical=True)
                self._json(202, control.start_backup(self._actor()))
            except (OSError, RuntimeError) as exc:
                self._json(503, {"error": str(exc)})
            return
        if path == "/api/v1/admin/protection/verify":
            try:
                self._audit("protection_verify", target="backup", critical=True)
                self._json(202, control.start_verify(self._actor()))
            except (OSError, RuntimeError) as exc:
                self._json(503, {"error": str(exc)})
            return
        if path == "/api/v1/admin/protection/restore":
            try:
                job = control.start_restore(
                    self._actor(), str(body.get("snapshot", ""))[:100],
                    str(body.get("confirm", "")))
                self._audit("protection_restore_staging",
                            target=str(body.get("snapshot", ""))[:100],
                            critical=True)
                self._json(202, job)
            except (OSError, ValueError, RuntimeError) as exc:
                self._json(400, {"error": str(exc)})
            return
        self._json(404, {"error": "not found"})

    def _control_delete(self, path: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        if path.startswith("/api/v1/devices/labels/"):
            # Same permission as setting a label or allow flag.
            if self.auth.enforced and not self._ok("admin"):
                self._deny(); return
            mac = path[len("/api/v1/devices/labels/"):].strip("/")
            from .devicelabels import DeviceLabels
            store = DeviceLabels(
                Path(str(self.auth.users_file)).parent / "device-labels.json")
            try:
                removed = store.remove(mac)
            except ValueError as exc:
                self._json(400, {"error": str(exc)}); return
            if removed:
                self._audit("device_label_remove", target=mac[:100])
            self._json(200, {"removed": removed}); return
        if path == "/api/v1/system/setup/draft":
            if self.auth.enforced and not self._ok("admin"):
                self._deny(); return
            self._json(200, {"removed": setupdraft.clear()}); return
        if path.startswith("/api/v1/admin/detections/suppressions/"):
            if not self._ok("admin"):
                self._deny(); return
            if not self._step_up_ok(body):
                self._json(403, {"error": "step-up authentication required",
                                 "step_up": True}); return
            entry_id = path.rsplit("/", 1)[-1][:40]
            try:
                removed = suppressions.remove(entry_id)
                self._audit("detection_suppression_remove", target=entry_id,
                            critical=True)
                self._json(200, {"ok": True, "removed": removed})
            except (OSError, ValueError) as exc:
                self._json(400, {"ok": False, "error": str(exc)})
            return
        if path.startswith("/api/v1/admin/identity/users/"):
            if not self._ok("admin"):
                self._deny(); return
            if not self._step_up_ok(body):
                self._json(403, {"error": "step-up authentication required",
                                 "step_up": True}); return
            username = path[len("/api/v1/admin/identity/users/"):].strip("/")[:64]
            if not username:
                self._json(400, {"error": "username required"}); return
            try:
                result = self.auth.delete_user(username, actor=self._actor())
                self._audit("identity_user_delete", target=username,
                            critical=True)
                self._json(200, result)
            except (OSError, ValueError) as exc:
                self._json(400, {"error": str(exc)})
            return
        self._json(404, {"error": "not found"})

    def _serve_report(self) -> None:
        from html import escape
        qs = parse_qs(urlparse(self.path).query)
        fmt = (qs.get("format", ["html"])[0] or "html").lower()
        q = qs.get("q", [None])[0]
        if q is not None and len(str(q)) > 2000:
            self._json(400, {"error": "q must be at most 2000 characters"})
            return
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
        res = self._safe_search(q=q, event_type=et, since=since, until=until,
                                size=1, aggs=aggs,
                                tenant=self._tenant_filter())
        if res is None:
            return
        report_since = since or (datetime.now(timezone.utc)
            - timedelta(days=max(1, self.storage.retention_days))).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
        cases = self.storage.cases(window_seconds=self.case_window_seconds,
                                   tenant=self._tenant_filter(),
                                   since=report_since)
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
        html = f"""<!doctype html><html><head><meta charset=utf-8><title>Oculi — Security Report</title>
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
<h1>Oculi — Security Report</h1>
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
        tenant = self._tenant_filter()
        q = self.storage.subscribe()
        if q is None:
            # Too many concurrent SSE clients: refuse rather than pin yet
            # another request thread for the lifetime of the connection.
            self._json(503, {"error": "too many stream subscribers"})
            return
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
                if tenant and str(ev.get("tenant") or "default") != tenant:
                    continue
                self.wfile.write(f"event: oculi\ndata: {json.dumps(ev)}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ValueError):
            pass
        finally:
            self.storage.unsubscribe(q)

    def log_message(self, *args) -> None:
        pass


def _split_listen(value: str, default_port: int = 6969) -> tuple[str, int]:
    """Split ``host:port`` including bracketed IPv6 forms."""
    value = str(value)
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, sep, port = value.partition(":")
        if not sep:
            host, port = "127.0.0.1", value
    try:
        return host, int(port or default_port)
    except ValueError as exc:
        raise SystemExit(f"oculi: invalid listen address: {value!r}") from exc


def _clone_handler(source, tls_enabled: bool,
                   allowed_hosts: set[str] | None = None,
                   agent_only: bool = False,
                   canonical_host: str | None = None):
    """Create a handler class sharing server state but with its own surface."""
    class Handler(_Handler):
        pass
    Handler.allowed_hosts = allowed_hosts
    Handler.agent_only = bool(agent_only)
    Handler.canonical_host = canonical_host or None
    for name in (
        "storage", "auth", "correlator", "geoip_db", "cors",
        "alerting_cfg", "alerting_dir", "sigma_rules", "sigma_agg",
        "case_window_seconds", "oidc", "keycloak_admin", "saml", "scim",
        "tenancy_enabled", "tenant_max_events", "tenant_quotas",
        "request_limiter", "ingest_limiter", "health_stale_after", "mitre_map",
        "started_at", "ingest_stats", "recent_rejects", "login_limiter", "hsts",
        "wyrm_control", "ca_file",
    ):
        if hasattr(source, name):
            setattr(Handler, name, getattr(source, name))
    Handler.tls = bool(tls_enabled)
    return Handler


def _tls_context(tls: dict) -> "ssl.SSLContext":
    """Server TLS context: TLS 1.2+, no compression, optional client auth.

    Client certificates are only required when both ``client_auth`` and a
    trusted ``ca`` are configured - one without the other is a no-op.
    """
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(tls["cert"], tls["key"])
    if tls.get("client_auth") and tls.get("ca"):
        ctx.load_verify_locations(tls["ca"])
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _build_handler(storage: Storage, auth: Auth, correlator: Correlator,
                   geoip_db: str | None, cors: list[str] | None,
                   alerting_cfg: dict | None = None, alerting_dir=None,
                   sigma_rules=None, case_window_seconds: int = 86400,
                   oidc: OIDCClient | None = None,
                   keycloak_admin: KeycloakAdmin | None = None,
                   saml: SAMLClient | None = None,
                   tenancy_enabled: bool = False,
                   scim: SCIM | None = None,
                   risk_path=None, wyrm_control=None):
    class Handler(_Handler):
        pass
    Handler.storage = storage
    Handler.auth = auth
    Handler.correlator = correlator
    Handler.geoip_db = geoip_db
    Handler.cors = list(cors or [])
    Handler.alerting_cfg = alerting_cfg
    Handler.alerting_dir = alerting_dir
    Handler.sigma_rules = sigma_rules or []
    Handler.sigma_agg = sigma_engine.AggregationEngine()
    Handler.risk_engine = risk.RiskEngine(risk_path)
    Handler.case_window_seconds = max(0, min(int(case_window_seconds), 30 * 86400))
    Handler.oidc = oidc
    Handler.keycloak_admin = keycloak_admin
    Handler.saml = saml
    Handler.scim = scim
    Handler.tenancy_enabled = bool(tenancy_enabled)
    Handler.wyrm_control = wyrm_control
    return Handler


def _retention_loop(storage: Storage, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            storage.prune()
        except Exception:
            pass
        stop.wait(300)  # re-run every 5 minutes


def _case_sla_loop(storage: Storage, alerting_cfg: dict | None,
                   alerting_dir: Path | None, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            today = time.strftime("%Y-%m-%d", time.gmtime())
            for case in storage.overdue_cases(now=today):
                rid = f"oculi-case-overdue:{case['id']}:{case['due']}"
                alert = {
                    "event_type": "alert",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "source": "oculi-case",
                    "host": case.get("host") or "oculi",
                    "tenant": case.get("tenant") or "default",
                    "id": rid,
                    "data": {
                        "alert": {
                            "signature_id": "CASE-SLA",
                            "signature": "Case overdue",
                            "category": "case",
                            "severity": 3,
                            "severity_label": "MEDIUM",
                            "metadata": {
                                "signature_severity": ["Medium"],
                                "oculi_rule": ["CASE-SLA"],
                            },
                        },
                        "case": {
                            "id": case["id"],
                            "title": case.get("title") or "Case overdue",
                            "due": case["due"],
                            "assignee": case.get("assignee"),
                        },
                    },
                }
                if storage.insert(alert):
                    emit_alert(alert, alerting_cfg or {}, alerting_dir)
        except Exception:
            pass
        stop.wait(60)


def _rollup_loop(storage, stop: threading.Event) -> None:
    """Keep the dashboard entity rollup current without blocking ingest."""
    rollup = getattr(storage, "rollup_entities", None)
    if not callable(rollup):
        return
    while not stop.is_set():
        try:
            rollup()
        except Exception:
            pass
        stop.wait(60)


def run(config_path: str) -> None:
    cfg = config.load(config_path)
    version = config.version_of(cfg)
    if version > config.SCHEMA_VERSION:
        raise SystemExit(
            f"oculi: config schema {version} is newer than this build "
            f"({config.SCHEMA_VERSION}); upgrade Oculi")
    if version < config.SCHEMA_VERSION:
        print(f"oculi: config schema {version} is older than "
              f"{config.SCHEMA_VERSION}; run `oculi config migrate`")
    data_dir = str(cfg.get("data_dir") or "").strip()
    if data_dir:
        state = Path(data_dir)
        ctl = state / "control"
        control.STATE = state
        control.CONTROL = ctl
        control.CONFIG = ctl / "protection.json"
        control.JOBS = control.Jobs(ctl / "jobs.json")
        setupdraft.STATE = state
        setupdraft.CONTROL = ctl
        setupdraft.DRAFT_FILE = ctl / "setup-draft.json"
        suppressions.STATE = state
        suppressions.CONTROL = ctl
        suppressions.FILE = ctl / "suppressions.json"
        protectionsecrets.STATE = state
        protectionsecrets.CONTROL = ctl
        protectionsecrets.SECRETS_FILE = ctl / "protection-credentials.json"
        maintenance.STATE = state
        maintenance.CONTROL = state
        maintenance.FILE = state / "maintenance.json"
    storage_cfg = cfg.get("storage", {})
    backend = str(storage_cfg.get("backend", "sqlite")).lower()
    enc_cfg = storage_cfg.get("encryption") or {}
    if backend == "postgres":
        dsn = (storage_cfg.get("dsn")
               or os.environ.get("OCULI_PG_DSN") or "")
        if not dsn:
            raise SystemExit(
                "oculi: storage.backend=postgres requires storage.dsn "
                "or OCULI_PG_DSN")
        if not enc_cfg.get("enabled"):
            raise SystemExit(
                "oculi: storage.backend=postgres requires envelope encryption")
        try:
            key_store = PostgresKeyStore(dsn)
            envelope = EnvelopeCipher.from_config(enc_cfg, store=key_store)
            storage = PostgresStorage(
                dsn,
                storage_cfg.get("retention_days", 90),
                storage_cfg.get("vacuum_interval_days", 30),
                envelope=envelope,
                tenant=storage_cfg.get("tenant", "default"),
            )
        except Exception as exc:
            raise SystemExit(
                f"oculi: PostgreSQL storage initialization failed: {exc}"
            ) from exc
    elif backend == "sqlite":
        envelope = None
        if enc_cfg.get("enabled"):
            try:
                envelope = EnvelopeCipher.from_config(enc_cfg)
            except (EnvelopeError, OSError, ValueError) as exc:
                raise SystemExit(
                    f"oculi: encryption configuration failed: {exc}") from exc
        storage = Storage(
            storage_cfg.get("path", "/var/lib/oculi/events.db"),
            storage_cfg.get("retention_days", 90),
            storage_cfg.get("vacuum_interval_days", 30),
            envelope=envelope,
        )
    else:
        raise SystemExit(f"oculi: unknown storage.backend {backend!r}")

    try:
        backfilled = storage.backfill_legacy_cases(actor="migration")
        if backfilled:
            print(f"oculi: backfilled {backfilled} legacy case groups")
    except Exception as exc:  # noqa: BLE001
        print(f"oculi: legacy case backfill skipped: {exc}", file=sys.stderr)

    global WEB_DIR, STATIC_DIR, DASHBOARD
    WEB_DIR = resolve_web_dir(cfg)
    STATIC_DIR = WEB_DIR / "static"
    DASHBOARD = WEB_DIR / "dashboard.html"
    web_cfg = cfg.get("web") or {}
    if web_cfg.get("enabled", True) and not DASHBOARD.is_file():
        raise SystemExit(
            "oculi: Web assets are missing (dashboard.html); install the "
            "vendored Web package or set web.enabled=false for an explicit "
            "headless server"
        )

    listen = str(cfg.get("listen", "127.0.0.1:6969"))
    host, port = _split_listen(listen)
    http_listen = cfg.get("http_listen", "127.0.0.1:7777")
    if http_listen is False or not web_cfg.get("enabled", True):
        http_listen = ""
    http_listen = str(http_listen or "").strip()
    web_tls = bool(web_cfg.get("tls", True))
    if web_tls and not ((cfg.get("tls") or {}).get("cert")
                        and (cfg.get("tls") or {}).get("key")):
        raise SystemExit("oculi: web.tls requires tls.cert and tls.key")

    auth_cfg = cfg.get("auth", {})
    try:
        session_ttl = int(auth_cfg.get("session_ttl", 86400))
    except (TypeError, ValueError):
        session_ttl = 86400
    oidc_client = None
    oidc_cfg = auth_cfg.get("oidc") or {}
    if oidc_cfg.get("enabled"):
        try:
            oidc_client = OIDCClient(oidc_cfg)
        except OIDCError as exc:
            raise SystemExit(f"oculi: invalid OIDC configuration: {exc}")
    keycloak_admin = None
    if oidc_client and (oidc_cfg.get("admin") or {}).get("enabled"):
        try:
            keycloak_admin = KeycloakAdmin(oidc_cfg)
        except KeycloakAdminError as exc:
            raise SystemExit(
                f"oculi: invalid Keycloak admin configuration: {exc}")
    saml_client = None
    saml_cfg = auth_cfg.get("saml") or {}
    if saml_cfg.get("enabled"):
        try:
            saml_client = SAMLClient(saml_cfg)
        except SAMLError as exc:
            raise SystemExit(f"oculi: invalid SAML configuration: {exc}")
    auth = Auth(
        users_file=auth_cfg.get("users_file"),
        require_auth=bool(auth_cfg.get("rbac", False)
                          or auth_cfg.get("require_auth", False)
                          or oidc_client or saml_client),
        session_ttl=session_ttl,
        allow_external=bool(oidc_client or saml_client),
    )
    scim_client = None
    scim_cfg = auth_cfg.get("scim") or {}
    if scim_cfg.get("enabled"):
        try:
            scim_client = SCIM(auth, scim_cfg)
        except ValueError as exc:
            raise SystemExit(f"oculi: invalid SCIM configuration: {exc}")
    if auth.startup_error:
        raise SystemExit(f"oculi: refusing to start with unsafe auth state: {auth.startup_error}")
    bind_host = host.strip("[]")
    loopback = bind_host in ("127.0.0.1", "::1", "localhost")
    if not loopback and not auth.enforced:
        raise SystemExit(
            "oculi: refusing a non-loopback bind without authentication; "
            "add a user (`oculi user add`) or set auth.require_auth=true"
        )
    if not loopback:
        tls_now = cfg.get("tls") or {}
        if not (tls_now.get("cert") and tls_now.get("key")):
            if not (cfg.get("server") or {}).get("allow_insecure_remote", False):
                raise SystemExit(
                    "oculi: refusing a non-loopback bind without TLS; "
                    "set tls.cert/tls.key, or explicitly set "
                    "server.allow_insecure_remote=true behind a TLS proxy"
                )
            print("oculi: WARNING: non-loopback HTTP allowed by explicit "
                  "server.allow_insecure_remote; terminate TLS in front")
    if not auth.enforced:
        print("oculi: WARNING: authentication is not enforced; create a "
              "user before exposing this server")

    corr_cfg = cfg.get("correlation", {}) or {}
    bundled_sigma = Path(__file__).parent / "rules" / "sigma"
    configured_sigma = corr_cfg.get("sigma_dir") or (cfg.get("rules") or {}).get("sigma_dir")

    # Configured JSON rules are additive to the bundled correlation pack.
    # (Sigma YAML is handled by the dedicated Sigma engine below, not here.)
    correlator = Correlator.from_dir(rules_dir=corr_cfg.get("rules_dir"))
    bundled_corr = Path(__file__).parent / "rules" / "correlate"
    seen_rules = {r.get("id") or r.get("title") for r in correlator.rules}
    for rule in Correlator._load_rules_dir(bundled_corr):
        key = rule.get("id") or rule.get("title")
        if key not in seen_rules:
            correlator.rules.append(rule)
            seen_rules.add(key)

    # The bundled rules are always active; a configured directory is additive.
    # This keeps detection working when the config points at an empty path
    # (the old behaviour silently loaded zero rules).
    sigma_rules = sigma_engine.load_rules(bundled_sigma)
    if configured_sigma and Path(configured_sigma).resolve() != bundled_sigma.resolve():
        sigma_rules += sigma_engine.load_rules(configured_sigma)
    # The active content registry is the source of truth for installed packs.
    # Load its rules so installing a pack actually changes evaluation.
    try:
        pack_rules = content_pack.load_active_pack_rules(storage)
        if pack_rules:
            sigma_rules += pack_rules
        else:
            try:
                registry = storage.content_registry()
                active = (registry or {}).get("active") or {}
                source = str(active.get("source") or "")
                if source:
                    print(
                        "oculi: active content pack "
                        f"{active.get('name')} {active.get('version')} "
                        f"loaded no rules from {source}",
                        file=sys.stderr)
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        print(f"oculi: active content pack rules were not loaded: {exc}",
              file=sys.stderr)
    if sigma_rules:
        unique = {}
        for rule in sigma_rules:
            unique[rule.get("id") or rule.get("title") or id(rule)] = rule
        sigma_rules = list(unique.values())

    enrich_cfg = cfg.get("enrichment", {}) or {}
    geoip_db = enrich_cfg.get("geoip_db")

    cors_cfg = (cfg.get("server") or {}).get("cors", cfg.get("cors", []))
    if isinstance(cors_cfg, str):
        cors_cfg = [cors_cfg]
    if isinstance(cors_cfg, (list, tuple)):
        cors = [str(o).rstrip("/") for o in cors_cfg if o and str(o) != "*"]
    elif cors_cfg:
        # Legacy `"cors": true` was a wildcard.  Refuse to silently expose
        # an authenticated API to every origin; require an explicit allowlist.
        print("oculi: ignoring legacy cors=true; set server.cors to a list "
              "of exact origins")
        cors = []
    else:
        cors = []
    alerting_cfg = cfg.get("alerting", {}) or {}
    alerting_dir = Path(storage_cfg.get("path", "/var/lib/oculi/events.db")).parent

    try:
        case_window = int((cfg.get("cases") or {}).get("window_seconds", 86400))
    except (TypeError, ValueError):
        case_window = 86400
    tenancy_cfg = cfg.get("tenancy") or {}
    # Single-host deployments stay single-tenant by default. Enabling SSO
    # implies tenant claims may matter, so tenancy defaults on in that case.
    tenancy_enabled = bool(tenancy_cfg.get(
        "enabled", bool(oidc_client or saml_client)))
    try:
        tenant_max_events = max(0, int(
            tenancy_cfg.get("max_events_per_tenant", 0)))
    except (TypeError, ValueError):
        tenant_max_events = 0
    tenant_quotas = {}
    for name, value in (tenancy_cfg.get("quotas") or {}).items():
        try:
            tenant_quotas[str(name)[:64]] = max(0, int(value))
        except (TypeError, ValueError):
            continue
    try:
        wyrm_cfg = cfg.get("wyrm")
        wyrm_control = WyrmControl(wyrm_cfg or {})
        if wyrm_cfg and wyrm_control.enabled and not wyrm_control.configured:
            print("oculi: Wyrmwood control API is enabled but no readable "
                  "token file is configured")
    except ValueError as exc:
        print(f"oculi: Wyrmwood control API disabled: {exc}")
        wyrm_control = None
    handler = _build_handler(storage, auth, correlator, geoip_db, cors,
                             alerting_cfg, alerting_dir, sigma_rules,
                             case_window_seconds=case_window,
                             oidc=oidc_client, keycloak_admin=keycloak_admin,
                             saml=saml_client,
                             tenancy_enabled=tenancy_enabled,
                             scim=scim_client,
                             risk_path=control.STATE / "risk.json",
                             wyrm_control=wyrm_control)
    handler.tenant_max_events = tenant_max_events
    ingest_cfg = cfg.get("ingest") or {}
    handler.strict_contracts = bool(ingest_cfg.get("strict_contracts", False))
    raw_sources = ingest_cfg.get("strict_sources") or []
    if isinstance(raw_sources, str):
        raw_sources = [raw_sources]
    handler.strict_sources = frozenset(
        str(item).strip() for item in raw_sources if str(item).strip())
    handler.privacy = cfg.get("privacy") or {}
    handler.tenant_quotas = tenant_quotas
    rate_cfg = (cfg.get("server") or {}).get("rate_limit") or {}
    if rate_cfg.get("enabled", True):
        try:
            handler.request_limiter = TokenBucketLimiter(
                per_minute=float(rate_cfg.get("requests_per_minute", 600)),
                burst=int(rate_cfg.get("burst", 120)),
            )
            handler.ingest_limiter = TokenBucketLimiter(
                per_minute=float(rate_cfg.get("ingest_per_minute", 6000)),
                burst=int(rate_cfg.get("ingest_burst", 2000)),
            )
        except (TypeError, ValueError):
            handler.request_limiter = TokenBucketLimiter()
            handler.ingest_limiter = TokenBucketLimiter(
                per_minute=6000, burst=2000
            )
    health_cfg = cfg.get("health", {}) or {}
    try:
        handler.health_stale_after = max(1, int(health_cfg.get("stale_after_seconds", 900)))
    except (TypeError, ValueError):
        handler.health_stale_after = 900
    handler.mitre_map = corr_cfg.get("mitre_map") or []
    handler.started_at = time.time()
    handler.ingest_stats = {"accepted": 0, "rejected": 0, "alerts_generated": 0,
                            "last_reject": None, "last_reject_at": None}
    handler.recent_rejects = []
    handler.login_limiter = RateLimiter()
    tls = cfg.get("tls", {}) or {}
    secure_tls_permissions(tls)
    if tls.get("ca") and tls.get("ca_sha256"):
        from .trust import verify_pin
        try:
            verify_pin(tls["ca"], tls["ca_sha256"])
        except Exception as exc:
            raise SystemExit(
                f"oculi: refusing to start with a changed CA: {exc}. "
                "Restore the CA or run `oculi tls pin` after an explicit "
                "rotation."
            )
    if tls.get("client_auth"):
        if not tls.get("ca"):
            raise SystemExit(
                "oculi: tls.client_auth requires tls.ca so client certificates can be verified"
            )
        if not auth.enforced:
            raise SystemExit(
                "oculi: tls.client_auth is enabled but auth is not enforced; "
                "configure users/API tokens (or disable client_auth)"
            )
    tls = cfg.get("tls", {})
    has_tls = bool(tls.get("cert") and tls.get("key"))
    handler.hsts = bool(tls.get("hsts", False))
    handler.agent_only = True
    if http_listen and not web_tls and handler.hsts:
        raise SystemExit(
            "oculi: tls.hsts cannot be enabled while the local Web listener "
            "is plain HTTP on the same host; HSTS is host-scoped and would "
            "force the Web port to HTTPS"
        )
    handler.tls = has_tls
    handler.ca_file = (str(tls.get("ca") or "") or None) if has_tls else None
    server = _OculiHTTPServer((host, port), handler)

    tls_ctx = None
    if has_tls:
        tls_ctx = _tls_context(tls)
        server.socket = tls_ctx.wrap_socket(server.socket, server_side=True)

    http_server = None
    enroll_server = None
    if has_tls and http_listen:
        http_host, http_port = _split_listen(http_listen, 7777)
        if http_host not in ("127.0.0.1", "::1", "localhost"):
            raise SystemExit(
                "oculi: http_listen must stay on loopback; use the TLS "
                "listener for remote access"
            )
        if http_port == port and http_host == host:
            raise SystemExit("oculi: http_listen must differ from listen")
        allowed_hosts = {
            f"oculi.localhost:{http_port}", f"localhost:{http_port}",
            f"127.0.0.1:{http_port}", f"[::1]:{http_port}",
            "oculi.localhost", "localhost", "127.0.0.1", "[::1]",
        }
        public_host = str(web_cfg.get("public_host") or "").strip().lower()
        if public_host:
            allowed_hosts.add(public_host)
            allowed_hosts.add(public_host.split(":", 1)[0])
        http_handler = _clone_handler(
            handler, tls_enabled=web_tls, allowed_hosts=allowed_hosts,
            agent_only=False,
            canonical_host=web_cfg.get(
                "canonical_host", "localhost" if web_tls else "oculi.localhost"
            ),
        )
        http_handler.idp_upstream = (
            str(web_cfg.get("idp_upstream") or "").strip() or None
        )
        http_handler.config_path = config_path
        http_handler.enroll_base_url = (
            str(web_cfg.get("enroll_base_url") or "").strip().rstrip("/")
            or None
        )
        http_server = _OculiHTTPServer((http_host, http_port), http_handler)
        if web_tls:
            http_server.socket = tls_ctx.wrap_socket(
                http_server.socket, server_side=True
            )
        enroll_listen = str(web_cfg.get("enroll_listen") or "").strip()
        if enroll_listen:
            ehost, eport = _split_listen(enroll_listen, 8443)
            scheme = "https" if web_tls else "http"
            base = (http_handler.enroll_base_url
                    or f"{scheme}://{enroll_listen}")
            http_handler.enroll_base_url = base
            enroll_hosts = {enroll_listen, ehost, f"{ehost}:{eport}"}
            base_host = urlparse(base).netloc.lower()
            if base_host:
                enroll_hosts.add(base_host)
                enroll_hosts.add(base_host.split(":", 1)[0])
            enroll_handler = _clone_handler(
                handler, tls_enabled=web_tls, allowed_hosts=enroll_hosts,
                agent_only=False, canonical_host="")
            enroll_handler.enroll_only = True
            enroll_handler.enroll_base_url = base
            enroll_handler.config_path = config_path
            enroll_server = _OculiHTTPServer((ehost, eport), enroll_handler)
            if web_tls:
                enroll_server.socket = tls_ctx.wrap_socket(
                    enroll_server.socket, server_side=True)

    stop = threading.Event()
    t = threading.Thread(target=_retention_loop, args=(storage, stop), daemon=True)
    t.start()
    threading.Thread(
        target=_rollup_loop, args=(storage, stop),
        name="oculi-dashboard-rollup", daemon=True,
    ).start()
    threading.Thread(
        target=_case_sla_loop,
        args=(storage, alerting_cfg, alerting_dir, stop),
        name="oculi-case-sla", daemon=True,
    ).start()
    if http_server:
        threading.Thread(
            target=http_server.serve_forever, name="oculi-local-web", daemon=True
        ).start()
    if enroll_server:
        threading.Thread(
            target=enroll_server.serve_forever, name="oculi-enroll", daemon=True
        ).start()

    print(f"oculi server listening on "
          f"{'https' if has_tls else 'http'}://{listen}"
          + (" (agents/API)" if has_tls else ""))
    if http_server:
        web_name = web_cfg.get("canonical_host") or (
            "localhost" if http_host in ("127.0.0.1", "::1", "localhost")
            else http_host)
        print(f"  local Web: {'https' if web_tls else 'http'}://{web_name}:{http_port} "
              f"(loopback {'TLS' if web_tls else 'HTTP'})")
    print(f"  web: {WEB_DIR}")
    if enroll_server:
        print(f"  device enrollment: {'https' if web_tls else 'http'}://"
              f"{web_cfg.get('enroll_listen')} (LAN, /enroll only)")
    print(f"  auth enforced: {auth.enforced}; corr rules: {len(correlator.rules)}; sigma: {len(sigma_rules)}; "
          f"retention_days: {storage.retention_days}; geoip: {bool(geoip_db)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if http_server:
            http_server.shutdown()
            http_server.server_close()
        if enroll_server:
            enroll_server.shutdown()
            enroll_server.server_close()
        server.server_close()
        storage.close()
