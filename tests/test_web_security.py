"""Static and runtime security checks for the bundled Gossamer Web assets.

The view/component files are owned by another workstream; these tests only
assert properties of the shipped assets and the HTTP envelope around them.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from oculi.auth import Auth
from oculi.correlate import Correlator
from oculi.server import _Handler, _build_handler
from oculi.storage import Storage

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "oculi" / "web"
STATIC = WEB / "static"


def _get(base: str, path: str, headers: dict | None = None):
    req = urllib.request.Request(base + path, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


@pytest.fixture()
def web_server(tmp_path: Path):
    auth = Auth(tmp_path / "users.json")
    auth.add_user("admin", "pw", role="admin")
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [])
    handler.tls = True
    from http.server import ThreadingHTTPServer

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base, storage
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_web_assets_have_no_external_runtime_urls():
    import importlib.util

    path = ROOT / "scripts" / "verify_supply_chain.py"
    spec = importlib.util.spec_from_file_location("verify_supply_chain_web", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    assert module.check_web_assets(ROOT) == []


def test_web_assets_have_no_eval_or_document_write():
    offenders: list[str] = []
    for path in sorted(STATIC.rglob("*.js")):
        text = path.read_text()
        for number, line in enumerate(text.splitlines(), 1):
            if re.search(r"\beval\s*\(", line):
                offenders.append(f"{path.relative_to(ROOT)}:{number}: eval()")
            if re.search(r"new\s+Function\s*\(", line):
                offenders.append(f"{path.relative_to(ROOT)}:{number}: new Function()")
            if re.search(r"document\.write(?:ln)?\s*\(", line):
                offenders.append(
                    f"{path.relative_to(ROOT)}:{number}: document.write()")
    assert offenders == []


def test_dashboard_has_no_inline_script_or_event_handlers():
    html = (WEB / "dashboard.html").read_text()
    scripts = re.findall(r"<script\b([^>]*)>", html, re.IGNORECASE)
    for attrs in scripts:
        assert re.search(r"\bsrc\s*=", attrs), f"inline script is blocked by CSP: {attrs}"
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", html, re.IGNORECASE), \
        "inline event handlers are blocked by CSP"


def test_innerhtml_sinks_are_reviewed_and_localized():
    """Any new innerHTML sink should force a security review of this test.

    All current sinks are either static markup or use the shared esc() helper.
    Settings and protection dialogs build their HTML through C.dialog/C.field,
    which escape interpolated values.
    """
    counts: dict[str, int] = {}
    for path in sorted(STATIC.rglob("*.js")):
        text = path.read_text()
        count = len(re.findall(r"\.innerHTML\s*=", text))
        if count:
            counts[str(path.relative_to(STATIC))] = count
    # New settings/protection dialogs use C.dialog/C.field with escaped
    # values. Keep this inventory narrow and reviewed. The VPN dialogs add
    # five reviewed sinks for issue, rotate, replacement, revoke and the
    # one-time sheet link (whose QR is an image, never markup). The
    # first-class case detail and the device detail (facts plus the
    # capability-driven action list) add four sinks in main.js; every
    # interpolated case, alert, observable, activity, device and capability
    # value passes through esc().
    # The icon set adds two constant-only sinks: the toast close button and
    # the password reveal assign icon() output - fixed SVG strings with no
    # interpolated data. The map country detail adds one: its country name and
    # counts are escaped and its hunt hrefs are built from the ISO code with
    # encodeURIComponent. Every other interpolation still goes through esc().
    # The flow topology moved to lib/topology.js, carrying its two sinks with
    # it (clearing and drawing the edge SVG). Path attributes there are numeric
    # or go through esc(). The remaining counts are as reviewed.
    assert counts == {
        "components.js": 1,
        "lib/topology.js": 2,
        "main.js": 17,
        "views/protection.js": 6,
        "views/settings.js": 12,
    }


def test_csp_is_restrictive_and_same_origin():
    csp = _Handler._CSP
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "connect-src 'self'" in csp
    assert "font-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "form-action 'self'" in csp
    assert "unsafe-eval" not in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp
    assert "http://" not in csp and "https://" not in csp and "*" not in csp


def test_dashboard_serves_csp_and_security_headers(web_server):
    base, _ = web_server
    status, body, headers = _get(base, "/", {"Origin": "http://evil.example"})
    assert status == 200 and b"OCULI" in body
    assert headers.get("Content-Security-Policy") == _Handler._CSP
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "no-referrer"
    assert headers.get("Access-Control-Allow-Origin") is None

    status, _, static_headers = _get(base, "/static/main.js")
    assert status == 200
    assert static_headers.get("X-Content-Type-Options") == "nosniff"
    assert static_headers.get("Cache-Control") == "no-cache, must-revalidate"


def test_web_render_safety_node():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not available")
    proc = subprocess.run(
        [node, "--experimental-default-type=module",
         str(ROOT / "tests" / "web_render_checks.mjs")],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
