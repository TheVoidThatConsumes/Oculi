"""Web asset resolution: gossamer-web is the single source, Ocelli consumes it."""
from __future__ import annotations

import sys
import types
from pathlib import Path

from ocelli.server import resolve_web_dir


def _fake_pkg(monkeypatch, web_dir: Path, name: str = "gossamer_web"):
    mod = types.SimpleNamespace(WEB_DIR=web_dir, __file__=str(web_dir.parent / "__init__.py"))
    monkeypatch.setitem(sys.modules, name, mod)


def test_gossamer_web_package_requires_explicit_opt_in(monkeypatch, tmp_path: Path):
    web = tmp_path / "assets"
    web.mkdir()
    (web / "dashboard.html").write_text("<html></html>")
    _fake_pkg(monkeypatch, web)
    monkeypatch.delenv("OCELLI_WEB_DIR", raising=False)

    # The PyPI name is unrelated; vendored assets are the safe default.
    assert resolve_web_dir({}) != web
    assert resolve_web_dir({"web": {"allow_external": True}}) == web


def test_config_and_env_take_precedence(monkeypatch, tmp_path: Path):
    installed = tmp_path / "installed"
    installed.mkdir()
    (installed / "dashboard.html").write_text("<html></html>")
    override = tmp_path / "override"
    override.mkdir()
    (override / "dashboard.html").write_text("<html></html>")
    _fake_pkg(monkeypatch, installed)

    assert resolve_web_dir({"web": {"dir": str(override)}}) == override

    monkeypatch.setenv("OCELLI_WEB_DIR", str(override))
    assert resolve_web_dir({}) == override


def test_vendored_dashboard_is_shipped():
    from ocelli.server import WEB_DIR
    assert (WEB_DIR / "dashboard.html").is_file()
    assert (WEB_DIR / "static" / "main.js").is_file()
