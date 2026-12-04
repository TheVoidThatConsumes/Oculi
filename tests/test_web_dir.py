"""Web asset resolution must not trust an unrelated installed package."""
from __future__ import annotations

import sys
import types
from pathlib import Path

from ocelli.server import resolve_web_dir


def test_vendored_assets_win_over_installed_gossamer_web(monkeypatch, tmp_path):
    fake = tmp_path / "fake-web"
    fake.mkdir()
    (fake / "dashboard.html").write_text("<title>attacker</title>")
    module = types.SimpleNamespace(WEB_DIR=str(fake))
    monkeypatch.setitem(sys.modules, "gossamer_web", module)
    resolved = resolve_web_dir({})
    assert resolved == Path(__file__).resolve().parents[1] / "ocelli" / "web"


def test_external_web_requires_explicit_opt_in(monkeypatch, tmp_path):
    fake = tmp_path / "fake-web"
    fake.mkdir()
    (fake / "dashboard.html").write_text("<title>external</title>")
    module = types.SimpleNamespace(WEB_DIR=str(fake))
    monkeypatch.setitem(sys.modules, "gossamer_web", module)
    resolved = resolve_web_dir({"web": {"allow_external": True}})
    assert resolved == fake
