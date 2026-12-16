"""Verification contract for the CLI surface.

Every invocable path must be unique, end in a handler, and answer --help with
exit code 0. Adding a subcommand without a handler fails here.
"""
from __future__ import annotations

import argparse
import contextlib
import io

import pytest

from oculi.cli import build_parser


def _walk(parser, path=()):
    """Yield (path, parser) for every subcommand, recursively."""
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for name, sub in action.choices.items():
            here = path + (name,)
            yield here, sub
            yield from _walk(sub, here)


def _paths():
    return list(_walk(build_parser()))


def _needs_handler(parser) -> bool:
    """A bare invocation needs a handler unless a subcommand is required."""
    subs = [a for a in parser._actions
            if isinstance(a, argparse._SubParsersAction)]
    return not subs or not all(a.required for a in subs)


def test_every_path_is_unique_and_has_a_handler():
    seen = set()
    for path, sub in _paths():
        assert path not in seen, f"duplicate command path: {' '.join(path)}"
        seen.add(path)
        if _needs_handler(sub):
            assert callable(sub.get_default("func")), (
                f"{' '.join(path)} has no handler")


def test_every_path_prints_help():
    parser = build_parser()
    for path, _ in _paths():
        out = io.StringIO()
        with pytest.raises(SystemExit) as exc:
            with contextlib.redirect_stdout(out):
                parser.parse_args([*path, "--help"])
        assert exc.value.code == 0, path
        assert "usage:" in out.getvalue(), path


def test_surface_does_not_silently_shrink():
    # Guards against a refactor dropping a whole branch of the tree.
    assert len(_paths()) >= 40
