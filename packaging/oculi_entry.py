"""PyInstaller entry point for standalone Oculi binaries."""
from __future__ import annotations

import sys

from oculi.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
