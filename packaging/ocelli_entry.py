"""PyInstaller entry point for standalone Ocelli binaries."""
from __future__ import annotations

import sys

from ocelli.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
