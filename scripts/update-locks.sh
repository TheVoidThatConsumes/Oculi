#!/usr/bin/env bash
# Regenerate the hash-locked dependency files from the .in sources.
#
# This is the only step that needs network access. Run it in a throwaway venv:
#   python3 -m venv /tmp/ocelli-lock && . /tmp/ocelli-lock/bin/activate
#   python -m pip install pip-tools
#   scripts/update-locks.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIP_COMPILE="${PIP_COMPILE:-pip-compile}"

if ! command -v "${PIP_COMPILE}" >/dev/null 2>&1; then
  echo "error: ${PIP_COMPILE} not found; install pip-tools in a venv" >&2
  exit 1
fi

cd "${ROOT}"
for base in runtime dev build ci; do
  echo "compiling requirements/${base}.txt"
  "${PIP_COMPILE}" \
    --generate-hashes \
    --resolver=backtracking \
    --strip-extras \
    --output-file="requirements/${base}.txt" \
    "requirements/${base}.in"
done

python3 scripts/verify_supply_chain.py
echo "locks updated; review the diff before committing"
