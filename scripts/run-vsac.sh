#!/usr/bin/env bash
# Run VSAC against the repository and fail on CRITICAL/HIGH or coverage gaps.
#
# Usage:
#   scripts/run-vsac.sh [--require] [--no-refresh]
#
#   --require     fail if the `vsac` binary is not installed
#   --no-refresh  use the existing ~/.vsac cache (no network)
#
# Environment:
#   VSAC_BIN   Path to the vsac executable
#   VSAC_OUT   Report path (default: dist/vsac-report.json)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REQUIRE=0
REFRESH=1
for arg in "$@"; do
  case "${arg}" in
    --require) REQUIRE=1 ;;
    --no-refresh) REFRESH=0 ;;
    -h|--help) sed -n '2,14p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "error: unknown option: ${arg}" >&2; exit 2 ;;
  esac
done

VSAC_BIN="${VSAC_BIN:-$(command -v vsac || true)}"
if [[ -z "${VSAC_BIN}" || ! -x "${VSAC_BIN}" ]]; then
  if [[ "${REQUIRE}" == "1" ]]; then
    echo "error: vsac is not installed (pip install vsac)" >&2
    exit 1
  fi
  echo "vsac not installed; skipping dependency-risk scan" >&2
  exit 0
fi

OUT="${VSAC_OUT:-${ROOT}/dist/vsac-report.json}"
mkdir -p "$(dirname "${OUT}")"
cd "${ROOT}"

if [[ "${REFRESH}" == "1" ]]; then
  echo "==> refreshing VSAC OSV/registry cache (network)"
  "${VSAC_BIN}" refresh .
fi

echo "==> scanning dependencies (offline cache only)"
set +e
"${VSAC_BIN}" scan . --json > "${OUT}"
rc=$?
set -e
if [[ "${rc}" -ne 0 ]]; then
  echo "VSAC reported blocking findings (exit ${rc}); report: ${OUT}" >&2
  "${VSAC_BIN}" scan . || true
  exit "${rc}"
fi
echo "VSAC clean; report: ${OUT}"
