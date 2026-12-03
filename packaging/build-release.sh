#!/usr/bin/env bash
# Build Ocelli wheels/sdists and optional standalone binaries.
# Signing is opt-in via environment variables; see packaging/README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="${ROOT}/dist"
mkdir -p "${DIST}"

cd "${ROOT}"
python -m build --outdir "${DIST}"

if [[ "${OCELLI_BUILD_BINARIES:-0}" == "1" ]]; then
  python -m pip install --quiet pyinstaller
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) SEP=";" ;;
    *) SEP=":" ;;
  esac
  python -m PyInstaller --clean --noconfirm --onefile \
    --name ocelli \
    --distpath "${DIST}" \
    --workpath "${ROOT}/build/pyinstaller" \
    --specpath "${ROOT}/build" \
    --collect-all ocelli \
    --add-data "schema${SEP}schema" \
    "${ROOT}/packaging/ocelli_entry.py"

  BIN="${DIST}/ocelli"
  if [[ -n "${APPLE_SIGN_IDENTITY:-}" ]]; then
    codesign --force --options runtime --timestamp \
      --sign "${APPLE_SIGN_IDENTITY}" "${BIN}"
  fi
  if [[ -n "${WINDOWS_CERT_PATH:-}" ]]; then
    signtool sign /fd SHA256 /f "${WINDOWS_CERT_PATH}" \
      ${WINDOWS_CERT_PASSWORD:+/p "${WINDOWS_CERT_PASSWORD}"} "${BIN}.exe"
  fi
  if [[ -n "${GPG_KEY_ID:-}" ]]; then
    gpg --batch --yes --armor --detach-sign \
      --local-user "${GPG_KEY_ID}" "${BIN}"
  fi
fi

cd "${DIST}"
shopt -s nullglob
FILES=(./*.whl ./*.tar.gz ./ocelli ./ocelli.exe)
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${FILES[@]}" > SHA256SUMS
else
  shasum -a 256 "${FILES[@]}" > SHA256SUMS
fi
if [[ -n "${GPG_KEY_ID:-}" ]]; then
  gpg --batch --yes --armor --detach-sign \
    --local-user "${GPG_KEY_ID}" SHA256SUMS
fi
echo "artifacts: ${DIST}"
