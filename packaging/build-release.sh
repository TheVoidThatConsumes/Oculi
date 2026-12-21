#!/usr/bin/env bash
# Build Oculi wheels/sdists and optional standalone binaries.
# Signing is opt-in via environment variables; see packaging/README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="${ROOT}/dist"
mkdir -p "${DIST}"

cd "${ROOT}"
python -m build --outdir "${DIST}"

if [[ "${OCULI_BUILD_BINARIES:-0}" == "1" ]]; then
  python -m pip install --quiet pyinstaller
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) SEP=";" ;;
    *) SEP=":" ;;
  esac
  python -m PyInstaller --clean --noconfirm --onefile \
    --name oculi \
    --distpath "${DIST}" \
    --workpath "${ROOT}/build/pyinstaller" \
    --specpath "${ROOT}/build" \
    --collect-all oculi \
    --add-data "schema${SEP}schema" \
    "${ROOT}/packaging/oculi_entry.py"

  BIN="${DIST}/oculi"
  if [[ -n "${APPLE_SIGN_IDENTITY:-}" ]]; then
    codesign --force --options runtime --timestamp \
      --sign "${APPLE_SIGN_IDENTITY}" "${BIN}"
  fi
  if [[ -n "${WINDOWS_CERT_PATH:-}" ]]; then
    signtool sign /fd SHA256 /f "${WINDOWS_CERT_PATH}" \
      ${WINDOWS_CERT_PASSWORD:+/p "${WINDOWS_CERT_PASSWORD}"} "${BIN}.exe"
  fi
fi

cd "${DIST}"
shopt -s nullglob
FILES=(./*.whl ./*.tar.gz ./oculi ./oculi.exe)
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${FILES[@]}" > SHA256SUMS
else
  shasum -a 256 "${FILES[@]}" > SHA256SUMS
fi
if [[ -n "${GPG_KEY_ID:-}" ]]; then
  # verify-release.sh requires a detached signature for every artifact, not
  # only the standalone binary and the checksum file.
  for artifact in "${FILES[@]}" SHA256SUMS; do
    gpg --batch --yes --armor --detach-sign \
      --local-user "${GPG_KEY_ID}" "${artifact}"
  done
fi
echo "artifacts: ${DIST}"
