#!/usr/bin/env bash
# Verify a release directory fails closed: checksums are mandatory, and every
# artifact must have a detached GPG signature from the published release key.
#
# Usage:
#   scripts/verify-release.sh [--checksums-only] [DIST_DIR]
#
# Environment:
#   OCULI_RELEASE_PUBKEY   Public key file (default docs/release-public.asc)
#   OCULI_RELEASE_FINGERPRINT
#                           Expected fingerprint (default: the pinned Oculi
#                           release key below). Either the primary or the
#                           signing-subkey fingerprint is accepted.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKSUMS_ONLY=0
DIST=""
DEFAULT_FINGERPRINT="FAA3F9CA444520ABFED1990C1B32164CAED4B8A3"
EXPECTED_FINGERPRINT="${OCULI_RELEASE_FINGERPRINT:-${DEFAULT_FINGERPRINT}}"

for arg in "$@"; do
  case "${arg}" in
    --checksums-only) CHECKSUMS_ONLY=1 ;;
    -h|--help)
      sed -n '2,14p' "${BASH_SOURCE[0]}"; exit 0 ;;
    -*)
      echo "error: unknown option: ${arg}" >&2; exit 2 ;;
    *)
      [[ -z "${DIST}" ]] || { echo "error: multiple dist dirs" >&2; exit 2; }
      DIST="${arg}" ;;
  esac
done
DIST="${DIST:-${ROOT}/dist}"
PUBKEY="${OCULI_RELEASE_PUBKEY:-${ROOT}/docs/release-public.asc}"

die() { echo "release verification FAILED: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 not found"; }

[[ -d "${DIST}" ]] || die "dist directory not found: ${DIST}"
[[ -f "${DIST}/SHA256SUMS" ]] || die "SHA256SUMS is missing from ${DIST}"

shopt -s nullglob
artifacts=("${DIST}"/*.whl "${DIST}"/*.tar.gz)
shopt -u nullglob
(( ${#artifacts[@]} > 0 )) || die "no wheel or sdist artifacts found in ${DIST}"

echo "==> verifying SHA-256 checksums"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "${DIST}" && sha256sum -c SHA256SUMS) || die "checksum mismatch"
elif command -v shasum >/dev/null 2>&1; then
  (cd "${DIST}" && shasum -a 256 -c SHA256SUMS) || die "checksum mismatch"
else
  die "sha256sum or shasum is required"
fi

if [[ "${CHECKSUMS_ONLY}" == "1" ]]; then
  echo "checksums OK (signature verification skipped by explicit request)"
  exit 0
fi

echo "==> checking for detached signatures"
missing=0
for artifact in "${artifacts[@]}" "${DIST}/SHA256SUMS"; do
  if [[ ! -f "${artifact}.asc" ]]; then
    echo "  unsigned: $(basename "${artifact}")" >&2
    missing=1
  fi
done
(( missing == 0 )) || die "release artifacts are unsigned; refusing to pass"

need gpg
[[ -f "${PUBKEY}" ]] || die "release public key not found: ${PUBKEY}"

GNUPGHOME="$(mktemp -d "${TMPDIR:-/tmp}/oculi-release-gpg.XXXXXX")"
export GNUPGHOME
chmod 700 "${GNUPGHOME}"
trap 'rm -rf "${GNUPGHOME}"' EXIT

echo "==> importing release public key"
gpg --batch --quiet --import "${PUBKEY}" || die "could not import ${PUBKEY}"

echo "==> verifying detached signatures"
for artifact in "${artifacts[@]}" "${DIST}/SHA256SUMS"; do
  if ! gpg --batch --quiet --verify "${artifact}.asc" "${artifact}"; then
    die "bad signature: $(basename "${artifact}")"
  fi
  validsig="$(
    gpg --batch --status-fd 1 --verify "${artifact}.asc" "${artifact}" 2>/dev/null \
      | awk '/^\[GNUPG:\] VALIDSIG / {print; exit}'
  )"
  # VALIDSIG: [GNUPG:] VALIDSIG <signing-fpr> ... <primary-fpr>
  signing_fpr="$(awk '{print $3}' <<<"${validsig}")"
  primary_fpr="$(awk '{print $NF}' <<<"${validsig}")"
  if [[ "${signing_fpr}" != "${EXPECTED_FINGERPRINT}" \
        && "${primary_fpr}" != "${EXPECTED_FINGERPRINT}" ]]; then
    die "signature key ${signing_fpr:-unknown} does not match expected fingerprint ${EXPECTED_FINGERPRINT}"
  fi
done

echo "release verification OK: checksums and signatures are valid"
