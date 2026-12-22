#!/usr/bin/env bash
# Build a no-network install bundle: hash-locked wheelhouse, Oculi wheel/sdist,
# digest-verified OCI image archives, and SHA-256 checksums.
#
# Usage:
#   scripts/offline-bundle.sh [OUT_DIR]
#
# Environment:
#   PYTHON=python3          Interpreter used for download/build/verification
#   DOCKER=docker           Container CLI used to pull/save images
#   OCULI_SKIP_IMAGES=1    Produce a wheel-only bundle (no OCI archives)
#   OCULI_GPG_KEY_ID        Optional key id; signs the bundle SHA256SUMS
#
# The script is fail-closed: it verifies pip hashes, image digests, OCI archive
# contents, the final checksum file, and an offline resolution dry-run. It never
# downloads an unpinned wheel or a tag-only image.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-${ROOT}/dist/offline}"
PYTHON="${PYTHON:-python3}"
DOCKER="${DOCKER:-docker}"
SKIP_IMAGES="${OCULI_SKIP_IMAGES:-0}"

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 not found"; }

need "${PYTHON}"
mkdir -p "${OUT}/wheelhouse" "${OUT}/artifacts" "${OUT}/images"

echo "==> downloading hash-locked wheels into ${OUT}/wheelhouse"
for lock in runtime dev build; do
  "${PYTHON}" -m pip download \
    --only-binary=:all: \
    --require-hashes \
    --dest "${OUT}/wheelhouse" \
    --requirement "${ROOT}/requirements/${lock}.txt"
done

echo "==> installing build tools from the verified wheelhouse"
"${PYTHON}" -m pip install \
  --no-index \
  --find-links "${OUT}/wheelhouse" \
  --require-hashes \
  --requirement "${ROOT}/requirements/build.txt"

echo "==> building Oculi wheel and sdist without build isolation"
"${PYTHON}" -m build --no-isolation --outdir "${OUT}/artifacts" "${ROOT}"

if [[ "${SKIP_IMAGES}" != "1" ]]; then
  need "${DOCKER}"
  echo "==> saving digest-pinned OCI images"
  while IFS= read -r ref; do
    [[ -z "${ref}" || "${ref}" == \#* ]] && continue
    digest="${ref##*@}"
    if ! "${DOCKER}" image inspect "${ref}" >/dev/null 2>&1; then
      echo "    pulling ${ref}"
      if ! "${DOCKER}" pull "${ref}"; then
        cat >&2 <<EOF
error: could not pull ${ref}
hint: MinIO withdrew its public images in 2025-2026. Seed this exact digest
      into an internal registry or a local Docker cache first, then re-run.
      See docs/OFFLINE-INSTALL.md.
EOF
        exit 1
      fi
    fi
    if ! "${DOCKER}" image inspect \
        --format '{{range .RepoDigests}}{{println .}}{{end}}' "${ref}" \
        | grep -q "@${digest}$"; then
      die "local image digest does not match pinned digest: ${ref}"
    fi
    safe="${ref//\//_}"
    safe="${safe//:/_}"
    safe="${safe//@/_}"
    archive="${OUT}/images/${safe}.tar"
    "${DOCKER}" save --output "${archive}" "${ref}"
    tar -tf "${archive}" | grep -qx 'manifest.json' \
      || die "OCI archive is missing manifest.json: ${archive}"
  done < "${ROOT}/config/container-images.txt"
else
  echo "==> OCULI_SKIP_IMAGES=1: skipping OCI archives"
fi

echo "==> writing bundle metadata"
{
  echo "oculi offline bundle"
  echo "created: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "commit: $(git -C "${ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "python: $("${PYTHON}" --version 2>&1)"
  echo "locks: runtime dev build"
  echo "images: $([[ "${SKIP_IMAGES}" == "1" ]] && echo skipped || echo config/container-images.txt)"
} > "${OUT}/BUNDLE-INFO.txt"

echo "==> including the release and content public keys"
install -m 644 "${ROOT}/docs/release-public.asc" "${OUT}/release-public.asc"
install -m 644 "${ROOT}/docs/content-public.pem" "${OUT}/content-public.pem"

echo "==> writing SHA256SUMS"
"${PYTHON}" - "${OUT}" <<'PY'
import hashlib
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()
sums = root / "SHA256SUMS"
entries = []
for path in sorted(p for p in root.rglob("*") if p.is_file() and p != sums):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    entries.append(f"{digest.hexdigest()}  {path.relative_to(root).as_posix()}")
sums.write_text("\n".join(entries) + "\n")
print(f"wrote {len(entries)} checksums")
PY

echo "==> verifying SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT}" && sha256sum -c SHA256SUMS)
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT}" && shasum -a 256 -c SHA256SUMS)
else
  die "sha256sum or shasum is required to verify the bundle"
fi

if [[ -n "${OCULI_GPG_KEY_ID:-}" ]]; then
  need gpg
  echo "==> signing SHA256SUMS with ${OCULI_GPG_KEY_ID}"
  gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --local-user "${OCULI_GPG_KEY_ID}" --armor \
    --detach-sign "${OUT}/SHA256SUMS"
  gpg --batch --verify "${OUT}/SHA256SUMS.asc" "${OUT}/SHA256SUMS" >/dev/null 2>&1 \
    || die "bundle signature did not verify"
fi

echo "==> verifying the wheelhouse resolves offline"
for lock in runtime dev; do
  "${PYTHON}" -m pip install \
    --dry-run \
    --no-index \
    --only-binary=:all: \
    --find-links "${OUT}/wheelhouse" \
    --require-hashes \
    --requirement "${ROOT}/requirements/${lock}.txt" >/dev/null
done

echo
echo "offline bundle ready: ${OUT}"
echo "  install:  python -m pip install --no-index --find-links '${OUT}/wheelhouse' \\"
echo "              --require-hashes -r requirements/runtime.txt"
echo "  images:   docker load -i '${OUT}/images/<image>.tar'"
echo "  verify:   (cd '${OUT}' && sha256sum -c SHA256SUMS)"
