#!/usr/bin/env bash
# Build and publish the Oculi container image, then record and sign its digest.
#
# Usage:
#   packaging/publish-image.sh <registry/repository> [TAG]
#
#   packaging/publish-image.sh ghcr.io/thevoidthatconsumes/oculi 0.3.0
#   PUSH=0 packaging/publish-image.sh oculi-local            # build only
#
# Environment:
#   DOCKER=docker      Container CLI (buildx required)
#   PLATFORMS=         buildx platform list, e.g. linux/amd64,linux/arm64
#                      (default: the host platform; multi-platform needs PUSH=1)
#   PUSH=1             Push the image (PUSH=0 builds locally with --load)
#   SIGN=1             GPG-sign the digest record (SIGN=0 to skip)
#   GPG_KEY=           Signing key id (default: gpg's default key)
#   OUT=dist           Where the digest record is written
#
# The digest record (registry/repository@sha256:...) is the thing to publish:
# a tag can be moved, a digest cannot.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF="${1:?usage: publish-image.sh <registry/repository> [tag]}"
PYTHON="${PYTHON:-python3}"
VERSION="$("$PYTHON" -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])' "$ROOT/pyproject.toml")"
TAG="${2:-$VERSION}"
IMAGE="$REF:$TAG"
DOCKER="${DOCKER:-docker}"
PUSH="${PUSH:-1}"
SIGN="${SIGN:-1}"
OUT="${OUT:-$ROOT/dist}"

build=("$DOCKER" buildx build
       -f "$ROOT/packaging/docker/Dockerfile"
       -t "$IMAGE"
       --build-arg "OCULI_VERSION=$VERSION")
if [ -n "${PLATFORMS:-}" ]; then
  build+=(--platform "$PLATFORMS")
fi
if [ "$PUSH" = "1" ]; then
  build+=(--push)
else
  if [ -n "${PLATFORMS:-}" ]; then
    echo "error: multi-platform builds can only be pushed (PUSH=1)" >&2
    exit 1
  fi
  build+=(--load)
fi
"${build[@]}" "$ROOT"

if [ "$PUSH" != "1" ]; then
  echo "built: $IMAGE (not pushed)"
  exit 0
fi

digest="$("$DOCKER" buildx imagetools inspect "$IMAGE" \
  --format '{{json .Manifest.Digest}}' | tr -d '"')"
case "$digest" in
  sha256:*) ;;
  *) echo "error: no digest for $IMAGE" >&2; exit 1 ;;
esac
record="$REF@$digest"
mkdir -p "$OUT"
file="$OUT/oculi-image-$TAG.digest"
printf '%s\n' "$record" > "$file"
chmod 0644 "$file"
echo "published: $record"
echo "record: $file"

if [ "$SIGN" = "1" ]; then
  gpg --batch --yes --armor --detach-sign \
    ${GPG_KEY:+--local-user "$GPG_KEY"} "$file"
  gpg --batch --verify "$file.asc" "$file"
  echo "signed: $file.asc"
fi
