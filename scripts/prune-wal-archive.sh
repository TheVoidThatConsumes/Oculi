#!/usr/bin/env bash
# Prune archived PostgreSQL WAL older than the keep window.
#
# The archive lives in the ocelli-free-wal Docker volume (the name predates
# the Oculi rename and Docker cannot rename volumes). Point-in-time recovery
# from a base backup older than the keep window is not possible afterwards.
set -euo pipefail

KEEP_DAYS="${OCULI_WAL_KEEP_DAYS:-7}"
VOLUME="${OCULI_WAL_VOLUME:-ocelli-free-wal}"
IMAGE="${OCULI_WAL_IMAGE:-postgres:16}"

case "$KEEP_DAYS" in
  ''|*[!0-9]*) echo "OCULI_WAL_KEEP_DAYS must be a number" >&2; exit 2 ;;
esac

echo "pruning WAL segments older than ${KEEP_DAYS} days in volume ${VOLUME}"
docker run --rm -v "${VOLUME}:/archive" "$IMAGE" sh -c \
  "find /archive -maxdepth 1 -type f -name '000000*' -mtime +${KEEP_DAYS} -delete; du -sh /archive"
