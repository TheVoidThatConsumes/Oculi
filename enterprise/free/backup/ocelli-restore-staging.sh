#!/usr/bin/env bash
# Allowlisted staging restore used by the Ocelli control plane.
# The systemd-run wrapper gives the restore a user-manager unit instead of the
# read-only Web-server sandbox.
set -euo pipefail
umask 077

SNAPSHOT="${1:?snapshot id required}"
TARGET="${2:?target directory required}"
HOME_DIR="${HOME:?}"
RESTIC="$HOME_DIR/.local/bin/restic"
REPO="$HOME_DIR/.local/state/ocelli-backup/repo"
PASSWORD="$HOME_DIR/.local/state/ocelli-backup/password"

case "$SNAPSHOT" in
    *[!A-Za-z0-9_.-]*|-) echo "invalid snapshot id" >&2; exit 2 ;;
esac
mkdir -p "$TARGET"
export RESTIC_REPOSITORY="$REPO"
export RESTIC_PASSWORD_FILE="$PASSWORD"
export RESTIC_CACHE_DIR="/tmp/ocelli-restic-cache"
cmd=("$RESTIC" restore "$SNAPSHOT" --target "$TARGET"
     --no-cache --no-lock)
for path in \
    "$HOME_DIR/.local/state/ocelli-backup/staging" \
    "$HOME_DIR/.config/ocelli" \
    "$HOME_DIR/.config/systemd/user" \
    "$HOME_DIR/.local/state/ocelli/alerts.jsonl"; do
    cmd+=(--include "$path")
done
"${cmd[@]}"

# A cancelled restic restore can leave a file with the right size but wrong
# contents. Verify the backup manifest before the control plane treats the
# restored staging directory as usable.
STAGING="$TARGET$HOME_DIR/.local/state/ocelli-backup/staging"
if [ ! -f "$STAGING/SHA256SUMS" ]; then
    echo "restore checksum manifest missing: $STAGING/SHA256SUMS" >&2
    exit 1
fi
(cd "$STAGING" && sha256sum -c SHA256SUMS)
