#!/usr/bin/env bash
# Create the offline recovery kit: the secrets that must NOT live in the
# routine backup repository.  The output is AES-256 symmetric-encrypted with
# GPG and must be copied to separate offline media.
set -euo pipefail
umask 077

HOME_DIR="${HOME:?}"
BASE="$HOME_DIR/.local/state/ocelli-backup"
STATE="$HOME_DIR/.local/state/ocelli-free"
CONFIG="$HOME_DIR/.config/ocelli"
OUT="$BASE/recovery"
PASSPHRASE_FILE="${OCELLI_RECOVERY_PASSPHRASE_FILE:-}"

if [ -z "$PASSPHRASE_FILE" ] || [ ! -s "$PASSPHRASE_FILE" ]; then
    echo "Set OCELLI_RECOVERY_PASSPHRASE_FILE to a 0600 file containing a strong passphrase." >&2
    echo "Store that passphrase separately from this kit and from the backup repo." >&2
    exit 1
fi
if ! command -v gpg >/dev/null 2>&1; then
    echo "gpg is required" >&2
    exit 1
fi

mkdir -p "$OUT"
STAMP="$(date +%Y%m%dT%H%M%S)"
ARCHIVE="$OUT/ocelli-recovery-$STAMP.tar.gz.gpg"

files=(
    .local/state/ocelli-free
    .config/ocelli
    .local/state/ocelli-backup/password
)
if [ -f "$HOME_DIR/.local/state/ocelli-backup/protection.json" ]; then
    files+=(.local/state/ocelli-backup/protection.json)
fi
for control_file in \
    "$HOME_DIR/.local/state/ocelli/control/protection.json" \
    "$HOME_DIR/.local/state/ocelli/control/protection-credentials.json"; do
    if [ -f "$control_file" ]; then
        files+=("${control_file#"$HOME_DIR/"}")
    fi
done

tar -C "$HOME_DIR" \
    --exclude='*/.local/state/ocelli-free/openbao-raft*' \
    --exclude='.config/ocelli/recovery-passphrase' \
    --exclude='*recovery-passphrase' \
    -czf - "${files[@]}" \
    | gpg --batch --yes --symmetric --cipher-algo AES256 \
        --passphrase-file "$PASSPHRASE_FILE" \
        --output "$ARCHIVE"

chmod 600 "$ARCHIVE"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
chmod 600 "$ARCHIVE.sha256"
echo "recovery kit: $ARCHIVE"
echo "checksum:     $ARCHIVE.sha256"
echo "Store the archive and its passphrase on separate offline media."
