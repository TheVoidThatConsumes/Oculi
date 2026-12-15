#!/usr/bin/env bash
# Create the offline recovery kit: the secrets that must NOT live in the
# routine backup repository.  The output is AES-256 symmetric-encrypted with
# GPG and must be copied to separate offline media.
set -euo pipefail
umask 077

HOME_DIR="${HOME:?}"
BASE="$HOME_DIR/.local/state/oculi-backup"
STATE="$HOME_DIR/.local/state/oculi-free"
CONFIG="$HOME_DIR/.config/oculi"
OUT="$BASE/recovery"
PASSPHRASE_FILE="${OCULI_RECOVERY_PASSPHRASE_FILE:-}"

if [ -z "$PASSPHRASE_FILE" ] || [ ! -s "$PASSPHRASE_FILE" ]; then
    echo "Set OCULI_RECOVERY_PASSPHRASE_FILE to a 0600 file containing a strong passphrase." >&2
    echo "Store that passphrase separately from this kit and from the backup repo." >&2
    exit 1
fi
if ! command -v gpg >/dev/null 2>&1; then
    echo "gpg is required" >&2
    exit 1
fi

mkdir -p "$OUT"
STAMP="$(date +%Y%m%dT%H%M%S)"
ARCHIVE="$OUT/oculi-recovery-$STAMP.tar.gz.gpg"

files=(
    .local/state/oculi-free
    .config/oculi
    .local/state/oculi-backup/password
)
if [ -f "$HOME_DIR/.local/state/oculi-backup/protection.json" ]; then
    files+=(.local/state/oculi-backup/protection.json)
fi
for control_file in \
    "$HOME_DIR/.local/state/oculi/control/protection.json" \
    "$HOME_DIR/.local/state/oculi/control/protection-credentials.json"; do
    if [ -f "$control_file" ]; then
        files+=("${control_file#"$HOME_DIR/"}")
    fi
done

tar -C "$HOME_DIR" \
    --exclude='.local/state/oculi-free/openbao-raft*' \
    --exclude='.config/oculi/recovery-passphrase' \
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
