#!/usr/bin/env bash
# Encrypted, compressed, incremental backup for the single-node Ocelli profile.
#
# The repository is local staging. Set OCELLI_BACKUP_REMOTE to an rclone
# destination (for example an S3-compatible bucket with versioning/object
# lock) to also push the repository off-box.
set -euo pipefail
umask 077

HOME_DIR="${HOME:?}"
BASE="$HOME_DIR/.local/state/ocelli-backup"
REPO="$BASE/repo"
STAGING="$BASE/staging"
PASSWORD_FILE="$BASE/password"
# systemd may inject these as encrypted credentials.  Fall back to the
# historical files for manual runs and older installations.
CREDENTIALS="${CREDENTIALS_DIRECTORY:-}"
if [ -n "$CREDENTIALS" ] && [ -s "$CREDENTIALS/ocelli-restic-password" ]; then
    PASSWORD_FILE="$CREDENTIALS/ocelli-restic-password"
fi
RESTIC="$HOME_DIR/.local/bin/restic"
STATE="$HOME_DIR/.local/state/ocelli-free"
OCELLI_STATE="$HOME_DIR/.local/state/ocelli"
LOG="$BASE/logs/backup-$(date +%F).log"

mkdir -p "$BASE/logs" "$STAGING"
exec >>"$LOG" 2>&1
echo "=== $(date -Is) backup start ==="

if [ ! -x "$RESTIC" ]; then
    echo "restic not found at $RESTIC" >&2
    exit 1
fi
if [ ! -s "$PASSWORD_FILE" ]; then
    echo "restic password file missing: $PASSWORD_FILE" >&2
    exit 1
fi

export RESTIC_REPOSITORY="$REPO"
export RESTIC_PASSWORD_FILE="$PASSWORD_FILE"

# A failed/interrupted run can leave a stale lock. This only removes locks
# whose owning process is gone.
"$RESTIC" unlock >/dev/null 2>&1 || true

rm -rf "$STAGING"
mkdir -p "$STAGING"

# The live backend is SQLite. Back it up first, with SQLite's online backup
# API, so a concurrent writer cannot produce a torn copy. This must not depend
# on PostgreSQL, Keycloak, or OpenBao being reachable.
SQLITE_DB="$HOME_DIR/.local/state/ocelli/events-recovery.db"
if [ -f "$SQLITE_DB" ]; then
    if command -v sqlite3 >/dev/null 2>&1; then
        sqlite3 "$SQLITE_DB" ".backup '$STAGING/events-recovery.db'"
        echo "sqlite backup: ok"
    else
        echo "WARNING: sqlite3 missing; live SQLite database was not backed up" >&2
    fi
else
    echo "WARNING: live SQLite database not found: $SQLITE_DB" >&2
fi

# Secondary portable dumps. These are best-effort: a stopped PostgreSQL or
# Keycloak container must not prevent the live SQLite backup from reaching
# restic. Remove any partial dump before continuing.
PGPW_FILE="$STATE/pg-password"
if [ -n "$CREDENTIALS" ] && [ -s "$CREDENTIALS/ocelli-pg-password" ]; then
    PGPW_FILE="$CREDENTIALS/ocelli-pg-password"
fi
if [ -s "$PGPW_FILE" ] && command -v docker >/dev/null 2>&1; then
    PGPW="$(cat "$PGPW_FILE")"
    if PGPASSWORD="$PGPW" docker exec -i -e PGPASSWORD ocelli-free-postgres \
            pg_dump -U postgres -Fc -Z 9 -d ocelli > "$STAGING/ocelli.dump"; then
        echo "postgres backup: ok"
    else
        rm -f "$STAGING/ocelli.dump"
        echo "WARNING: postgres dump failed; continuing with SQLite backup" >&2
    fi
    if PGPASSWORD="$PGPW" docker exec -i -e PGPASSWORD ocelli-free-postgres \
            pg_dump -U postgres -Fc -Z 9 -d keycloak > "$STAGING/keycloak.dump"; then
        echo "keycloak backup: ok"
    else
        rm -f "$STAGING/keycloak.dump"
        echo "WARNING: keycloak dump failed; continuing" >&2
    fi
    if ! PGPASSWORD="$PGPW" docker exec -i -e PGPASSWORD ocelli-free-postgres \
            pg_dumpall -U postgres --globals-only > "$STAGING/globals.sql"; then
        rm -f "$STAGING/globals.sql"
        echo "WARNING: postgres globals dump failed; continuing" >&2
    fi
else
    echo "WARNING: no PostgreSQL password or docker; skipping secondary dumps" >&2
fi

# Consistent OpenBao raft snapshot; config and recovery material are also in
# the file set below.
BAO_ROOT_FILE="$STATE/openbao-root-token"
if [ -n "$CREDENTIALS" ] && [ -s "$CREDENTIALS/ocelli-openbao-root" ]; then
    BAO_ROOT_FILE="$CREDENTIALS/ocelli-openbao-root"
fi
if [ -x "$HOME_DIR/.local/opt/openbao-hsm/bao" ] \
        && [ -s "$BAO_ROOT_FILE" ]; then
    if BAO_ADDR=https://127.0.0.1:8200 \
        BAO_CACERT="$HOME_DIR/.config/ocelli/free/tls/ca.crt" \
        BAO_TOKEN="$(cat "$BAO_ROOT_FILE")" \
        "$HOME_DIR/.local/opt/openbao-hsm/bao" \
        operator raft snapshot save "$STAGING/openbao-raft.snap"; then
        echo "openbao snapshot: ok"
    else
        echo "WARNING: openbao snapshot failed; continuing" >&2
    fi
fi

# Routine backups carry a sanitized configuration copy, never live DSNs,
# TOTP secrets, API tokens, private keys, or remote credentials.
SANITIZE="$HOME_DIR/.local/bin/ocelli-sanitize-config"
if [ ! -x "$SANITIZE" ]; then
    echo "config sanitizer not found at $SANITIZE" >&2
    exit 1
fi
"$SANITIZE" "$HOME_DIR/.config/ocelli" "$STAGING/config"

(cd "$STAGING" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS)

# Routine backups carry restore data, not the keys that unlock the platform.
# OpenBao recovery shares, TPM PINs, root tokens, admin passwords, DSNs and
# signing keys belong in the separately stored recovery kit.
paths=(
    "$HOME_DIR/.config/systemd/user"
    "$STAGING"
)
if [ -f "$OCELLI_STATE/alerts.jsonl" ]; then
    paths+=("$OCELLI_STATE/alerts.jsonl")
fi

set +e
"$RESTIC" backup \
    --compression max \
    --tag ocelli \
    --host "$(hostname)" \
    --exclude "$HOME_DIR/.config/ocelli/release-gnupg" \
    --exclude "$HOME_DIR/.config/ocelli/recovery-passphrase" \
    --exclude "$HOME_DIR/.config/ocelli/*.key" \
    --exclude "$HOME_DIR/.config/ocelli/free/tls/*.key" \
    --exclude "$STATE/openbao-raft*" \
    --exclude '*.pid' \
    --exclude '*.tmp' \
    --exclude '*.part' \
    "${paths[@]}"
rc=$?
set -e
if [ "$rc" -eq 3 ]; then
    echo "WARNING: restic completed with unreadable files (exit 3)" >&2
elif [ "$rc" -ne 0 ]; then
    exit "$rc"
fi

"$RESTIC" forget \
    --keep-daily 14 --keep-weekly 8 --keep-monthly 12 --prune

# Read back a subset of the repository once a week.
if [ "$(date +%u)" = "7" ]; then
    "$RESTIC" check --read-data-subset=10%
fi

OFFSITE_COPY="$HOME_DIR/.local/bin/ocelli-offsite-copy"
if [ -x "$OFFSITE_COPY" ]; then
    set +e
    "$OFFSITE_COPY"
    offsite_rc=$?
    set -e
    if [ "$offsite_rc" -eq 2 ]; then
        echo "WARNING: off-site target is configured but not usable; local backup is complete and the off-site indicator stays amber" >&2
    elif [ "$offsite_rc" -ne 0 ]; then
        echo "ERROR: off-site copy failed (exit $offsite_rc)" >&2
        exit "$offsite_rc"
    fi
fi

if [ -n "${OCELLI_BACKUP_REMOTE:-}" ]; then
    if command -v rclone >/dev/null 2>&1; then
        rclone sync "$REPO" "$OCELLI_BACKUP_REMOTE" --checksum
    else
        echo "WARNING: OCELLI_BACKUP_REMOTE set but rclone is missing" >&2
    fi
fi

rm -rf "$STAGING"
echo "=== $(date -Is) backup ok ==="