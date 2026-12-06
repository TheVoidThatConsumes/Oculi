#!/usr/bin/env bash
# Install the Ocelli auditd watches on one pilot host.
#
# Default is a read-only dry-run.  Use --apply on a host you own and have
# approved for audit-policy changes.  The EXECVE watch is optional because it
# is high volume; enable it only after measuring the host's audit budget.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RULES="${OCELLI_AUDITD_RULES:-}"
if [ -z "$RULES" ]; then
    for candidate in \
        "$SCRIPT_DIR/ocelli-detection.rules" \
        "$SCRIPT_DIR/../../../ocelli/rules/auditd/ocelli-detection.rules" \
        "/usr/share/ocelli/rules/auditd/ocelli-detection.rules"; do
        if [ -f "$candidate" ]; then RULES="$candidate"; break; fi
    done
fi
DEST="/etc/audit/rules.d/ocelli-detection.rules"
APPLY=0
ENABLE_EXECVE=0
MEASURE=0

usage() {
    cat <<'TXT'
Usage: install-pilot.sh [--apply] [--enable-execve] [--measure] [--rules PATH]

  --apply          install and reload the rules (requires root)
  --enable-execve  include the opt-in execve watch (high volume)
  --measure        after applying, sample audit volume for 30 seconds
  --rules PATH     rule file to install

Without --apply the script only prints the plan and current audit state.
TXT
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --apply) APPLY=1 ;;
        --enable-execve) ENABLE_EXECVE=1 ;;
        --measure) MEASURE=1 ;;
        --rules) RULES="${2:?--rules needs a path}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

echo "rules: $RULES"
echo "dest:  $DEST"
echo "execve watch: $([ "$ENABLE_EXECVE" -eq 1 ] && echo enabled || echo disabled)"
echo "mode:  $([ "$APPLY" -eq 1 ] && echo apply || echo dry-run)"

for cmd in auditctl augenrules; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "missing required command: $cmd" >&2
        exit 1
    fi
done
[ -n "$RULES" ] || {
    echo "rule file not found; pass --rules /path/to/ocelli-detection.rules" >&2
    exit 1
}
[ -f "$RULES" ] || { echo "rule file not found: $RULES" >&2; exit 1; }

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
cp "$RULES" "$TMP"
if [ "$ENABLE_EXECVE" -eq 1 ]; then
    sed -i 's/^# -a always,exit -F arch=b64 -S execve/-a always,exit -F arch=b64 -S execve/' "$TMP"
    sed -i 's/^# -a always,exit -F arch=b32 -S execve/-a always,exit -F arch=b32 -S execve/' "$TMP"
fi

# A single missing -F dir= path makes augenrules reject the entire file.
# Skip those watches explicitly and report them; do not silently create
# distribution-owned directories such as cron spools.
FILTERED="$TMP.filtered"
: > "$FILTERED"
while IFS= read -r line; do
    if [[ "$line" =~ ^-a[[:space:]].*[[:space:]]-F[[:space:]]dir=([^[:space:]]+) ]]; then
        watch_dir="${BASH_REMATCH[1]%/}"
        if [ ! -d "$watch_dir" ]; then
            echo "skip missing watch directory: $watch_dir" >&2
            continue
        fi
    fi
    printf '%s\n' "$line" >> "$FILTERED"
done < "$TMP"
mv "$FILTERED" "$TMP"
echo "rule lines: $(grep -cE '^-(a|w) ' "$TMP" || true)"

if [ "$APPLY" -eq 0 ]; then
    echo "dry-run: no files changed. Re-run with --apply after approval."
    echo "current audit rules:"
    auditctl -l 2>/dev/null | head -20 || true
    exit 0
fi
[ "$(id -u)" -eq 0 ] || { echo "--apply requires root" >&2; exit 1; }

if command -v systemctl >/dev/null 2>&1; then
    if ! systemctl is-active --quiet auditd; then
        echo "starting auditd"
        systemctl enable --now auditd || {
            echo "could not start auditd; run: systemctl enable --now auditd" >&2
        }
    fi
fi
enabled=$(auditctl -s 2>/dev/null | awk '$1=="enabled" {print $2; exit}')
if [ "${enabled:-0}" = "0" ]; then
    echo "kernel audit is disabled (auditctl -s enabled=0)." >&2
    echo "Start auditd or boot the host with audit=1, then rerun --apply." >&2
    exit 1
fi

install -d -m 0750 /etc/audit/rules.d
if [ -f "$DEST" ]; then
    cp -a "$DEST" "$DEST.bak.$(date +%Y%m%dT%H%M%S)"
fi
install -m 0640 "$TMP" "$DEST"
if ! augenrules --load; then
    echo "augenrules failed; inspect /etc/audit/audit.rules and the backup" >&2
    exit 1
fi
loaded=$(auditctl -l 2>/dev/null | grep -cE 'persist_|cred_access|perm_mod' || true)
echo "loaded Ocelli watches: ${loaded}"
auditctl -l | grep -E 'persist_|cred_access|perm_mod' || true
if [ "${loaded:-0}" -eq 0 ]; then
    echo "no Ocelli watches loaded; auditd may still be inactive or the kernel rejected the rules" >&2
    exit 1
fi

if [ "$MEASURE" -eq 1 ]; then
    echo "sampling audit volume for 30 seconds..."
    before=$(ausearch --start recent -m all 2>/dev/null | wc -l || true)
    sleep 30
    after=$(ausearch --start recent -m all 2>/dev/null | wc -l || true)
    echo "audit records before=$before after=$after delta=$((after-before))"
    echo "Review /var/log/audit/audit.log growth and retention before enabling EXECVE."
fi

echo "rollback: mv $DEST.bak.* back to $DEST && augenrules --load"
