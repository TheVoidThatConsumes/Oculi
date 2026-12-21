#!/bin/sh
# First start initializes $OCULI_DATA; later starts reuse it.
# OCULI_PUBLIC_HOST (e.g. oculi.lan:7777) is the name browsers use; it must be
# declared because the server rejects unknown Host headers (DNS rebinding).
set -eu
DATA="${OCULI_DATA:-/data}"
if [ ! -f "$DATA/server.json" ]; then
  oculi init --role server --config-dir "$DATA" --out "$DATA/server.json" \
    --no-browser-trust
  python - "$DATA/server.json" <<'PY'
import json, os, sys
path = sys.argv[1]
with open(path) as fh:
    cfg = json.load(fh)
# The console stays loopback-only (the server enforces that with TLS);
# a terminator in front of it serves the LAN on the published port.
public = os.environ.get("OCULI_PUBLIC_HOST", "").strip()
web = cfg.setdefault("web", {})
if public:
    web["public_host"] = public
    web["canonical_host"] = public.split(":", 1)[0]
else:
    web["canonical_host"] = ""
with open(path, "w") as fh:
    json.dump(cfg, fh, indent=2)
PY
  echo "oculi: initialized $DATA"
fi
PORT="${OCULI_PORT:-6006}"
if [ -n "${OCULI_PUBLIC_HOST:-}" ]; then
  python /usr/local/bin/oculi-mintcert.py "$DATA" "$OCULI_PUBLIC_HOST"
  # socat implements the correct half-close/TLS shutdown semantics that a
  # hand-written proxy kept getting wrong.
  socat -d OPENSSL-LISTEN:"$PORT",reuseaddr,fork,cert="$DATA/lan.crt",key="$DATA/lan.key",verify=0 \
        OPENSSL-CONNECT:127.0.0.1:7777,cafile="$DATA/ca.crt",commonname=localhost &
  echo "oculi: https://${OCULI_PUBLIC_HOST} (TLS terminator on :$PORT)"
fi
exec oculi server --config "$DATA/server.json"
