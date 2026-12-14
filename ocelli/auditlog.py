"""Shared tamper-evidence hashing for the audit log.

Both the SQLite and PostgreSQL backends chain each row to the previous entry
hash. Keeping the function here guarantees the two backends cannot drift.
"""
from __future__ import annotations

import hashlib
import json

# Anchor for the first hashed row (or for a row whose predecessor was removed
# by the retention cap).
GENESIS = "0" * 64


def audit_hash(prev_hash: str, ts: str, actor: str, action: str,
               target: str | None, detail: str | None, tenant: str) -> str:
    body = json.dumps([ts, actor, action, target, detail, tenant],
                      separators=(",", ":"), sort_keys=True)
    return hashlib.sha256((str(prev_hash) + "\n" + body).encode()).hexdigest()
