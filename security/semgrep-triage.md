# Semgrep triage

The CI gate runs:

```bash
semgrep scan \
  --config=p/python \
  --config=p/owasp-top-ten \
  --exclude-rule=python.lang.security.audit.insecure-file-permissions.insecure-file-permissions \
  --exclude-rule=python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 \
  --metrics=off --error --quiet ocelli
```

## Excluded rules

### `insecure-file-permissions`

The rule flags `0o700` as "widely permissive" and recommends `0o644`. That is
inverted for this codebase: `0o700` is owner-only and is used deliberately for
config directories, spool/state directories, and archive output. The private
files themselves use `0o600`; public certificates use `0o644`. Tests assert
these modes in `tests/test_hardening.py`.

### `insecure-hash-algorithm-sha1`

The only SHA-1 use is `hashlib.sha1(..., usedforsecurity=False)` in
`ocelli/storage.py` to derive a short stable ID. It is not used for passwords,
signatures, or integrity. The `usedforsecurity=False` marker is intentional.

## Policy

New Semgrep findings fail the gate. Excluding an additional rule requires a
written rationale here and a test demonstrating why the finding is safe.
