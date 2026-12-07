# Content registry

Status: pack verification implemented; central registry pending.
Date: 2026-12-07.

Ocelli consumes Wyrmwood's Sigma content pack as data. The pack is never
executed by the verifier. Verification is read-only and fails closed on a
missing file, hash mismatch, unsafe path, duplicate ID, missing fixture, or a
pack digest mismatch.

## Commands

```bash
ocelli content verify --pack /path/to/pack
ocelli content verify --pack /path/to/pack --json
```

The command is hidden from the four-command public help surface. Exit code `0`
means the pack passed; exit code `1` means it is invalid.

## What is checked

- `schema_version`, `pack_id` as UUID4, semver version, and event schema 1.
- `evaluation_owner=ocelli` and a non-empty duplicate policy.
- Every `files[]` path is relative, inside the pack, present, and has a
  matching lowercase SHA-256.
- Every rule and correlation has a UUID4, unique ID, owner, file, hash, and
  fixture.
- Every rule file and correlation file is listed in `files[]`.
- `fixtures_sha256` matches the fixture file.
- Every rule has positive and negative fixtures.
- Every correlation has at least two sequence events.
- `pack_sha256` matches the canonical digest of files, fixture hash, rule IDs,
  and correlation IDs.
- Deprecation entries have an ID, date, reason, and optional replacement.
- Secret-shaped content is not inspected as executable code; the pack remains
  data.

## Current result

The Wyrmwood pack at `wyrm/packaging/sigma` verifies:

- 12 rules
- 4 correlations
- 10 files
- 0 deprecated entries
- `PACK OK`

The pack declares atomic wireless rules as Wyrmwood-owned and cross-source
correlations as Ocelli-owned. Ocelli must not re-implement the atomic rules.
Ocelli evaluates the pack, owns cross-source correlation and case workflow, and
will own the central registry state.

## Still pending

- Persist the installed pack, revision, and hash in the Ocelli database.
- Expose the registry through `/api/v1`.
- Replace CRC32 signature identity with stable rule UUID and revision.
- Run positive and negative fixtures in CI.
- Enforce deprecation and compatibility during install and upgrade.
- Add pack install, upgrade, rollback, and audit.
- Add the Ocelli-owned central registry UI.

No release claim is made here. The 0.3.0 gate remains open.
