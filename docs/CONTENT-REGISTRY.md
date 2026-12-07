# Content registry

Status: persisted registry implemented; fixture execution pending.
Date: 2026-12-07.

Ocelli consumes Wyrmwood's Sigma content pack as data. The pack is never
executed by the verifier. Verification is read-only and fails closed on a
missing file, hash mismatch, unsafe path, duplicate ID, missing fixture, or a
pack digest mismatch.

## Commands

```bash
ocelli content verify --pack /path/to/pack
ocelli content install --pack /path/to/pack --config server.json
ocelli content status --config server.json
ocelli content verify --pack /path/to/pack --json
ocelli content status --config server.json --json
```

The commands are hidden from the four-command public help surface. Exit code
`0` means the operation passed; exit code `1` means it failed.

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
- Pack content is never executed; it is treated as data.

## Persisted state

The registry is stored in the Ocelli database:

- `content_packs`: pack ID, name, version, pack SHA-256, manifest, active
  version, installer, source, install time.
- `content_rules`: rule ID, name, title, source, owner, status, revision/file
  hash, file, and fixture.
- `content_correlations`: correlation ID, name, title, type, owner, revision,
  file, and fixture.
- `content_installs`: install and activation history.

Installing the same pack version and digest twice is idempotent. Installing a
new version deactivates the previous version for that pack name but keeps its
rows and history. Reusing a version with a different digest is rejected.

## API and CLI

- `GET /api/v1/content/packs` returns the active pack, its rules and
  correlations, installed versions, and install history. It requires the
  `read` action.
- `ocelli content install` verifies the pack, persists it, and writes an audit
  record.
- `ocelli content status` reports the active pack and history.

## Current result

The live Ocelli deployment has installed `wyrmwood-sigma` `1.0.0`:

- 12 rules
- 4 correlations
- 10 files
- Pack SHA-256
  `d55e5c7ede84ab0e3fec7302d90b23aa8bc1b68116653724e8e770a2ac2fd6bc`
- One active version, one install record
- `GET /api/v1/content/packs` returns `200`

The pack declares atomic wireless rules as Wyrmwood-owned and cross-source
correlations as Ocelli-owned. Ocelli must not re-implement the atomic rules.
Ocelli evaluates the pack, owns cross-source correlation and case workflow, and
now persists the registry state.

## Still pending

- Execute positive and negative fixtures in CI.
- Replace CRC32 signature identity with stable rule UUID and revision.
- Enforce deprecation and compatibility during upgrade.
- Add pack upgrade diffs, rollback, and a signed-pack path.
- Add the Ocelli-owned central registry UI.
- Add per-tenant policy over which installed content is enabled.

No release claim is made here. The 0.3.0 gate remains open.
