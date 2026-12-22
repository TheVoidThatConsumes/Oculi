# Content registry

Status: persisted registry, fixture execution, runtime pack evaluation,
optional signed-pack verification, and a read-only registry UI implemented.
Date: 2026-12-10.

Oculi consumes Wyrmwood's Sigma content pack as data. The pack is never
executed by the verifier. Verification is read-only and fails closed on a
missing file, hash mismatch, unsafe path, duplicate ID, missing fixture, or a
pack digest mismatch.

## Commands

```bash
oculi content verify --pack /path/to/pack
oculi content install --pack /path/to/pack --config server.json
oculi content status --config server.json
oculi content verify --pack /path/to/pack --json
oculi content verify --pack /path/to/pack --public-key pack.pub.pem
oculi content status --config server.json --json
oculi content rollback --name wyrmwood-sigma --version 1.0.0 \
  --config server.json
```

The commands are hidden from the four-command public help surface. Exit code
`0` means the operation passed; exit code `1` means it failed.

## What is checked

- `schema_version`, `pack_id` as UUID4, semver version, and event schema 1.
- `evaluation_owner=oculi` and a non-empty duplicate policy.
- Every `files[]` path is relative, inside the pack, present, and has a
  matching lowercase SHA-256.
- Every rule and correlation has a UUID4, unique ID, owner, file, hash, and
  fixture.
- Every rule file and correlation file is listed in `files[]`.
- `fixtures_sha256` matches the fixture file.
- Every rule has positive and negative fixtures.
- Every positive rule fixture matches and every negative fixture does not.
- Fixtures are evaluated with the same Sigma evaluator used at ingest.
- Every correlation has at least two sequence events.
- `pack_sha256` matches the canonical digest of files, fixture hash, rule IDs,
  and correlation IDs.
- Deprecation entries have a unique ID, date, reason, and optional replacement.
- A rule with `status: deprecated` must have a deprecation ledger entry.
- If `--public-key` is supplied, `pack.json.sig` must be a valid Ed25519
  signature over the canonical manifest.
- Pack content is never executed as code; rule fixtures are evaluated through
  the normal Sigma matcher, and the pack is otherwise treated as data.

## Signed packs

A pack may ship `pack.json.sig`:

```json
{"algorithm": "ed25519", "signature": "<base64 signature>"}
```

The signature covers the canonical JSON of the full manifest. Verification is
opt-in: `content verify` and `content install` accept `--public-key PEM`.
Without a key, a present signature is reported as unverified rather than
silently trusted. Unsigned packs remain installable for local development; a
deployment that requires signatures should always pass the trusted key.

To produce and verify the signature:

```bash
scripts/sign-content-pack.py path/to/pack \
  --key /path/to/ed25519-private.pem
oculi content verify path/to/pack --public-key docs/content-public.pem
```

The private key stays on the LUKS signing drive like the GPG release key; the
public key is published at `docs/content-public.pem`. Rotate with an overlap
window: ship the new public key in the release notes before signing any pack
with it.

## Persisted state

The registry is stored in the Oculi database:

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

## Runtime evaluation

At startup, Oculi loads the active registry pack's rule files from its local
`source` path in addition to bundled and configured Sigma rules. `oculi rules
test` includes the same pack rules. Rules loaded from a pack carry their
manifest revision; generated alerts use the stable rule ID as `signature_id`
and the revision as `signature_rev` (also exposed as
`data.alert.metadata.sigma_revision`). Rules loaded outside a pack get a
canonical rule-definition hash. A pack source that is missing or unsafe fails
closed by loading no pack rules.

## Upgrade, rollback, and deprecation

Installing a newer version returns an upgrade diff: added, removed, and
changed rule IDs and correlation IDs. The diff is written to the audit record.

- A normal `content install` refuses to downgrade below the active version.
  Use `content rollback` to activate an already installed older version.
- Removing a rule or correlation from the next version is rejected unless the
  removed ID appears in the new manifest's `deprecated` ledger.
- A rule marked `status: deprecated` must have a ledger entry. Its fixture
  still runs, but runtime evaluation skips it so it cannot silently keep
  firing.
- Rollback and activation are recorded as `rollback` or `activate` actions in
  the install history.

## API and CLI

- `GET /api/v1/content/packs` returns the active pack, its rules and
  correlations, installed versions, and install history. It requires the
  `read` action.
- Settings > Data renders that registry read-only. Install, upgrade, and
  rollback remain explicit CLI actions.
- `oculi content install` verifies the pack, persists it, and writes an audit
  record.
- `oculi content status` reports the active pack and history.

## Current result

The live Oculi deployment has installed `wyrmwood-sigma` `1.0.1`:

- 12 rules
- 4 correlations
- 10 files
- Pack SHA-256
  `614e64ff1771b4b897341180319624bc34ea86675d5a7cd7f17e459414aef135`
- Two installed versions; `1.0.1` active and `1.0.0` retained inactive
- 12 positive/negative rule fixtures and 4 correlation fixtures execute and
  pass (`content verify`)
- `GET /api/v1/content/packs` returns `200`

The pack declares atomic wireless rules as Wyrmwood-owned and cross-source
correlations as Oculi-owned. Oculi must not re-implement the atomic rules.
Oculi evaluates the pack, owns cross-source correlation and case workflow, and
now persists the registry state.

## Still pending

- Wire the pack's Sigma correlation declarations into runtime evaluation.
  Fixture execution is implemented and the Wyrmwood `1.0.1` fixtures pass;
  runtime correlation still uses the bundled correlator.
- Enforce a full support matrix beyond the optional Oculi semver range.
- Finalize pack signing-key distribution/rotation policy; signing and
  verification are implemented (`scripts/sign-content-pack.py`), key delivery
  is operational.
- Add per-tenant policy over which installed content is enabled. This needs
  per-tenant rule evaluation, not a registry-only toggle; defer until that
  engine change is designed.

No release claim is made here. The 0.3.0 gate remains open.
