# Changelog

Notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/):

- **Major** for a breaking change to the HTTP API, the event contract, the
  configuration schema or the CLI surface.
- **Minor** for a new capability that stays compatible.
- **Patch** for fixes only.

A deprecated surface keeps working for at least one minor release, is listed
under *Deprecated* here, and says so in `oculi --help` or the reference. The
latest release is the supported version (`SECURITY.md`).

0.4.2 is the current release; older history is in the git log.

## [0.4.2] - 2026-12-25

### Removed

- Remove internal operations and engineering-evidence documentation from the
  published source distribution and repository history, and redact operational
  identifiers ahead of the public release.

## [0.4.1] - 2026-12-25

### Security

- Invalidate persisted (not only in-memory) sessions on role, tenant, password,
  MFA, and SCIM subject changes; re-validate a lazily-loaded persisted session
  against the current user; revoke persistent API tokens on disable.
- Scope correlation threshold/sequence/throttle state per tenant and clamp
  out-of-range event timestamps, so one tenant cannot pollute another's
  detection state or evade windows.
- Redact compound `*_dsn` keys and libpq keyword/value DSN passwords in the
  routine backup sanitizer.
- Carry the audit hash chain across SQLite→Postgres migration and fail
  verification closed on un-hashed rows.
- Neutralise spreadsheet formulas (including leading whitespace) in CSV exports.

### Performance

- Keyset pagination (`search_after`) and an optional `count` for search; serve
  event-type counts and alert totals from the daily rollup.
- Bound the legacy case-group scan to the retention window; offload backups to a
  separate connection; index persistent tokens.
- Bound ingest batch size, cap SSE subscribers, batch reject inserts, cache
  static assets, and add collector backoff and per-run scan caps.

### Fixed

- Web: escape stored report IDs and SBOM diff metadata in attribute position in
  the vendored console assets (an Oculi-side audit fix, not a re-vendor).
- Preserve keyboard focus and pause auto-refresh while the operator works;
  honour `prefers-reduced-motion`; add live regions and confirmation prompts.

## [0.4.0] - 2026-12-22

### Added

- Container publication: `packaging/publish-image.sh` pushes the image,
  records the manifest digest and GPG-signs the record; the release workflow
  publishes amd64+arm64 images to GHCR on a tag; `packaging/zot/` is a tested
  LAN registry template (see `docs/REGISTRY.md`).
- `oculi demo`: a throwaway instance with a day of sample telemetry, on its own
  ports and its own database, so a first run is not an empty console.
- `oculi upgrade`: backup, config migration (dry run first) and an optional
  restart of the user units in one step.
- `oculi status --json|--quiet`, `oculi doctor --json`, and `--strict` to treat
  warnings as a failing exit code; `oculi help --all` lists every command.
- Console: the CA is downloadable from the console and the device-enrollment
  page (`/ca.crt`); enrollment delivers the artifact for the platform and VPN
  type, with a WireGuard QR; the console is installable as a web app.
- Alerts: close reasons, a severity sort, Mine/Unassigned views, bulk preview
  with undo, keyboard flow (`j`/`k`, Enter, Esc), and the entity risk from the
  existing RiskEngine on each row.
- A `case_edit` permission separate from `alert_ack`; agents own ingest.
- Role gating in the console, mirroring the server, with disabled controls
  explaining why.
- `docs/RESEARCH-UI.md`: the source-backed UI research the console changes
  are based on.

### Changed

- Permission failures answer `403`; `401` now means no session.
- Retention prunes every tenant, not only the default one.
- Light theme is the default; the console only goes dark when chosen.
- External SSO sessions are invalidated when the account mapped to their
  subject is disabled or re-roled.
- Oculi source is now Apache-2.0; the bundled Sigma detection rules in
  `oculi/rules/sigma/` remain GPL-3.0-or-later (split licensing, see `NOTICE`).

### Fixed

- Postgres restore keeps a pre-restore dump; a failed dump no longer deletes
  the previous backup.
- An unsigned SAML Response can no longer supply `InResponseTo`,
  `Destination` or status.
- A one-time enrollment code is claimed before the artifact is fetched.
- SQLite inserts roll back on failure; alert-index availability is not cached
  off after a transient error.
- WireGuard/enroll artifact kinds, VPN table overlap on tablets, empty
  attention-queue table shell, and the `[object Object]` honeypot listener line.
