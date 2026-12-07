# Ocelli control plane (v1 contract)

Ocelli remains usable headless: the API and CLI are the contract, and
gossamer-web is an optional consumer.  This document defines the first
control-plane surface used by the Web UI and the setup path.

## Security boundary

- The unprivileged Web/server process must not execute arbitrary commands.
- Privileged operations are allowlisted jobs: backup, verify, staging restore,
  setup, identity, and system actions.
- Every admin action is server-authorized (`admin` role), audited, and
  rate-limited.  Identity changes, restore, recovery-kit issue, and credential
  changes require a fresh admin session (15-minute window) or a local
  password/OTP step-up.  Destructive actions also require a typed phrase.
- Secrets are write-only: never returned by the API, rendered in the browser,
  written to logs, or placed in the routine backup repository.
- Routine backups store a sanitized config copy only: database passwords,
  OIDC client secrets, token paths, private keys, API tokens, TOTP secrets, and
  recovery codes are removed.  The separate encrypted recovery kit is stored
  offline and carries the key material.

## Capability state

`GET /api/v1/system/capabilities` (public, non-secret):

```json
{
  "capabilities": {
    "api_version": "v1",
    "storage": {"backend": "postgres", "available": true},
    "backup": {
      "local": true, "offsite": false,
      "targets": ["local", "usb", "smb", "s3"],
      "schedule": true, "restore": true
    },
    "seal": {"tpm2": true, "shamir": true, "hardware_backed": true},
    "identity": {"local": false, "local_breakglass": true,
                 "oidc": true, "saml": false},
    "ha": false,
    "web": true,
    "geoip": true,
    "offline": true
  }
}
```

States are explicit: a missing capability is `false` or
`available: false`, never silently hidden.  The UI must show local-only backup
as amber, never green.

## Setup

`GET /api/v1/system/setup` returns:

```json
{"complete": true, "steps": [{"id": "system", "state": "complete"}]}
```

`POST /api/v1/system/setup` accepts an admin bootstrap only while no users
exist:

```json
{"admin_username": "admin", "password": "at-least-12-characters"}
```

`GET/PUT/DELETE /api/v1/system/setup/draft` stores non-secret wizard intent
(hostname, timezone, network/TLS mode, retention, target kind, and bounded
stage fields).  The draft is never applied by these routes: a saved network or
TLS draft does not bind a listener, load a certificate, or change a service.
Unknown fields and secret-looking fields are rejected.

Further network/TLS/storage/backup setup steps remain separate admin actions;
they must not be simulated as complete by the UI.

## Protection

`GET /api/v1/admin/protection` (admin) returns non-secret config, status,
recovery-kit warning, and recent snapshots.

`PUT` or `POST /api/v1/admin/protection` saves non-secret
target/schedule/retention/off-site intent.  Credentials are not accepted here.
`POST /api/v1/admin/protection/credentials` accepts
`{kind, credentials, reauth}` and stores the write-only SMB password or S3
secret key with mode 0600 under the state directory.  It never returns the
secret; GET only reports `has_password` / `has_secret_key`.
`POST /api/v1/admin/protection/test` validates local/USB paths and uses restic
to contact an S3 repository.  SMB needs an OS-mounted share and returns 501
rather than pretending the target is ready.  A successful scheduled off-site
copy writes `~/.local/state/ocelli-backup/offsite-ok.json` for the exact
non-secret target signature; GET reports off-site green only when that marker
matches the current target.  Selecting an S3 target without a successful copy
leaves the deployment amber.

`POST /api/v1/admin/protection/backup` starts a typed backup job.
`POST /api/v1/admin/protection/verify` starts a repository integrity job.
`POST /api/v1/admin/protection/restore` accepts:

```json
{"snapshot": "2ee4b13b", "confirm": "RESTORE"}
```

The default restore is a **staging restore**; it never cuts over the live
database.  A separate live cutover path is maintenance-gated:

- `GET /api/v1/admin/protection/live-restore` reports the durable result and the
  maintenance flag.
- `POST .../live-restore/preflight` runs read-only checks: snapshot, dump
  checksum, PostgreSQL, disk space, idle backup, running jobs, and maintenance
  state.
- `POST .../live-restore` requires the exact phrase `LIVE-RESTORE`, a session
  created in the last five minutes (or local password/OTP step-up), and starts
  the allowlisted helper outside the Web sandbox.

The helper dumps the current database, restores into a side database, verifies
row security and grants, stops Ocelli, renames the databases, starts Ocelli,
and rolls back the rename and services on any failure.  The pre-cutover database
is retained.  The helper is also available headless as
`ocelli-restore-live <snapshot> --confirm LIVE-RESTORE`; `--preflight` and
`--drill` are read-only/non-cutover modes.  `ocelli maintenance on|off|status`
controls the durable maintenance flag.

`POST /api/v1/admin/protection/recovery-kit` issues a one-time download token
for the encrypted kit; `GET /api/v1/admin/protection/recovery-kit/{token}`
serves it once and expires it.  The passphrase is never returned by the API.

## Identity

`GET /api/v1/admin/identity/users` returns the local account list.
`PUT /api/v1/admin/identity/users` upserts a local account.  The current v1
implementation requires an administrator session; the UI sends re-auth fields
but OIDC step-up enforcement is a follow-up gate.  Local password resets use
the existing 12-character minimum and invalidate that user's sessions.

SSO recovery uses per-user offline codes. Generate one with
`ocelli user recovery-code --username <name>`, store it offline, and use the
Forgot password link on the Ocelli sign-in page. The recovery file keeps only a
SHA-256 hash. `POST /auth/recover` requires the username and matching code,
rate-limits attempts by IP and username, rejects disabled accounts, enforces
the 12-character minimum, revokes Ocelli and Keycloak sessions, and consumes
the code so it cannot be reused. Set
`auth.recovery.enabled=false` to disable the flow, or `auth.recovery.file` to
relocate the hash file.

## Jobs

`GET /api/v1/admin/jobs/{id}`:

```json
{"id": "abc", "kind": "backup", "state": "running",
 "progress": 5, "message": "running", "created": 0, "updated": 0}
```

Job states: `queued`, `running`, `succeeded`, `failed`.  Jobs are persisted in
a bounded, private JSON store under the state directory.  On startup, jobs
left `queued`/`running` by a previous process are marked failed as
`interrupted by server restart before completion`; completed history survives
restart.  The UI still degrades explicitly if a specific job id is missing.

## CLI and Web parity

Every control action must remain available to a headless deployment.  The Web
UI is one consumer; it must not be the only way to set up, back up, verify, or
restore.
