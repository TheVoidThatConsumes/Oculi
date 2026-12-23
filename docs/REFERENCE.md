# Oculi reference

This is the detailed operational reference. Start with the [README](../README.md)
for the product overview and first-run path.

---

<p align="center">
  <img src="docs/assets/oculi-wordmark.svg" alt="OCULI" width="448">
</p>

Oculi is a lightweight, self-hosted SIEM that follows the Gossamer philosophy in its own right: **it collects on
the endpoint where traffic is already decrypted, stores and analyzes on a box
you own, reuse existing parts on-demand, and never phones home.**


## Why Oculi

Commercial SIEMs (Splunk, Sentinel, QRadar, Falcon, Elastic) deliver
`alert`/`dns`/`http`/`tls`/`ssh`/`flow` events by placing an **agent on the
endpoint**, so the OS already decrypts the traffic before the agent sees it.
Oculi does the same thing, without the pricing, the cloud, or the weight:

- No Wazuh, no OpenSearch, no Elastic, no Splunk, no SaaS.
- SQLite (WAL mode) or PostgreSQL retention, TLS + mTLS, session RBAC, correlation->alerts, free-text search, SSE push, and a JSON event schema (SIEM event types only — no supply-chain `finding` type).
- Essential (albeit optional) addons: Suricata, Zeek, rsyslog, Sagan, Sigma, YARA, GeoIP
- Bundled **Gossamer Web**: one dashboard skeleton with two tabs — **SIEM** (this server's `/events` + `/stream`) and **Supply Chain** (loads Gossamer-suite reports). Oculi itself is SIEM-only and does not surface supply-chain findings; the Supply Chain tab consumes reports produced by gossamer-suite tools.


## Quick start

```bash
pip install oculi
oculi up
```

`oculi up` initializes the server and agent, starts both, and prints the Web
URL. In a second terminal:

```bash
oculi backup
```

Backups go to `~/.local/state/oculi/backups` by default; store a copy off-host.

## Install

PyPI-installable, pure-Python, and cross-platform (Linux, macOS, Windows).
Certificate generation uses `cryptography`, not the `openssl` CLI, so there is
no platform-specific toolchain.

For a manual/advanced install:

```bash
oculi init --role server      # CA + certs + first admin
oculi init --role agent       # agent config + cert
oculi doctor                  # schema, config, TLS, storage
```

For reproducible, hash-locked, no-network installs (wheelhouse + digest-pinned
container archives), see [`docs/OFFLINE-INSTALL.md`](docs/OFFLINE-INSTALL.md).
For the CI security gates and fail-closed release verification, see
[`docs/CI-SECURITY.md`](docs/CI-SECURITY.md).

For a shared/multi-user host, deploy trust for every user in one root command:

```bash
sudo oculi init --role server --shared \
  --config-dir /etc/oculi --out /etc/oculi/server.json
```

Optional extras reuse suite parts on demand (nothing is a hard dependency):

```bash
pip install oculi[full]   # all detection add-ons (suricata/sigma/yara/geoip)
# Gossamer Web's Supply Chain tab loads reports produced separately by gossamer-suite.
```

## Run (single machine)

```bash
oculi server --config server.json &
oculi agent  --config agent.json &
```
*(run agent on other client machines as well if you have more than one to monitor)*


Then open the bundled dashboard: **`https://localhost:7777`** (loopback TLS;
`oculi init` imports the CA into your browser profile automatically). The
agent/API listener remains `https://127.0.0.1:6969`. The agent tails
`/var/log/suricata/eve.json` and `/var/log/syslog`, normalizes each event to
the Oculi envelope, and POSTs it over TLS to `/ingest`. The server stores it
in SQLite and serves the query API + dashboard from the same origin.


### Users and auth

`oculi init --role server` creates a first `admin` user and prints a generated
password once, so a fresh install is never unauthenticated. Browser sessions
use a host-only HttpOnly cookie; agents and integrations use persistent Bearer
tokens:

```bash
oculi user add  --username admin --role admin     # add another user
oculi user token --username agent                 # persistent token (role agent)
oculi user revoke-token --username agent --all    # revoke all persistent tokens
oculi user list
oculi user passwd --username admin
oculi user passwd --username admin --revoke-tokens  # password reset + token revoke
oculi user mfa --username admin                    # enroll TOTP, print secret + recovery codes once
oculi user mfa --username admin --new-recovery     # replace recovery codes
oculi user mfa --username admin --disable          # local recovery if the device is lost
oculi user disable --username analyst              # block login, clear sessions, revoke tokens
oculi user enable  --username analyst              # re-enable (tokens must be reissued)
```

SSO password reset and account recovery are delegated to the identity provider.

Put the agent token in `agent.json` as `"auth_token": "…"`. Token values are
shown once when issued and stored in `users.json` only as SHA-256 hashes.
Legacy plaintext tokens are migrated on the next users-file save. The
dashboard shows a sign-in panel on the first 401; `Ctrl-C`/restart invalidates
browser sessions, not persistent tokens.

TOTP MFA is optional per user. Enrollment prints the base32 secret, an
`otpauth://` URI, and ten one-time recovery codes; they are shown only once.
Login then requires the password plus a 6-digit code (or a recovery code).
Codes are accepted for one 30-second step only and cannot be replayed;
recovery codes are stored as SHA-256 hashes and removed when used. MFA applies
to interactive dashboard logins, not persistent API/agent tokens. A local
`oculi user mfa --disable` remains available if the authenticator is lost.
The TOTP secret is kept in the mode-0600 `users.json`, so protect that file
like any other credential store. Disabling a user clears that user's browser
sessions, blocks login, and revokes persistent tokens; re-enabling does not
restore revoked tokens.

### SSO / OIDC

OIDC authorization-code login is optional. It uses PKCE, state and nonce
checks, and verifies RS256/ES256 ID tokens against the provider JWKS:

```json
"auth": {
  "rbac": true,
  "users_file": "~/.config/oculi/users.json",
  "oidc": {
    "enabled": true,
    "issuer": "https://idp.example",
    "client_id": "oculi",
    "client_secret": "…",
    "redirect_uri": "https://localhost:7777/auth/oidc/callback",
    "scopes": "openid profile email",
    "default_role": "viewer",
    "admin_emails": ["soc-admin@example.com"],
    "role_claim": "role",
    "role_map": {"SecOps": "analyst", "SOC-Admin": "admin"},
    "tenant_claim": "tenant",
    "default_tenant": "default",
    "password_login": true
  }
}
```

Keep a local admin user as breakglass unless you explicitly set
`"disable_local": true`. OIDC users get in-memory sessions mapped from signed
claims; roles and tenants come only from the IdP. Discovery/JWKS are fetched
lazily, so an IdP outage does not prevent the server from starting or local
password login from working. Endpoints must be HTTPS; plain HTTP is allowed
only for loopback providers with `allow_insecure_http`.

`password_login` is opt-in and uses the OIDC Direct Access Grant: the Oculi
form collects the username/password/OTP and the server exchanges them with the
IdP, so the browser never leaves the Oculi origin. The IdP client must allow
Direct Access Grants. This is still an IdP credential check; it does not enable
local `users.json` password login when `disable_local` is true. OAuth 2.1
deprecates the password grant, so leave it off when a browser redirect or
another SSO flow is acceptable.

SAML 2.0 SP-initiated login is available with `pip install oculi[saml]`:

```json
"saml": {
  "enabled": true,
  "sp_entity_id": "urn:oculi:sp",
  "acs_url": "https://localhost:7777/auth/saml/acs",
  "sso_url": "https://idp.example/saml/sso",
  "idp_entity_id": "https://idp.example",
  "idp_cert": "~/.config/oculi/idp-signing.pem",
  "username_attribute": "uid",
  "role_attribute": "role",
  "tenant_attribute": "tenant",
  "default_role": "viewer",
  "admin_emails": ["soc-admin@example.com"]
}
```

The SP metadata is at `https://localhost:7777/auth/saml/metadata`. The ACS
verifies the XML signature against the pinned IdP certificate with `signxml`,
then checks issuer, audience, destination, recipient, `InResponseTo`, and
NotOnOrAfter conditions before creating a session. Unsigned or
signature-invalid assertions are rejected.

### Local VPN profiles

Wyrmwood issues VPN profiles through a loopback or private-LAN control API. Oculi
proxies profile metadata and one-time artifact downloads for administrators. It
does not store, print, or log the artifact, and the control token stays on the
Oculi server.

Add this to `server.json`:

```json
"wyrm": {
  "enabled": true,
  "base_url": "http://127.0.0.1:6666/api/v1",
  "token_file": "/etc/oculi/wyrm-control.token",
  "cafile": "/etc/oculi/wyrm-router-ca.pem",
  "timeout": 10
}
```

- `base_url` must resolve to loopback or a private LAN address. A public
  address is refused at startup.
- `token_file` is mode `0600`. The token is write-only configuration: it is
  never returned by the API and never written to logs. Restart Oculi after
  changing the token file.
- `cafile` is the private CA for an HTTPS edge API (for example the router
  agent). Certificate verification stays enabled; never disable it.
- For a split private-LAN deployment, bind Wyrmwood to a private address and
  firewall it to the Oculi host. No public ingress, relay, or cloud dependency
  is supported.
- The endpoint is always a stable LAN name. There is no IP fallback.
- A profile download is one time. After the first successful fetch, Wyrmwood
  removes the artifact and later requests return `410`.
- For devices, use **Show credentials**: Oculi mints a short single-use
  enrollment code (10 minutes by default, optionally bound to one client
  address) and displays it as a QR code. The device opens `/enroll` on the LAN,
  enters the code, and reads the artifact once. Only the code hash is stored
  (`enroll-codes.json`, 0600), the artifact is fetched only on redemption, and
  every view is audited.
- Rotation revokes the old profile and issues a replacement. It does not rotate
  the underlying server credential.

The Web UI exposes these actions under **Settings → Sensors → VPN profiles**.
Only administrators can issue, rotate, revoke, or download a profile.

### Tenancy

`tenancy.enabled` (off for a plain single-host install; on by default when
OIDC/SAML is configured) scopes events, queries, cases, comments,
evidence, attachments, saved searches, saved objects, reports, and SLA alerts
by the authenticated user's tenant. `oculi user add --tenant NAME` assigns a
tenant; the default is `default`. Ingest assigns the session tenant and
rejects events that try to claim another tenant. Admins are cross-tenant and
can request a specific scope with `?tenant=NAME`.

Existing tenantless events are treated as `default`; non-default case IDs
include the tenant so they cannot collide with another tenant's cases. Set
`tenancy.max_events_per_tenant` or a per-tenant `tenancy.quotas` map to reject
further ingest beyond a limit (agents spool and retry). This is logical tenant
isolation in one SQLite instance, not per-tenant encryption.

The dashboard's canonical origin is `https://localhost:7777`; other loopback
names redirect to it. The session cookie is Secure and host-only. For
shared/multi-user hosts, `--shared` deploys the CA and browser policies
system-wide; otherwise use an SSH tunnel rather than exposing the HTTP port.

### Detection and correlation

The server evaluates events at ingest and stores generated alerts like any
other event. Three rule forms are supported in JSON under
`correlation.rules_dir`:

```json
{"id": "SSH-BRUTE", "type": "threshold", "severity": "HIGH",
 "match": {"event_type": "syslog",
           "all": [{"field": "data.message", "contains": "Failed password"}]},
 "threshold": {"count": 5, "window_seconds": 300, "group_by": "data.src_ip"}}
```

```json
{"id": "SCAN-THEN-EXPLOIT", "type": "sequence", "severity": "CRITICAL",
 "sequence": [
   {"event_type": "alert", "all": [{"field": "data.alert.signature", "contains": "SCAN"}]},
   {"event_type": "alert", "all": [{"field": "data.alert.signature", "contains": "EXPLOIT"}]}
 ],
 "window_seconds": 600, "group_by": "data.src_ip"}
```

Plain `match` rules fire per event; stateful rules use each event's RFC3339
timestamp (falling back to evaluation time), and throttle after firing. Sigma
rules are loaded from `rules.sigma_dir` plus the bundled rules; the supported
condition subset includes `and`, `or`, `not`, parentheses,
`N of prefix*`/`all of them`, and stateful `timeframe` rules using
`count()`, `count_distinct(field)`, or `sum`/`avg`/`min`/`max` over a numeric
field (optionally grouped `by field`). Aggregation windows are process-local
and reset when the server restarts.

The bundled pack covers Linux persistence, credential access, execution and
defense evasion, web/network probes, SSH spraying, and multi-stage correlation.
Rule metadata carries ATT&CK tags, confidence, references, and known false
positives.  `GET /api/detections` reports rule-based ATT&CK coverage, and
`GET /api/risk` returns a time-decayed entity-risk ranking.  See
`docs/DETECTION-CONTENT.md` for the auditd watches, confidence model, and
known limits.

Replay stored events through the bundled and configured rules without writing
generated alerts:

```bash
oculi rules test --config server.json --limit 20000
oculi rules test --config server.json --limit 20000 --json
```

### Durability and operations

- **Agent spool** — batches that cannot reach the server are written to
  `spool_dir` as `0600` JSON files (bounded by `spool_max_bytes`) and replayed
  oldest-first after recovery. Spool-full is backpressure, not data loss.
- **Tail checkpoints** — file collectors persist inode/offset under
  `tail_state_dir`, so an agent restart resumes instead of dropping lines.
- **Heartbeat** — every `heartbeat_interval` seconds the agent emits
  `event_type=health`, `source=oculi-agent`, including spool/queue depth. The
  server marks sources stale using per-source thresholds.
- **Backup / restore** — `oculi backup --config server.json` writes a
  consistent online SQLite backup (`0600`). Stop the server, then
  `oculi restore --config server.json --from backup.db --yes`.
- **Export** — `oculi export --config server.json --output events.jsonl`
  streams retained events oldest-first as JSONL (`0600`).
  `--format bulk --index oculi-events` emits OpenSearch bulk NDJSON for
  reindexing; `--since`/`--until` bound the range, and an existing output
  requires `--force`. `--format parquet` requires `pip install oculi[parquet]`.
- **Cold archive** — `oculi archive --config server.json --before 2026-10-01
  --output-dir /var/lib/oculi/cold --format parquet --yes` writes a verified
  cold file first, then removes those events from hot SQLite. `--dry-run`
  previews the move.
- **Read-only replica** — `oculi replica --config server.json --peer
  https://primary:6969 --token … --once` pulls events into a local SQLite
  node and persists its timestamp checkpoint. Use `OCULI_REPLICA_TOKEN`
  instead of argv for long-running service use. This is replication, not a
  multi-writer consensus cluster; cases/comments/audit are not replicated, and
  failover/write forwarding are not implemented.
- **Retention** — `storage.retention_days` is enforced every five minutes with
  a WAL checkpoint; case attachments follow the same window.
  `storage.vacuum_interval_days` reclaims deleted pages periodically (`0`
  disables VACUUM).
- **Cases** — the grouped view at `GET /api/cases` is the triage queue:
  alerts are grouped by signature + host inside `cases.window_seconds`
  (default 86400, `0` = all retained alerts). Grouped state carries status,
  assignee, note, an ISO due date, severity, and category. First-class cases
  at `/api/v1/cases` have a stable UUID, tenant, SLA timestamps, linked alerts,
  observables, and activity. Comments and structured evidence (`link`, `hash`,
  `path`, `text`) are stored separately. Case creation, field changes,
  comments, evidence, attachments, and merges are recorded in the case
  activity stream. Overdue open cases emit a throttled `CASE-SLA` alert,
  duplicate cases can be merged without losing history, the case flyout shows
  the host/entity timeline, related cases sharing entities, and bounded
  evidence attachments, and a case can be exported as JSON. The Cases page
  now lists first-class cases with create, status, assignee, SLA, linked
  alerts, observables, and activity editing; the grouped queue stays on the
  same page for alert triage. Wyrmwood edge groups carry Ack and Create case
  actions backed by the alert search join. All mutations are admin/analyst actions and
  are audited. Attachments are capped
  at 8 MiB, stored in the configured backend so `oculi backup` includes them,
  and served only as `application/octet-stream` downloads.

### Hunting, alert triage, SBOMs

- Hunting supports free-text plus field/operator/value conditions and **saved
  hunts** (stored via `/api/objects`, type `hunt`).
- Click an alert row to **acknowledge / assign / close** it; state is stored per
  event in SQLite (`alert_state`).
- Supply-chain reports are stored server-side. Import a CycloneDX/SPDX SBOM
  directly; the Dependencies view renders its packages and can diff two stored
  reports (added, removed, upgraded/downgraded, severity changes):

```bash
oculi report import --file sbom.json --config server.json
oculi report list --config server.json
```

- Settings & health shows per-collector last-seen, persistent ingest
  accepted/rejected counters, and the last 500 rejected events with validation
  errors. Rejected batches also generate a throttled `data-quality` alert.
- Login failures are rate-limited (5 per 5 minutes per IP/username → 429 with
  `Retry-After`).

### Run as a user service (Linux, survives logout/reboot)

Install the user units from the templates shipped in the package:

```bash
oculi install --config ~/.config/oculi/server.json \
  --agent-config ~/.config/oculi/agent.json
loginctl enable-linger "$USER"        # already done on most desktops
```

It renders the units with the running interpreter and config paths, reloads
systemd and enables them (add `--start` to start them now, `--dry-run` to
preview). It refuses to replace units it did not write - the live units may
carry credentials or local policy - so `--force` is a deliberate choice.
`oculi install --uninstall` disables and removes only those units and never
touches config or data.

The example units under `systemd/user/` remain for inspection:

```bash
mkdir -p ~/.config/systemd/user
cp systemd/user/*.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now oculi-server oculi-agent
```

`journalctl --user -u oculi-server -u oculi-agent -f` follows both.

### TLS trust

The local dashboard and the agent/API listener both use TLS with Oculi's
private CA. There is no plain-HTTP dashboard.

**Normal setup requires no certificate commands.** `oculi init` (or
`oculi up`) installs the CA into the detected user NSS stores and verifies
the fingerprint. If the browser was already running, fully quit and reopen it
once; browsers do not hot-reload a trust store. That is the only normal-use
step.

- **Shared/multi-user host:** run `sudo oculi init --role server --shared ...`
  once. It installs the system CA and Firefox/Chrome policies for every user;
  they only open the URL.
- **Existing/headless install:** trust can be repaired explicitly with
  `oculi tls trust`; this is not part of a normal fresh setup.

The CA fingerprint is pinned in `tls.ca_sha256`; the server and agent refuse
to start if the CA file changes unexpectedly. Incomplete CA material is also
refused instead of silently creating a new CA.

Browser-trust prerequisites:

- **Linux:** `certutil` from `libnss3-tools` (Debian/Ubuntu), `nss-tools`
  (Fedora/RHEL), or `nss` (Arch). `--shared` installs system CA and
  Firefox/Chrome policies.
- **macOS:** per-user trust uses the login Keychain for Safari/Chrome/Edge and
  Firefox enterprise roots. `--shared` uses the System Keychain plus a Firefox
  policy. No certutil is required for the native path.
- **Windows:** per-user trust uses `certutil -user -addstore Root` for
  Chrome/Edge and Firefox enterprise roots. `--shared` uses the LocalMachine
  Root store plus a Firefox policy. The built-in `certutil` is used; no NSS
  tools are required. CI exercises both CurrentUser and LocalMachine trust,
  including rotation.
- **macOS login Keychain:** per-user trust requires a one-time interactive
  Keychain authorization, so headless CI verifies the System Keychain path
  instead.


Repair only — missing/stale trust or a headless install:

```bash
oculi tls fingerprint --config server.json
oculi tls trust --config server.json
sudo oculi tls trust --config server.json --system
```

A `SEC_ERROR_BAD_SIGNATURE` warning means the browser is checking the server
certificate against a different Oculi CA. Do not add a permanent exception:
replace the stale trust entry with the command above.

Explicit CA rotation is a deliberate, pinned operation. It backs up the old
public certificates (never the private keys), replaces the CA and all Oculi
certificates, updates the server/agent pins, and refreshes trust:

```bash
# single-user
oculi tls rotate --config server.json --agent-config agent.json --yes

# shared host: one root rotation, which also refreshes system/browser policy
sudo oculi tls rotate --config server.json --agent-config agent.json \
  --yes --system
```

Remote agents (including Wyrmwood, formerly Wyrm) must receive the new `ca.crt` and pin before
they can reconnect. Restart Oculi and fully restart browsers afterwards.

### TLS model

- **Local Web** — loopback HTTPS on `http_listen` (default
  `127.0.0.1:7777`, opened as `https://localhost:7777`). The session cookie is
  `Secure`, HttpOnly, SameSite=Lax, and host-only. Other local services
  cannot present a trusted certificate for the hostname without the Oculi CA
  key, so port isolation is enforced by TLS rather than by cookie naming.
- **Shared/multi-user hosts** — `--shared` (root) installs the CA and browser
  policies system-wide. If root trust deployment is unavailable, do not fall
  back to HTTP; use an SSH tunnel or a system install.
- **Agent/API TLS listener** — server-TLS on `listen` (default
  `127.0.0.1:6969`); serves only `/ingest`, `/health`, and `/auth/me`. It does
  **not** serve the dashboard or analyst APIs.
- **Remote dashboard** — use an SSH tunnel to the loopback HTTPS port
  (`ssh -L 7777:127.0.0.1:7777 host`); never publish the private dashboard
  listener directly.
- **Agent → `/ingest`** — server TLS; enable mTLS with `tls.client_auth: true`
  (the agent already presents its client cert when configured).
- **HSTS** — off. The dashboard is already HTTPS-only; HSTS is host-scoped and
  would affect unrelated localhost applications. It is available via
  `tls.hsts` only for a deliberately dedicated TLS-only host.
- CORS is off by default because the dashboard is served same-origin. A
  deliberate cross-origin deployment must set `server.cors` to an exact list
  of origins; wildcard CORS is refused.

Listener guardrails:

- **7777 (dashboard HTTPS)** — must bind loopback; validates `Host`,
  `Origin`, and `Sec-Fetch-Site`; uses HttpOnly + SameSite=Lax cookies;
  rejects `/ingest`; requires TLS; sets CSP/frame/referrer/no-sniff headers;
  rate-limits requests and logins. Remote access is via SSH tunnel, not a
  public bind.
- **6969 (agent HTTPS)** — TLS 1.2+; serves only `/ingest`, `/health`, and
  `/auth/me`; requires `Content-Type: application/json` for ingest; requires
  an ingest-capable bearer token; optionally requires mTLS with
  `tls.client_auth: true`; no dashboard, static assets, or analyst APIs. A
  non-loopback bind requires TLS and authentication unless
  `server.allow_insecure_remote` is explicitly set for a TLS-terminating
  proxy.
- Both listeners share the request/ingest rate limits, body cap, schema and
  per-source contract validation, audit logging, and stable-ID dedupe.


### GeoIP (optional, offline after fetch)

```bash
oculi geoip fetch   # downloads the free DB-IP country MMDB (CC BY 4.0, no key)
```

Sets `enrichment.geoip_db` (default `~/.config/oculi/GeoLite2-Country.mmdb`); the
server then annotates public `src_ip`/`dest_ip` with country at ingest. Explicit
fetch only — nothing is downloaded automatically.

### API

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/` | bundled Gossamer Web dashboard |
| `GET`  | `/health` | liveness + event counts |
| `GET`  | `/counts` | event_type histogram |
| `GET`  | `/events?event_type=&source=&host=&since=&until=&q=&limit=` | query events (free-text `q`, time range) |
| `GET`  | `/stream` | Server-Sent Events push |
| `POST` | `/ingest` | accept one event or a JSON array (runs correlation -> generated alerts) |
| `POST` | `/auth/login` · `/auth/logout` | session token; accepts `otp` when MFA is enabled |
| `GET` | `/api/auth` | public login-method discovery (local/OIDC) |
| `GET` | `/auth/oidc/start` · `/auth/oidc/callback` | OIDC PKCE login flow |
| `GET` | `/auth/saml/metadata` | SAML SP metadata |
| `GET/POST` | `/auth/saml/start` · `/auth/saml/acs` | SAML SP-initiated login |
| `GET` | `/api/cases/<id>` | case state, comments, evidence |
| `POST` | `/api/cases/<id>/comments` | append an investigation comment |
| `POST` | `/api/cases/<id>/evidence` | append structured evidence |
| `POST` | `/api/cases/<id>/merge` | move history into a target case and close source |
| `GET/POST` | `/api/cases/<id>/attachments` | list or upload bounded evidence files |
| `GET` | `/api/cases/<id>/attachments/<aid>` | download an attachment as octet-stream |
| `GET` | `/api/cases/<id>/timeline` | recent host/entity events for the case |
| `GET` | `/api/cases/<id>/related` | other cases sharing entities (IPs/users/hosts) |
| `GET` | `/api/cases/<id>/export` | JSON export of case + comments + evidence + attachment metadata |
| `GET/POST/DELETE` | `/api/searches` | saved searches |
| `GET` | `/api/status` | counts, source health/staleness, ingest quality |
| `GET` | `/api/v1/content/packs` | active content pack, rules, correlations, and install history |
| `GET/POST` | `/api/v1/cases` | list or create first-class cases |
| `GET/POST` | `/api/v1/cases/<uuid>` | read or update a case |
| `POST` | `/api/v1/cases/<uuid>/observables` | add a case observable |
| `POST` | `/api/v1/system/setup/draft/apply` | merge the saved setup draft into the server config (admin); validates first and keeps a 0600 backup |
| `POST` | `/api/v1/alerts/ack` | batch open/ack/close up to 500 tenant-scoped alert ids |
| `POST` | `/api/v1/wyrm/vpn/verify` | ask Wyrmwood for live VPN verification |
| `GET/POST` | `/api/wyrm/profiles` | list or issue local VPN profile metadata |
| `POST` | `/api/wyrm/profiles/<id>/rotate` | revoke and reissue a local VPN profile |
| `DELETE` | `/api/wyrm/profiles/<id>` | revoke a local VPN profile |
| `GET` | `/api/wyrm/profiles/<id>/artifact` | one-time profile artifact download; admin only |
| `POST` | `/api/wyrm/profiles/<id>/enroll` | mint a one-time device enrollment code (QR); admin only |
| `GET` | `/enroll` | device-side enrollment page (no session) |
| `POST` | `/enroll/claim` | redeem a code for the artifact once; audited |
| `GET` | `/api/cases?window_seconds=` | grouped alert cases (bounded window) |
| `POST` | `/api/cases/<id>` | case status/assignee/note (audited) |
| `GET` | `/api/audit?limit=` | audit trail (admin only) |


## Web viewer

The **Gossamer Web** dashboard belongs to the gossamer-suite; Oculi *consumes*
it and ships a synced release snapshot under `oculi/web` so a normal
`pip install oculi` always has a working UI. Oculi resolves the Web directory
in this order:

1. `web.dir` in the server config
2. `OCULI_WEB_DIR` environment variable
3. the installed **`gossamer-web`** package (`gossamer_web.WEB_DIR`)
4. a legacy installed `gossamer` package's sibling `web/`
5. a `gossamer-suite/packages/gossamer-web` source checkout (development)
6. the vendored `oculi/web` fallback

The vendored copy is an Oculi-track fork, not a blind mirror: it has diverged
from the shared assets and has missed escaping fixes, so audit changes here and
apply them with Oculi-side tests before updating from upstream. To override it with a live suite
checkout, install the local assets package
(`pip install -e gossamer-suite/packages/gossamer-web`) or set `web.dir`.
Do **not** install the unrelated PyPI `gossamer-web` project; it is a different
package with a similar name. Oculi uses Web to visualize its SIEM findings
(its own tab), separate from the suite's Supply Chain aggregation.

## Architecture

```
wlan0 → Suricata → eve.json ─┐
rsyslog/journald/auditd/nft ─┼─→ oculi agent ──(TLS)──▶ oculi server ──▶ SQLite
                              └─▶ Gossamer Web (SIEM tab) / API
```

- **agent** = collectors (sensors + logs), normalization, shipping.
- **server** = retention (SQLite), validation, query API, and the Web viewer
  (Gossamer Web) — analysis/enrichment/response addons live here.

### Collectors (agent)

All optional, all degrade gracefully (a missing tool/file/dependency yields no
events, not a crash):

| Kind | Collector | What it ingests |
|---|---|---|
| continuous | Suricata | `eve.json` (alert/dns/http/tls/ssh/flow) |
| continuous | rsyslog | syslog text |
| continuous | Zeek | `conn/dns/http/ssl/ssh` logs → flow/dns/http/tls/ssh |
| continuous | journald | systemd journal (Linux only) |
| continuous | auditd | audit log (Linux only) |
| continuous | nft | nftables drop lines from syslog (Linux only) |
| periodic | FIM | file-integrity (hash diff against a path-scoped baseline) |
| periodic | SCA | security config assessment (file existence/mode) |
| periodic | inventory | OS + host + Python identity |
| periodic | malware | YARA scan over watched paths |

Continuous log collectors accept optional noise filters in `agent.json`:
`rsyslog_include` / `journald_include` and `rsyslog_exclude` / `journald_exclude`
(case-insensitive regex over the line, `MESSAGE`, unit or comm) plus
`journald_max_priority` (0 emerg … 7 debug). Without them, every syslog/journal
line is shipped. A bad unit that logs bare strings can be excluded by unit name.

The common-field mapping for every collector, including Wyrmwood producers, is in
[`docs/NORMALIZATION.md`](docs/NORMALIZATION.md). WiFi IDS capture paths and
the WPA2/WPA3 coverage limits are covered in
[`docs/WIFI-IDS.md`](docs/WIFI-IDS.md).


## Addons (most optional, all offline when pre-staged)

| Addon | Role | Sits on |
|---|---|---|
| Suricata | sensor/IDS + eve | agent (plaintext NIC) |
| Zeek | network logs | agent |
| rsyslog / auditd / journald / nft | system + firewall events | agent |
| FIM / SCA / inventory / malware (YARA) | host security | agent |
| Sigma | detection rules | server |
| GeoIP | enrichment | server |
| gossamer-suite / gossamer-threat-feed | supply-chain intel | server |
| Gossamer Web | bundled Web dashboard (SIEM tab) | server |

SQLite is the default for a single host, edge sensor, or small deployment.
PostgreSQL is available as an optional backend for larger deployments; object
storage is used for off-host backups, not as a query backend. OpenSearch and
multi-writer clustering are **not implemented**; SOAR is a separate product,
not an Oculi module.

## License

Apache-2.0 for Oculi itself. The bundled Sigma detection rules under
`oculi/rules/sigma/` remain GPL-3.0-or-later; see `NOTICE` and
`oculi/rules/sigma/README.md`.
