# Threat model: Oculi
<!-- threat-model-format: 1 -->

## System
Oculi is a self-hosted, offline-first SIEM: a Python server (port 6969 agent/API, 7777 Web UI HTTPS, 8443 enrollment) plus an agent that collects endpoint/network telemetry and ships events over TLS/mTLS. Storage is SQLite (edge) or PostgreSQL (team). Ships as a pip package, container, and systemd units. Tests, docs, packaging, and scripts do not ship.

## Principals
- P1 anonymous remote: network attacker with no credentials. Controls: HTTP requests to the Web UI, API, enrollment, and (if published) agent ingest endpoints. Trusted for: nothing.
- P2 authenticated agent: holds an agent API token. Controls: event payloads shipped to ingest. Trusted for: ingest only, scoped to its tenant.
- P3 viewer/analyst/admin user: browser session or API token. Controls: queries, case edits, saved searches, admin actions. Trusted for: role-scoped actions within one tenant.
- P4 identity provider / SCIM client: external IdP or provisioning client. Controls: OIDC/SAML assertions, SCIM payloads. Trusted for: authentication and lifecycle of mapped users.
- P5 operator: host/OS administrator with file-system access. Controls: config, users.json, key files, backups. Trusted for: full (out of software trust boundary).

## Assets
- A1 tenant event data: security telemetry, potentially sensitive.
- A2 credentials and keys: user passwords/hashes, session tokens, API tokens, envelope KEK/DEKs, Vault tokens.
- A3 tenant isolation: cross-tenant read/write must not occur.
- A4 audit integrity: authentication, identity, case, and admin actions.
- A5 availability: ingest and query service.

## Wanted
- W1 (assumed) Cross-tenant read or write of events, cases, or saved searches through any API. Where: S1, S2.
- W2 (assumed) Authentication or authorization bypass to admin or another tenant. Where: S3, S1.
- W3 (assumed) Injecting events or metadata that bypass validation or corrupt correlation/dedupe. Where: S2, S8.
- W4 (assumed) Disclosure or misuse of envelope encryption keys or wrapped DEKs. Where: S4.
- W5 (assumed) SCIM/OIDC/SAML subject confusion or deprovisioning bypass. Where: S3.
- W6 (assumed) Path traversal or unsafe file handling in backup/restore/content install. Where: S6, S7.
- W7 (assumed) Enrollment or device-trust bypass. Where: S5.

## Not wanted
- (none stated; operators handle host-level and IdP-level risks per SECURITY.md)

## Validation
- V1 A finding names the request, the principal that sends it, and the handler path to the operation.
- V2 Cross-tenant or auth-bypass findings show the two principals and the data that crosses.
- V3 Cryptographic findings show the input bytes and the check that they pass.
- V4 DoS counts only if one unauthenticated request causes it.
- V5 Run `pytest` in repo root to check regressions (existing tests, not new).

## Surfaces
### S1 Web API and control plane
- paths: `oculi/server.py`, `oculi/control.py`, `oculi/auditlog.py`
- reached by: P1, P2, P3, P4
- input: HTTP method, path, query, headers, JSON body, cookies
- invariants:
  - I1 Every /api/v1 handler enforces auth via self.auth.authorized or session check before acting. Enforced: `oculi/server.py` `_control_*`.
  - I2 Host header is validated by _host_ok before serving. Enforced: `oculi/server.py` `_host_ok`.
  - I3 Rate limiting is applied per path. Enforced: `oculi/server.py` `_rate_ok`.
- sinks: database reads/writes, file reads, subprocess, audit log

### S2 Agent ingest and event contract
- paths: `oculi/agent.py`, `oculi/collectors.py`, `oculi/contracts.py`, `oculi/schema.py`, `oculi/envelope.py`
- reached by: P2, P1 (if ingest published)
- input: event JSON, agent token, tenant
- invariants:
  - I4 Envelope validation runs before storage. Enforced: `oculi/schema.py` validate_event, `oculi/contracts.py`.
  - I5 Tenant is derived from authenticated session, not client payload. Enforced: `oculi/server.py` ingest handler.
  - I6 Payload encryption uses tenant-bound AAD. Enforced: `oculi/envelope.py` _aad.
- sinks: database writes, correlation, detection

### S3 Identity and access
- paths: `oculi/auth.py`, `oculi/oidc.py`, `oculi/saml.py`, `oculi/scim.py`, `oculi/mfa.py`, `oculi/keycloak_admin.py`
- reached by: P3, P4
- input: credentials, tokens, assertions, SCIM JSON
- invariants:
  - I7 Passwords hashed with PBKDF2 and compared with hmac.compare_digest. Enforced: `oculi/auth.py` hash_password, verify_password.
  - I8 Sessions invalidated on credential/role/tenant change. Enforced: `oculi/auth.py` reload_if_changed, _clear_sessions.
  - I9 OIDC/SAML state validated before callback. Enforced: `oculi/oidc.py`, `oculi/saml.py`.
  - I10 SCIM external_id maps by subject, not username. Enforced: `oculi/auth.py` external_login.
- sinks: session creation, user store writes, IdP calls

### S4 Storage and encryption at rest
- paths: `oculi/storage.py`, `oculi/pgstorage.py`, `oculi/envelope.py`, `oculi/protectionsecrets.py`, `oculi/pgmigrate.py`
- reached by: P5, P3 (via API)
- input: tenant id, key id, ciphertext, SQL params
- invariants:
  - I11 Secret files are 0600 regular files, not symlinks. Enforced: `oculi/envelope.py` _check_secret_file.
  - I12 SQL uses parameterized queries. Enforced: storage modules.
  - I13 Wrapped DEKs bound to tenant via AAD/context. Enforced: `oculi/envelope.py`.
- sinks: filesystem, database, Vault HTTP

### S5 Device enrollment
- paths: `oculi/enroll.py`, `oculi/devicelabels.py`
- reached by: P1, P2
- input: enrollment tokens, device metadata
- invariants:
  - I14 Enrollment requires a valid one-time token. Enforced: `oculi/enroll.py`.
- sinks: device registry writes, certificate issuance

### S6 Backup, restore, and recovery
- paths: `oculi/maintenance.py`, `oculi/recoverykit.py`, `oculi/replica.py`, `oculi/init.py`
- reached by: P5, P3 (admin)
- input: backup paths, restore targets, recovery kit
- invariants:
  - I15 Restore validates archive integrity and paths. Enforced: `oculi/maintenance.py`.
- sinks: filesystem writes, database restore, key recovery

### S7 Content packs
- paths: `oculi/content.py`, `oculi/sigma.py`, `oculi/mitre.py`, `oculi/suppressions.py`
- reached by: P3 (admin)
- input: pack files, Sigma YAML
- invariants:
  - I16 Pack verification before install. Enforced: `oculi/content.py`.
- sinks: rule loading, filesystem

### S8 Configuration and setup
- paths: `oculi/config.py`, `oculi/setupdraft.py`, `oculi/install.py`, `oculi/cli.py`
- reached by: P5
- input: config JSON, env vars, CLI args
- invariants:
  - I17 Config secrets read from env/files with permission checks. Enforced: `oculi/config.py`.
- sinks: filesystem, subprocess, systemd units

### S9 Wyrmwood VPN profile issuance
- paths: `oculi/wyrm_control.py`
- reached by: P3 (admin)
- input: profile requests, one-time artifacts
- invariants:
  - I18 One-time, same-LAN delivery of artifacts. Enforced: `oculi/wyrm_control.py`.
- sinks: key generation, file delivery

## Global invariants
- G1 Auth is fail-closed: a malformed users file does not disable RBAC. Enforced: `oculi/auth.py` reload_users.
- G2 No automatic outbound network calls in normal operation. Enforced: (assumed) no HTTP clients in hot path except Vault/IdP/GeoIP.
- G3 Payloads encrypted at rest with tenant-bound keys. Enforced: `oculi/envelope.py`.
