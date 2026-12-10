<p align="center">
  <img src="docs/assets/ocelli-wordmark.png" alt="OCELLI" width="448">
</p>

<h3 align="center">Local-first security operations, without a mandatory cloud.</h3>

<p align="center">
Ocelli collects telemetry at the endpoint, stores it on infrastructure you control,
and gives a security team one place to detect, investigate, and close incidents.
</p>

## Why Ocelli

- **Collect where the data is.** Agents read endpoint and network telemetry where
  traffic is already decrypted. Suricata, Zeek, rsyslog, journald, auditd, nft,
  file integrity, inventory, and YARA are supported.
- **Keep the data.** SQLite for an edge node, PostgreSQL for a team deployment.
  No mandatory SaaS account, external query service, or cloud dependency.
- **Investigate in one surface.** Alerts, cases, event search, network flows,
  entity history, MITRE coverage, and saved hunts share one data model.
- **Stay offline when required.** Air-gapped installation, local certificate
  authority, offline GeoIP, and no automatic outbound calls.

Ocelli is a single-node SIEM today. It is designed for edge sensors and security
teams that want control of their telemetry. Distributed ingestion and storage
are a planned architecture, not a claim in this release.

## Quick start

Requires Python 3.12 or newer.

```bash
pip install ocelli
ocelli up
```

`ocelli up` initializes the server and agent, starts both, and prints the Web
URL and the first administrator password once. Open the URL, sign in, and
complete the Setup checklist in the UI.

Daily operations use four commands:

```bash
ocelli status
ocelli backup
ocelli restore --from <backup> --yes
ocelli up
```

Advanced installation, TLS, PostgreSQL, identity, and migration commands are in
the [reference](docs/REFERENCE.md). They are not part of the normal first-run
path.

## What you get

| Area | Capability |
|---|---|
| Collect | Suricata, Zeek, rsyslog, journald, auditd, nftables, file integrity, security configuration, inventory, YARA |
| Detect | Sigma rules, threshold and sequence correlation, MITRE ATT&CK mapping, entity risk |
| Investigate | Alerts, cases, event search, saved hunts, host and entity timelines, observed network flows |
| Operate | Retention, backups, restore, source health, rejection visibility, audit log |
| Connect | Local Wyrmwood VPN profile issuance with one-time, same-LAN artifact delivery |
| Extend | OIDC, SAML, SCIM, JSON event contract, JSONL, OpenSearch bulk, and Parquet export |

## Architecture

```text
endpoints and sensors
        |
        |  Suricata, Zeek, syslog, journald, auditd, nft, FIM, YARA
        v
   Ocelli agent  -------- TLS / mTLS -------->  Ocelli server
                                                   |
                                                   +-- SQLite or PostgreSQL
                                                   +-- detection and correlation
                                                   +-- query API and Web UI
```

The agent normalizes events and spools them durably when the server is
unavailable. The server validates the event contract, evaluates detections,
stores events and cases, and serves the API and Web UI.

## Deployment profiles

### Edge or single node

- SQLite storage
- Systemd user units
- Local CA and browser trust handled by `ocelli up`
- Suitable for one host, a lab, or a small site

### Team deployment

- PostgreSQL storage with monthly partitions
- OIDC or SAML single sign-on
- SCIM user lifecycle
- Role and tenant mapping from the identity provider
- Backups, retention, and audit review

See [PostgreSQL](docs/POSTGRES.md) and [Control plane](docs/CONTROL-PLANE.md).

### Air-gapped

- Hash-locked wheelhouse and container archives
- Offline GeoIP database
- No automatic updates or outbound fetches

See [Offline install](docs/OFFLINE-INSTALL.md).

## Security model

- TLS is the default for the Web UI and agent ingestion. There is no plain-HTTP
  dashboard.
- Agents can use mutual TLS. Ingest requires authentication and a valid event
  contract.
- Event payloads are encrypted at rest. The clear metadata allowlist is used for
  indexing and search.
- Roles and tenant scope are enforced at the API and data layer. PostgreSQL uses
  row-level security.
- Audit records cover authentication, identity changes, case changes, and
  administrative actions.

### Identity

Ocelli is a service provider. OIDC and SAML are the normal human authentication
paths, and SCIM is the normal user lifecycle path. MFA, password policy, and
password reset belong to the identity provider. Local accounts exist for
bootstrap and emergency access only.

Ocelli does not implement per-user password recovery codes. An air-gapped
deployment should use a dedicated emergency administrator account with a
hardware-backed credential, offline custody, monitoring on every use, and a
tested recovery runbook.

## Documentation

| Document | Purpose |
|---|---|
| [Reference](docs/REFERENCE.md) | Detailed configuration, API, collectors, and operations |
| [Control plane](docs/CONTROL-PLANE.md) | Setup, identity, protection, jobs, and recovery kit |
| [PostgreSQL](docs/POSTGRES.md) | Production storage, indexes, retention, and restore |
| [Offline install](docs/OFFLINE-INSTALL.md) | Air-gapped packages and container archives |
| [Encryption](docs/ENCRYPTION.md) | Payload encryption and key management |
| [Key separation](docs/KEY-SEPARATION.md) | Key inventory, ownership, and recovery blast radius |
| [TPM incident](docs/INCIDENT-2026-12-09-TPM.md) | Seal-loss outage, SQLite cutover, and over-engineering finding |
| [Hardening evidence](docs/HARDENING-EVIDENCE.md) | Restore, replay/retention, credential, and identity drill results |
| [Ingest contract](docs/INGEST-CONTRACT.md) | Event schema and validation |
| [Normalization](docs/NORMALIZATION.md) | Collector field mappings |
| [Cases](docs/CASES.md) | First-class case object, alerts, observables, and SLA |
| [Detection content](docs/DETECTION-CONTENT.md) | Sigma, correlation, and ATT&CK coverage |
| [Content registry](docs/CONTENT-REGISTRY.md) | Pack verification, ownership, and fixtures |
| [Product research](docs/PRODUCT-RESEARCH.md) | Competitive and source-code research |
| [Product comparison](docs/PRODUCT-COMPARISON.md) | 36-product source-level comparison |
| [Wyrmwood recommendations](docs/WYRMWOOD-RECOMMENDATIONS.md) | Boundary contract and delivery recommendations |
| [Fleet evidence](docs/FLEET-EVIDENCE.md) | Fleet gate contract and verifier |
| [Lifecycle evidence](docs/LIFECYCLE-EVIDENCE.md) | Compatibility, SBOM, CVE, and mDNS status |
| [Deployment matrix](docs/DEPLOYMENT-MATRIX.md) | Modes, failure behavior, and drill status |
| [UI audit](docs/UI-AUDIT.md) | Route, state, mobile, and profile delivery checks |
| [Wyrmwood boundary](docs/WYRM-BOUNDARY.md) | Ownership, deployment modes, and 0.3.0 release gate |

## Project status

Version 0.1. Current focus:

- first-run experience and identity-provider integration
- incident workflow and content lifecycle
- tested upgrades, rollback, and scale benchmarks

## License

GPL-3.0-or-later.
