<p align="center">
  <img src="docs/assets/oculi-wordmark.png" alt="OCULI">
</p>

<h3 align="center">Local-first security operations, without a mandatory cloud.</h3>

<p align="center">
Oculi collects telemetry at the endpoint, stores it on infrastructure you control,
and gives a security team one place to detect, investigate, and close incidents.
</p>

## Why Oculi

- **Collect where the data is.** Agents read endpoint and network telemetry where
  traffic is already decrypted. Suricata, Zeek, rsyslog, journald, auditd, nft,
  file integrity, inventory, and YARA are supported.
- **Keep the data.** SQLite for an edge node, PostgreSQL for a team deployment.
  No mandatory SaaS account, external query service, or cloud dependency.
- **Investigate in one surface.** Alerts, cases, event search, network flows,
  entity history, MITRE coverage, and saved hunts share one data model.
- **Stay offline when required.** Air-gapped installation, local certificate
  authority, offline GeoIP, and no automatic outbound calls.

Oculi is a single-node SIEM today. It is designed for edge sensors and security
teams that want control of their telemetry. Distributed ingestion and storage
are a planned architecture, not a claim in this release.

## Quick start

Requires Python 3.12 or newer.

```bash
pip install oculi
oculi up
```

`oculi up` initializes the server and agent, starts both, and prints the Web
URL and the first administrator password once. Open the URL, sign in, and
complete the Setup checklist in the UI.

Daily operations use four commands:

```bash
oculi status
oculi backup
oculi restore --from <backup> --yes
oculi up
```

Advanced installation, TLS, PostgreSQL, identity, and migration commands are in
the [reference](docs/REFERENCE.md). They are not part of the normal first-run
path.

### Requirements and defaults

- Server: Linux with systemd user units; Python 3.12 or newer.
- Storage: SQLite by default; PostgreSQL for a team deployment.
- Ports: agent/API `6969`, Web UI `7777` (loopback HTTPS), device enrollment
  `8443` when enabled.
- Disk grows with retained events - budget about 2 kB per stored event
  (1M events ~ 2 GB), so steady-state size is roughly daily volume times
  retention. Set retention to match your disk.

### Upgrading

```bash
oculi backup                       # keep the file off-host
# install the new version
oculi config migrate --dry-run
oculi config migrate               # backs up first; --rollback undoes it
systemctl --user restart oculi-server oculi-agent
```

Content packs upgrade and roll back separately (`oculi content install`,
`oculi content rollback`).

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
   Oculi agent  -------- TLS / mTLS -------->  Oculi server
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
- Local CA and browser trust handled by `oculi up`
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

### Container (single node)

```bash
docker build -f packaging/docker/Dockerfile -t oculi .
docker run -d --name oculi -p 6006:6006 \
  -e OCULI_PUBLIC_HOST=your-host.lan:6006 \
  -v oculi-data:/data oculi
```

The console is served on port 6006 with a certificate from the deployment CA
(download it at `/ca.crt`). `OCULI_PUBLIC_HOST` is the name or address browsers
use - the server rejects unknown Host headers. The agent API (6969) is not
published by default; publish it only when remote sensors must ship events.
State lives on the `/data` volume, so back it up like any other.

Published images are pulled by digest; see
[Registry publication](docs/REGISTRY.md) for the GHCR mirror, a LAN zot
registry and the offline archive.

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

Oculi is a service provider. OIDC and SAML are the normal human authentication
paths, and SCIM is the normal user lifecycle path. MFA, password policy, and
password reset belong to the identity provider. Local accounts exist for
bootstrap and emergency access only.

Oculi does not implement per-user password recovery codes. An air-gapped
deployment should use a dedicated emergency administrator account with a
hardware-backed credential, offline custody, monitoring on every use, and a
tested recovery runbook.

## Documentation

Operator documentation - what you run:

| Document | Purpose |
|---|---|
| [Reference](docs/REFERENCE.md) | Configuration, API, collectors, and operations |
| [Control plane](docs/CONTROL-PLANE.md) | Setup, identity, protection, jobs, and recovery kit |
| [PostgreSQL](docs/POSTGRES.md) | Production storage, indexes, retention, and restore |
| [Offline install](docs/OFFLINE-INSTALL.md) | Air-gapped packages and container archives |
| [Registry publication](docs/REGISTRY.md) | GHCR mirror, LAN zot registry, digest verification |
| [Encryption](docs/ENCRYPTION.md) | Payload encryption and key management |
| [Key separation](docs/KEY-SEPARATION.md) | Key inventory, ownership, and recovery blast radius |
| [Ingest contract](docs/INGEST-CONTRACT.md) | Event schema and validation |
| [Normalization](docs/NORMALIZATION.md) | Collector field mappings |
| [Cases](docs/CASES.md) | First-class case object, alerts, observables, and SLA |
| [Detection content](docs/DETECTION-CONTENT.md) | Sigma, correlation, and ATT&CK coverage |
| [Content registry](docs/CONTENT-REGISTRY.md) | Pack verification, ownership, and fixtures |
| [Deployment matrix](docs/DEPLOYMENT-MATRIX.md) | Modes, failure behavior, and drill status |

Engineering evidence - how the claims were checked:

| Document | Purpose |
|---|---|
| [Hardening evidence](docs/HARDENING-EVIDENCE.md) | Restore, replay/retention, credential, and identity drills |
| [Lifecycle evidence](docs/LIFECYCLE-EVIDENCE.md) | Compatibility, SBOM, CVE, and mDNS status |
| [Fleet evidence](docs/FLEET-EVIDENCE.md) | Fleet gate contract and verifier |
| [UI audit](docs/UI-AUDIT.md) | Route, state, mobile, and profile delivery checks |
| [TPM incident](docs/INCIDENT-2026-12-09-TPM.md) | Seal-loss outage, SQLite cutover, and over-engineering finding |
| [Product research](docs/PRODUCT-RESEARCH.md) | Competitive and source-code research |
| [Product comparison](docs/PRODUCT-COMPARISON.md) | 36-product source-level comparison |
| [Wyrmwood boundary](docs/WYRM-BOUNDARY.md) | Ownership, deployment modes, and coordination record |
| [Wyrmwood recommendations](docs/WYRMWOOD-RECOMMENDATIONS.md) | Boundary contract and delivery recommendations |

## Project status

Version 0.3.0. Current focus:

- first-run experience and identity-provider integration
- incident workflow and content lifecycle
- tested upgrades, rollback, and scale benchmarks

See [CHANGELOG.md](CHANGELOG.md) for what changed, and the versioning and
deprecation policy it states. The 1.0 gate is in
[docs/RELEASE-1.0.md](docs/RELEASE-1.0.md).

## License

Apache-2.0, with the bundled Sigma detection rules (`oculi/rules/sigma/`)
remaining under GPL-3.0-or-later. See [LICENSE](LICENSE),
[NOTICE](NOTICE), and
[oculi/rules/sigma/README.md](oculi/rules/sigma/README.md).
