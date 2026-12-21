# Security policy

Oculi is self-hosted software. The latest release is the supported version.

## Report a vulnerability

Use **Security → Report a vulnerability** on this repository. Do not open a
public issue for a suspected vulnerability.

Include the Oculi version, deployment mode (SQLite or PostgreSQL), a minimal
reproduction, and the impact. Never include live passwords, tokens, keys, event
data, or customer identifiers. If a credential was exposed, rotate it before
sending the report.

## What happens next

- **Triage**: acknowledgement within 5 business days with a severity assessment
  and a fix plan.
- **Fix and advisory**: confirmed issues are fixed on the main branch and
  published as an advisory (`OCULI-YYYY-NNNN`) with the affected versions,
  impact and the fixed version.
- **Disclosure**: coordinated with the reporter - normally within 90 days, or
  as soon as a fix ships, whichever comes first.
- **Credit**: reporters are credited unless they ask otherwise.

Supported versions: the latest release receives fixes.

| Version | Supported |
|---|---|
| 0.3.x | yes |
| older | no |

## Scope

This policy covers the Oculi server, agent, Web assets, and release packaging.
Keycloak, PostgreSQL, OpenBao, restic, and the host operating system follow
their own security policies.
