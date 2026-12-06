# Security policy

Ocelli is self-hosted software. The latest release is the supported version.

## Report a vulnerability

Use **Security → Report a vulnerability** on this repository. Do not open a
public issue for a suspected vulnerability.

Include the Ocelli version, deployment mode (SQLite or PostgreSQL), a minimal
reproduction, and the impact. Never include live passwords, tokens, keys, event
data, or customer identifiers. If a credential was exposed, rotate it before
sending the report.

## Scope

This policy covers the Ocelli server, agent, Web assets, and release packaging.
Keycloak, PostgreSQL, OpenBao, restic, and the host operating system follow
their own security policies.
