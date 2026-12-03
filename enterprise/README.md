# Ocelli enterprise reference stack

Status: **PostgreSQL runtime adapter implemented; SQLite remains the default
edge backend.**

The production SQLite path remains the edge/single-node tier. PostgreSQL now
supports the full server storage API: events/search, cases, evidence,
attachments, reports, saved objects/searches, audit, rejects, alert state, and
Postgres-backed tenant DEKs. Search uses the clear metadata allowlist because
event payloads are encrypted; arbitrary payload search stays on SQLite.

## What is here

- `postgres/schema.sql` — tenant-scoped PostgreSQL schema with monthly event
  range partitions, RLS, audit, cases, rejects, and per-tenant wrapped DEKs.
- `docker-compose.yml` — local development services for PostgreSQL, Valkey,
  MinIO, and Keycloak. It is **not** a production HA deployment and uses
  development credentials.

## Validate the schema locally

```bash
docker compose -f enterprise/docker-compose.yml up -d postgres
docker exec -i ocelli-enterprise-postgres \
  psql -v ON_ERROR_STOP=1 -U postgres -d ocelli \
  < enterprise/postgres/schema.sql
```

The schema creates:

- `events` partitioned by month; extend partitions before each month.
- `tenant_id` on every tenant-owned table.
- RLS using `current_setting('ocelli.tenant_id', true)`; unset context fails
  closed.
- `ocelli_app` (non-superuser) and `ocelli_admin` (`BYPASSRLS`) roles.
- `tenant_keys` with wrapped DEKs; the application role can read only its
  tenant's wrapped keys through RLS, and admin/BYPASSRLS can operate globally.

The application must set the tenant context per transaction:

```sql
SET LOCAL ocelli.tenant_id = 'tenant-a';
```

## Encryption boundary

`payload_enc` is application-encrypted event JSON. Searchable columns and
`payload_meta` stay clear. Production key custody is Vault Transit backed by a
network HSM; the local compose stack does not provide an HSM.

## Production differences

- Patroni + etcd for PostgreSQL HA.
- Valkey/Redis with Sentinel or managed HA.
- Vault + PKCS#11 HSM; never Vault dev mode.
- MinIO/Ceph or supported S3 with versioning and object lock where required.
- Keycloak with a real database, TLS, SCIM, and back-channel logout.
- Object-store Parquet archives with manifests/checksums and verified deletion.
- Connected release workstation for Apple notarization/Windows timestamping;
  air-gapped sites consume verified artifacts through an internal mirror.

## Implemented phase 1

- `ocelli migrate postgres` copies events, audit, cases, comments, and rejects
  from SQLite; event payloads are encrypted and partitions are created on
  demand for migrated timestamps.
- `ocelli/envelope.py`: per-tenant DEKs, local/Vault Transit providers,
  rotation, tenant-bound AEAD, and attachment encryption at rest.
- `verify.sql` + CI: cross-tenant reads, blocked cross-tenant writes, unset
  tenant context, and admin bypass are executable checks.
- SCIM 2.0 users plus OIDC back-channel logout (see
  [`../docs/IDENTITY.md`](../docs/IDENTITY.md)).
- GPG release signing with verified CI signatures (see
  [`../docs/RELEASE-SIGNING.md`](../docs/RELEASE-SIGNING.md)).
- `ocelli/pgstorage.py`: full `PostgresStorage` runtime with metadata-only
  search, RLS tenant context, cases/evidence/attachments, reports/objects,
  audit/rejects, and DB-backed wrapped DEKs.
- `docs/POSTGRES.md`: runtime configuration, migration, search boundary, and
  partition operations.

## Remaining hardening

- Partition pre-creation/automation for future months (the runtime checks and
  fails closed if a partition is missing).
- Vault + PKCS#11 HSM deployment (the provider and rotation logic exist and
  have been validated against Vault Transit dev mode).
- S3/Parquet cold-tier query integration and Valkey caching.
- True multi-writer clustering/sharding; the current design is a single
  writer with read replicas. Patroni failover and logical backup/restore
  drills pass in `ha/`.
- Managed service discovery/VIP, WAL archiving/PITR, and production monitoring.
