# Ocelli enterprise reference stack (phase 1)

Status: **phase 1 migrations and security controls implemented; the live
runtime remains SQLite-backed.**

The production SQLite path remains the edge/single-node tier. PostgreSQL now
has a tested migration path, RLS verification in CI, envelope encryption, and
SCIM/back-channel logout. Query/search API parity and the PostgreSQL storage
runtime are the remaining cutover work.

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
- `tenant_keys` with wrapped DEKs; only the admin role can read it.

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

## Remaining cutover

- PostgreSQL storage adapter with query/search/case API parity; the migration
  is a one-way copy, not a dual-write runtime.
- Patroni/etcd failover and backup/restore drills.
- Vault + PKCS#11 HSM deployment (the provider and rotation logic exist).
- S3/Parquet cold-tier query integration and Valkey caching.
- True multi-writer clustering/sharding; the current design is a single
  writer with read replicas.
