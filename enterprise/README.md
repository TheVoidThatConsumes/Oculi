# Ocelli enterprise reference stack (phase 1)

Status: **reference design, not wired into the runtime yet.**

The production SQLite path remains the edge/single-node tier. This directory is
the starting point for the PostgreSQL enterprise tier described in
[`../docs/ENTERPRISE-ARCH.md`](../docs/ENTERPRISE-ARCH.md).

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

## Not implemented yet

- Python PostgreSQL storage adapter and migration from SQLite.
- Application-side envelope encryption and key rotation.
- Partition maintenance automation.
- Query/search API parity.
- HA/failover automation and backup/restore drills.
- SCIM/back-channel logout integration.
- Parquet writer/query integration in Ocelli.
