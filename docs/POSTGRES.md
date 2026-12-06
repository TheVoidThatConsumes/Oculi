# PostgreSQL runtime

Ocelli can run its full storage layer on PostgreSQL. SQLite remains the
default edge backend; set `storage.backend` to `postgres` for enterprise mode.

## 1. Prepare the database

Use the reference schema:

```bash
psql -v ON_ERROR_STOP=1 -U postgres -d ocelli \
  -f enterprise/postgres/schema.sql
```

Create a login role that inherits the non-superuser application role:

```sql
CREATE ROLE ocelli_login LOGIN PASSWORD '…';
GRANT ocelli_app TO ocelli_login;
```

The application role is subject to RLS. The migration/partition-maintenance
role should be `ocelli_admin` or a superuser.

## 2. Migrate existing SQLite data

```bash
ocelli migrate postgres \
  --config /etc/ocelli/server.json \
  --dsn 'postgresql://ocelli_admin:…@db/ocelli' \
  --verify
```

This copies events (envelope-encrypted), audit rows, case state/comments/
evidence/attachments, reports, saved objects/searches, alert state, and ingest
rejects. Keep the SQLite file until the Postgres instance has been validated.

## 3. Configure the server

```json
"storage": {
  "backend": "postgres",
  "dsn": "postgresql://ocelli_login:…@db/ocelli",
  "backup_dsn": "postgresql://ocelli_admin:…@db/ocelli",
  "tenant": "default",
  "retention_days": 90,
  "encryption": {
    "enabled": true,
    "provider": "vault",
    "key_store": "postgres",
    "vault": {
      "addr": "https://vault.internal:8200",
      "token_env": "VAULT_TOKEN",
      "key_name": "ocelli-dek"
    }
  }
}
```

`ocelli backup` uses `storage.backup_dsn` (or `OCELLI_PG_BACKUP_DSN`) when
set. Use a dedicated `BYPASSRLS` backup role: `pg_dump` cannot read RLS tables
as the normal application role. The admin DSN is only used for the dump.

The Postgres backend stores wrapped DEKs in `tenant_keys`; the local `provider`
is supported for air-gapped/test deployments. `storage.encryption.enabled` is
required.

## Search boundary

Event payloads are encrypted. PostgreSQL search uses the explicit clear
metadata allowlist (`src/dst`, host, user, process, DNS, HTTP/TLS, alert
signature/category/severity, VPN/honeypot/RF/wifi fields, etc.). Arbitrary
payload fields are not searchable by design. SQLite retains the legacy
full-payload search behavior.

## Partitions

Events are range-partitioned by month. Existing deployments must create the
next month before ingest reaches it. The migration helper creates partitions
for migrated timestamps; a DBA or scheduled maintenance role should pre-create
future months:

```bash
ocelli partitions ensure --dsn 'postgresql://ocelli_admin:…@db/ocelli' --months 4
```

Application inserts fail closed if a partition is missing.

The schema includes `events_source_type_ts` on `(source, event_type, ts DESC)`
for collector-filtered counts and recent-window searches. On an existing
multi-million-row partition, build the child index with `CREATE INDEX
CONCURRENTLY`, then attach it to the parent partitioned index:

```sql
CREATE INDEX CONCURRENTLY events_2026_12_source_type_ts_idx
  ON events_2026_12 (source, event_type, ts DESC);
CREATE INDEX events_source_type_ts ON ONLY events
  (source, event_type, ts DESC);
ALTER INDEX events_source_type_ts
  ATTACH PARTITION events_2026_12_source_type_ts_idx;
```

On the live 3.2M-event partition, the collector/event-type count fell from
42s to about 1.1s for a one-hour window and about 5.7s for 24 hours after the
index and a non-parallel `VACUUM (ANALYZE)`.  The `dashboard_daily` rollup
remains the fast path for all-time and multi-day dashboard totals.

Free-text search uses `payload_meta::text ILIKE`; the JSONB GIN index does not
serve that expression. New schemas create `events_meta_trgm` with `pg_trgm`.
On an existing large partition, build the child index concurrently and attach
it to the parent index rather than locking the table:

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX CONCURRENTLY events_2026_12_meta_trgm
  ON events_2026_12 USING GIN ((payload_meta::text) gin_trgm_ops);
CREATE INDEX events_meta_trgm ON ONLY events
  USING GIN ((payload_meta::text) gin_trgm_ops);
ALTER INDEX events_meta_trgm
  ATTACH PARTITION events_2026_12_meta_trgm;
```

The API caps search totals at 10,001 so a broad query does not pay for an
exact count over millions of rows.

## Bare-metal/HA

`enterprise/ha/` contains the disposable Patroni/etcd failover drill and the
backup/restore drill. Production needs managed service discovery/VIP, WAL
archiving/PITR, and monitoring of DCS quorum and replication lag.
