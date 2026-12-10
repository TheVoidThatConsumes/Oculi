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

Free-text search uses `ocelli_search(pattern, limit)`, a `SECURITY DEFINER`
function owned by `ocelli_admin`. PostgreSQL refuses GIN/trigram index scans
under RLS because the operators are not leakproof; the function runs without
RLS, derives the tenant from `current_setting('ocelli.tenant_id', true)`, and
returns at most 10,001 candidates. It takes no tenant argument and is granted
only to `ocelli_app`.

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

The dashboard also uses tenant-first covering indexes for its 24h and 7d
views: `events_ts_cover` on
`(tenant_id, ts DESC, event_type, source, host)`, plus
`events_ts_src_ip`, `events_ts_dst_ip`, `events_ts_geoip_src`,
`events_ts_geoip_dst`, `events_tenant_type_ts` on
`(tenant_id, event_type, ts DESC)`, and `events_tenant_source_host_ts` on
`(tenant_id, source, host, ts DESC)`. The alert and case views filter by tenant
and event type first; without the tenant-first type index they scan the whole
retention window. The tenant must lead because RLS adds a tenant
predicate; a time-only index would still scan every tenant's events. After a
bulk load, run `VACUUM (ANALYZE, PARALLEL 0) events_YYYY_MM` so index-only
scans can use the visibility map.

## Restore drill evidence

Validated on 2026-12-10 against snapshot `eaf14af0`: the restore helper
restored the logical dump into a disposable side database and verified
**4,235,495 events**, **1 tenant**, **20 RLS policies**, `relrowsecurity=true`
for `events`, and `ocelli_app` SELECT privilege. The side database was dropped
after the check. This proves the PostgreSQL restore and RLS path; it does not
decrypt payloads sealed by the lost 2026-12-09 TPM/OpenBao key.

## Restore client version

`pg_restore` must match the PostgreSQL server major version. A newer client
can send settings the older server rejects, including
`transaction_timeout` from PostgreSQL 18 clients against a PostgreSQL 16
server. `ocelli restore` detects the server major version and uses a matching
binary when one is installed. Set `OCELLI_PG_RESTORE` to an explicit path if
the matching client is outside `PATH`. `OCELLI_PG_DUMP` does the same for
backups. The Ocelli Free restore helper uses the client inside the PostgreSQL
container, so it stays matched.

The staging restore verifies the backup's `SHA256SUMS` manifest before the
control plane uses the restored files. A cancelled restic restore can leave a
file with the expected size but incorrect contents, so this check is required.

## Alert projection

`alert_index` is a small tenant-scoped projection of alert fields written at
ingest. Cases, alert counts, and ATT&CK views read it instead of the event heap,
so they do not fetch `payload_meta` for thousands of rows. Backfill an existing
database once:

```sql
INSERT INTO alert_index
    (tenant_id,eid,ts,signature,signature_id,category,severity,
     severity_label,host,source,src_ip,dest_ip,src_port,dest_port,
     proto,message,metadata)
SELECT tenant_id, id, ts,
       COALESCE(NULLIF(payload_meta->>'signature',''),'alert'),
       NULLIF(payload_meta->>'signature_id','')::bigint,
       NULLIF(payload_meta->>'category',''),
       NULLIF(payload_meta->>'alert_severity','')::smallint,
       NULLIF(payload_meta->>'severity_label',''),
       COALESCE(NULLIF(payload_meta->>'host',''),host),
       COALESCE(NULLIF(payload_meta->>'source',''),source),
       NULLIF(payload_meta->>'src_ip',''),
       COALESCE(NULLIF(payload_meta->>'dst_ip',''),
                NULLIF(payload_meta->>'dest_ip','')),
       NULL::integer, NULL::integer,
       NULLIF(payload_meta->>'proto',''),
       NULLIF(payload_meta->>'message',''), '{}'::jsonb
FROM events WHERE event_type='alert'
ON CONFLICT (tenant_id,eid) DO NOTHING;
```

The application skips the projection when the table is absent, so older
databases keep working until the migration is applied.

## GeoIP map backfill

The overview map uses the clear `payload_meta` dimensions
`geoip_src_iso`/`geoip_dst_iso`, populated at ingest from the configured
offline MMDB. Events ingested before GeoIP was enabled have no country
dimension. Enrich their metadata without decrypting payloads:

```bash
ocelli geoip fetch                    # explicit, offline-friendly MMDB download
ocelli geoip backfill                 # all retained events, default tenant
ocelli geoip backfill --since 2026-12-01T00:00:00Z
ocelli geoip backfill --tenant default --batch-size 2000
```

The backfill updates only public source/destination addresses, is resumable by
event id, and writes an audit record when it finishes. Run it once per tenant
in a multi-tenant deployment. The map is intentionally empty, not fabricated,
until country data exists for the selected window. The partial index
`events_ip_id` keeps the resumable scan from reading logs that have no IP
fields.

## Bare-metal/HA

`enterprise/ha/` contains the disposable Patroni/etcd failover drill and the
backup/restore drill. Production needs managed service discovery/VIP, WAL
archiving/PITR, and monitoring of DCS quorum and replication lag.
