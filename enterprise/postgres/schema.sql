-- Oculi enterprise PostgreSQL reference schema (phase 1).
-- This is not yet wired into the SQLite-backed Oculi runtime.
--
-- Isolation model:
--   * tenant_id on every tenant-owned table
--   * RLS policy reads oculi.tenant_id
--   * oculi_app is the non-superuser application role
--   * oculi_admin is the explicit cross-tenant role (BYPASSRLS)
--
-- Encryption model:
--   * payload_enc holds application-encrypted event JSON
--   * searchable metadata lives in normalized columns / payload_meta
--   * wrapped_dek is stored in tenant_keys and unwrapped by Vault Transit + HSM

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenant_keys (
    tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_id      TEXT NOT NULL,
    wrapped_dek BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at  TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, key_id)
);

CREATE TABLE IF NOT EXISTS events (
    id           BIGINT GENERATED ALWAYS AS IDENTITY,
    tenant_id    TEXT NOT NULL REFERENCES tenants(id),
    event_id     TEXT,
    event_type   TEXT NOT NULL,
    source       TEXT NOT NULL,
    host         TEXT NOT NULL,
    ts           TIMESTAMPTZ NOT NULL,
    severity     SMALLINT,
    key_id       TEXT,
    payload_enc  BYTEA NOT NULL,
    payload_meta JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

-- Monthly range partition. Create future partitions before their month starts.
CREATE TABLE IF NOT EXISTS events_2026_12 PARTITION OF events
    FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE TABLE IF NOT EXISTS events_2027_01 PARTITION OF events
    FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');

CREATE UNIQUE INDEX IF NOT EXISTS events_tenant_event_id_ts
    ON events (tenant_id, event_id, ts)
    WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_tenant_ts
    ON events (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS events_ts
    ON events (ts DESC);
CREATE INDEX IF NOT EXISTS events_type_ts
    ON events (event_type, ts DESC);
CREATE INDEX IF NOT EXISTS events_tenant_type_ts
    ON events (tenant_id, event_type, ts DESC);
-- Tenant-first covering index for the dashboard. RLS adds a tenant predicate,
-- so a time-only index would still scan every tenant's events and fetch heap
-- tuples. Leading with tenant_id keeps the 24h overview index-only.
CREATE INDEX IF NOT EXISTS events_ts_cover
    ON events (tenant_id, ts DESC, event_type, source, host);
CREATE INDEX IF NOT EXISTS events_source_host_ts
    ON events (source, host, ts DESC);
CREATE INDEX IF NOT EXISTS events_tenant_source_host_ts
    ON events (tenant_id, source, host, ts DESC);
-- Collector + event-type counts and recent-range scans.  The query planner
-- otherwise narrows by event_type and filters source, or scans the whole
-- source's history.
CREATE INDEX IF NOT EXISTS events_source_type_ts
    ON events (source, event_type, ts DESC);
CREATE INDEX IF NOT EXISTS events_meta_gin
    ON events USING GIN (payload_meta);
-- Dashboard cardinality/grouping fields.  JSONB GIN does not help
-- COUNT(DISTINCT payload_meta->>'src_ip') or GROUP BY sensor_id.
CREATE INDEX IF NOT EXISTS events_meta_src_ip
    ON events ((payload_meta->>'src_ip'));
CREATE INDEX IF NOT EXISTS events_meta_dst_ip
    ON events ((payload_meta->>'dst_ip'));
-- Time-scoped dashboard dimensions. These keep source/country grouping on a
-- 24h or 7d view index-only instead of scanning the whole retention window.
CREATE INDEX IF NOT EXISTS events_ts_src_ip
    ON events (tenant_id, ts DESC, (payload_meta->>'src_ip'));
CREATE INDEX IF NOT EXISTS events_ts_dst_ip
    ON events (tenant_id, ts DESC, (payload_meta->>'dst_ip'));
CREATE INDEX IF NOT EXISTS events_ts_geoip_src
    ON events (tenant_id, ts DESC, (payload_meta->>'geoip_src_iso'))
    WHERE payload_meta->>'geoip_src_iso' IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_ts_geoip_dst
    ON events (tenant_id, ts DESC, (payload_meta->>'geoip_dst_iso'))
    WHERE payload_meta->>'geoip_dst_iso' IS NOT NULL;
-- Resumable GeoIP metadata backfills walk rows in id order. Keep the partial
-- index small: only events that actually carry an address need enrichment.
CREATE INDEX IF NOT EXISTS events_ip_id
    ON events (id)
    WHERE payload_meta ? 'src_ip' OR payload_meta ? 'dst_ip';
-- Typed network filters group top source/destination IPs. Without these,
-- a single event-type filter can fall back to a 30-second scan.
CREATE INDEX IF NOT EXISTS events_type_src_ip
    ON events (event_type, (payload_meta->>'src_ip'));
CREATE INDEX IF NOT EXISTS events_type_dst_ip
    ON events (event_type, (payload_meta->>'dst_ip'));
CREATE INDEX IF NOT EXISTS events_meta_sensor_id
    ON events ((payload_meta->>'sensor_id'));
CREATE INDEX IF NOT EXISTS events_meta_user
    ON events ((payload_meta->>'user'));

-- Dashboard rollup: exact daily entity cardinality.  Raw events remain the
-- source of truth; this table keeps dashboard source/host cards fast.
CREATE TABLE IF NOT EXISTS dashboard_entities (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    day       DATE NOT NULL,
    kind      TEXT NOT NULL,
    value     TEXT NOT NULL,
    hits      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day, kind, value)
);
CREATE INDEX IF NOT EXISTS dashboard_entities_kind_day
    ON dashboard_entities (tenant_id, kind, day, value);

CREATE TABLE IF NOT EXISTS dashboard_daily (
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    day        DATE NOT NULL,
    event_type TEXT NOT NULL,
    source     TEXT NOT NULL,
    host       TEXT NOT NULL,
    hits       BIGINT NOT NULL DEFAULT 0,
    last_ts    TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, day, event_type, source, host)
);
CREATE INDEX IF NOT EXISTS dashboard_daily_day
    ON dashboard_daily (tenant_id, day, event_type);
ALTER TABLE dashboard_daily ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON dashboard_daily;
CREATE POLICY tenant_isolation ON dashboard_daily
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));
ALTER TABLE dashboard_entities ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON dashboard_entities;
CREATE POLICY tenant_isolation ON dashboard_entities
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));
CREATE TABLE IF NOT EXISTS audit_log (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    target    TEXT,
    detail    JSONB
);
-- Tamper-evidence columns; idempotent for existing clusters.
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS entry_hash TEXT;

CREATE TABLE IF NOT EXISTS alert_index (
    tenant_id     TEXT NOT NULL REFERENCES tenants(id),
    eid           BIGINT NOT NULL,
    ts            TIMESTAMPTZ NOT NULL,
    signature     TEXT NOT NULL DEFAULT 'alert',
    signature_id  BIGINT,
    category      TEXT,
    severity      SMALLINT,
    severity_label TEXT,
    host          TEXT,
    source        TEXT,
    src_ip        TEXT,
    dest_ip       TEXT,
    src_port      INTEGER,
    dest_port     INTEGER,
    proto         TEXT,
    message       TEXT,
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (tenant_id, eid)
);
CREATE INDEX IF NOT EXISTS alert_index_tenant_ts
    ON alert_index (tenant_id, ts DESC);

CREATE TABLE IF NOT EXISTS case_state (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id        TEXT NOT NULL,
    status    TEXT NOT NULL DEFAULT 'open',
    assignee  TEXT,
    title     TEXT,
    host      TEXT,
    note      TEXT,
    due       DATE,
    severity  TEXT,
    category  TEXT,
    updated   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS cases (
    tenant_id        TEXT NOT NULL REFERENCES tenants(id),
    id               TEXT NOT NULL,
    title            TEXT NOT NULL,
    summary          TEXT,
    status           TEXT NOT NULL DEFAULT 'open',
    severity         TEXT,
    category         TEXT,
    assignee         TEXT,
    created_by       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    acknowledged_at  TIMESTAMPTZ,
    investigating_at TIMESTAMPTZ,
    resolved_at      TIMESTAMPTZ,
    closed_at        TIMESTAMPTZ,
    sla_due_at       TIMESTAMPTZ,
    idempotency_key  TEXT,
    legacy_key       TEXT,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (tenant_id, legacy_key)
);

CREATE INDEX IF NOT EXISTS cases_tenant_status
    ON cases (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS case_alerts (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id   TEXT NOT NULL,
    alert_id  TEXT NOT NULL,
    role      TEXT NOT NULL DEFAULT 'primary',
    added_by  TEXT,
    added_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, alert_id)
);

CREATE INDEX IF NOT EXISTS case_alerts_tenant_alert
    ON case_alerts (tenant_id, alert_id);

CREATE TABLE IF NOT EXISTS case_observables (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    case_id    TEXT NOT NULL,
    type       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT,
    confidence INTEGER,
    first_seen TIMESTAMPTZ,
    last_seen  TIMESTAMPTZ,
    added_by   TEXT,
    added_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, case_id, type, value)
);

CREATE INDEX IF NOT EXISTS case_observables_tenant_type
    ON case_observables (tenant_id, type, value);

CREATE TABLE IF NOT EXISTS case_comments (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id   TEXT NOT NULL,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    body      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_rejects (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    ts         TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_type TEXT,
    source     TEXT,
    host       TEXT,
    error      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_evidence (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id   TEXT NOT NULL,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    kind      TEXT NOT NULL,
    value     TEXT NOT NULL,
    note      TEXT
);

CREATE TABLE IF NOT EXISTS case_attachments (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id   TEXT NOT NULL,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    filename  TEXT NOT NULL,
    sha256    TEXT NOT NULL,
    size      BIGINT NOT NULL,
    note      TEXT,
    data      BYTEA NOT NULL
);

CREATE TABLE IF NOT EXISTS case_activity (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id   TEXT NOT NULL,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    detail    JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS case_activity_case
    ON case_activity (tenant_id, case_id, id);

CREATE TABLE IF NOT EXISTS saved_objects (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    type      TEXT NOT NULL,
    name      TEXT NOT NULL,
    payload   JSONB NOT NULL,
    created   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS saved_searches (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    name      TEXT NOT NULL,
    query     TEXT NOT NULL,
    created   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS reports (
    id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    name      TEXT,
    payload   JSONB NOT NULL,
    created   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS meta (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    key       TEXT NOT NULL,
    value     JSONB NOT NULL,
    PRIMARY KEY (tenant_id, key)
);

CREATE TABLE IF NOT EXISTS content_packs (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pack_id      TEXT NOT NULL,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL,
    pack_sha256  TEXT NOT NULL,
    manifest     JSONB NOT NULL,
    active       BOOLEAN NOT NULL DEFAULT false,
    installed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    installed_by TEXT NOT NULL DEFAULT '',
    source       TEXT,
    UNIQUE(pack_id, version)
);

CREATE INDEX IF NOT EXISTS content_packs_name
    ON content_packs(name, active);

CREATE TABLE IF NOT EXISTS content_rules (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pack_id    TEXT NOT NULL,
    version    TEXT NOT NULL,
    rule_id    TEXT NOT NULL,
    name       TEXT,
    title      TEXT,
    source     TEXT,
    owner      TEXT,
    status     TEXT,
    revision   TEXT,
    file       TEXT,
    fixture    TEXT,
    UNIQUE(pack_id, version, rule_id)
);

CREATE TABLE IF NOT EXISTS content_correlations (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pack_id        TEXT NOT NULL,
    version        TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    name           TEXT,
    title          TEXT,
    type           TEXT,
    owner          TEXT,
    revision       TEXT,
    file           TEXT,
    fixture        TEXT,
    UNIQUE(pack_id, version, correlation_id)
);

CREATE TABLE IF NOT EXISTS content_installs (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pack_id      TEXT NOT NULL,
    version      TEXT NOT NULL,
    pack_sha256  TEXT NOT NULL,
    installed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    installed_by TEXT NOT NULL DEFAULT '',
    source       TEXT,
    action       TEXT NOT NULL DEFAULT 'install'
);

CREATE INDEX IF NOT EXISTS content_installs_pack
    ON content_installs(pack_id, version, id);

CREATE TABLE IF NOT EXISTS alert_state (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    eid       BIGINT NOT NULL,
    status    TEXT NOT NULL DEFAULT 'open',
    assignee  TEXT,
    note      TEXT,
    reason    TEXT,
    updated   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, eid)
);
-- Existing clusters gain the close reason idempotently.
ALTER TABLE alert_state ADD COLUMN IF NOT EXISTS reason TEXT;

CREATE INDEX IF NOT EXISTS case_evidence_case
    ON case_evidence (tenant_id, case_id, id);
CREATE INDEX IF NOT EXISTS case_attachments_case
    ON case_attachments (tenant_id, case_id, id);
CREATE INDEX IF NOT EXISTS saved_objects_tenant
    ON saved_objects (tenant_id, type, id);
CREATE INDEX IF NOT EXISTS saved_searches_tenant
    ON saved_searches (tenant_id, id);
CREATE INDEX IF NOT EXISTS reports_tenant
    ON reports (tenant_id, id);

-- RLS is mandatory for tenant-owned tables. A missing setting yields NULL,
-- and tenant_id = NULL is false, so an unset context fails closed.
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_index ENABLE ROW LEVEL SECURITY;
ALTER TABLE cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_observables ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_comments ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest_rejects ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE saved_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE saved_searches ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE meta ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_keys ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON events;
CREATE POLICY tenant_isolation ON events
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON audit_log;
CREATE POLICY tenant_isolation ON audit_log
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON alert_index;
CREATE POLICY tenant_isolation ON alert_index
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_state;
CREATE POLICY tenant_isolation ON case_state
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON cases;
CREATE POLICY tenant_isolation ON cases
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_alerts;
CREATE POLICY tenant_isolation ON case_alerts
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_observables;
CREATE POLICY tenant_isolation ON case_observables
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_comments;
CREATE POLICY tenant_isolation ON case_comments
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON ingest_rejects;
CREATE POLICY tenant_isolation ON ingest_rejects
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_evidence;
CREATE POLICY tenant_isolation ON case_evidence
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_attachments;
CREATE POLICY tenant_isolation ON case_attachments
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON case_activity;
CREATE POLICY tenant_isolation ON case_activity
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON saved_objects;
CREATE POLICY tenant_isolation ON saved_objects
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON saved_searches;
CREATE POLICY tenant_isolation ON saved_searches
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON reports;
CREATE POLICY tenant_isolation ON reports
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON meta;
CREATE POLICY tenant_isolation ON meta
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON alert_state;
CREATE POLICY tenant_isolation ON alert_state
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON tenant_keys;
CREATE POLICY tenant_isolation ON tenant_keys
    USING (tenant_id = current_setting('oculi.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('oculi.tenant_id', true));

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oculi_app') THEN
        CREATE ROLE oculi_app NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oculi_admin') THEN
        CREATE ROLE oculi_admin NOLOGIN;
    END IF;
END
$$;

ALTER ROLE oculi_admin BYPASSRLS;
GRANT USAGE ON SCHEMA public TO oculi_app;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON events, audit_log, alert_index, case_state, case_comments, ingest_rejects,
       case_evidence, case_attachments, case_activity, saved_objects, saved_searches,
       reports, meta, alert_state, tenant_keys, dashboard_entities,
       dashboard_daily, content_packs, content_rules, content_correlations,
       content_installs, cases, case_alerts, case_observables
    TO oculi_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO oculi_app;
GRANT SELECT, INSERT ON tenants TO oculi_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO oculi_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO oculi_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_keys TO oculi_admin;

-- RLS makes PostgreSQL refuse GIN/trigram index scans for free-text search.
-- This narrowly scoped definer function runs without RLS, derives the tenant
-- from the session setting, and returns at most 10,001 candidates. It takes no
-- tenant argument and is executable only by the application role.
CREATE OR REPLACE FUNCTION oculi_search(p_pattern text, p_limit integer)
RETURNS SETOF events
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
SET row_security = off
AS $$
  SELECT *
  FROM events
  WHERE tenant_id = current_setting('oculi.tenant_id', true)
    AND payload_meta::text ILIKE p_pattern
  LIMIT LEAST(GREATEST(COALESCE(p_limit, 1000), 1), 10001)
$$;
ALTER FUNCTION oculi_search(text, integer) OWNER TO oculi_admin;
REVOKE ALL ON FUNCTION oculi_search(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION oculi_search(text, integer) TO oculi_app;

COMMIT;
