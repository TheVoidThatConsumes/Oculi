-- Executable RLS/tenant-isolation checks for the enterprise Postgres schema.
-- Run after schema.sql, as a superuser. Uses BEGIN/ROLLBACK so it leaves no data.
\set ON_ERROR_STOP on
BEGIN;

INSERT INTO tenants(id, name) VALUES
  ('tenant-a', 'Tenant A'),
  ('tenant-b', 'Tenant B')
ON CONFLICT (id) DO NOTHING;

INSERT INTO events(tenant_id, event_type, source, host, ts, payload_enc, payload_meta)
VALUES
  ('tenant-a', 'flow', 'test', 'host-a', '2026-12-03T00:00:00Z', '\x00'::bytea,
   '{"src_ip":"1.1.1.1"}'::jsonb),
  ('tenant-b', 'flow', 'test', 'host-b', '2026-12-03T00:00:00Z', '\x01'::bytea,
   '{"src_ip":"2.2.2.2"}'::jsonb)
ON CONFLICT DO NOTHING;

INSERT INTO audit_log(tenant_id, actor, action, target)
VALUES ('tenant-a', 'alice', 'case_view', 'case-a'),
       ('tenant-b', 'bob', 'case_view', 'case-b');

SET ROLE ocelli_app;
SET ocelli.tenant_id = 'tenant-a';

DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM events;
  IF n <> 1 THEN
    RAISE EXCEPTION 'tenant-a saw % event rows, expected 1', n;
  END IF;
  SELECT count(*) INTO n FROM audit_log;
  IF n <> 1 THEN
    RAISE EXCEPTION 'tenant-a saw % audit rows, expected 1', n;
  END IF;
END
$$;

DO $$
BEGIN
  BEGIN
    INSERT INTO events(tenant_id, event_type, source, host, ts, payload_enc)
    VALUES ('tenant-b', 'flow', 'test', 'host-b', '2026-12-03T01:00:00Z',
            '\x02'::bytea);
    RAISE EXCEPTION 'cross-tenant insert was allowed';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$$;

RESET ocelli.tenant_id;
DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM events;
  IF n <> 0 THEN
    RAISE EXCEPTION 'unset tenant context saw % rows, expected 0', n;
  END IF;
END
$$;

RESET ROLE;
SET ROLE ocelli_admin;
DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM events;
  IF n <> 2 THEN
    RAISE EXCEPTION 'admin saw % rows, expected 2', n;
  END IF;
END
$$;
RESET ROLE;

ROLLBACK;
\echo 'enterprise postgres RLS verification: PASS'
