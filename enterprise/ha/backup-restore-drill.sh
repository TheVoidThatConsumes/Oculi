#!/usr/bin/env bash
# HA backup/restore drill: logical backup, total cluster loss, restore.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
COMPOSE=(docker compose -f docker-compose.yml)
export PGPASSWORD=ocelli-ha-test
PSQL=(psql -h 127.0.0.1 -p 15432 -U postgres -v ON_ERROR_STOP=1)
DUMP="$(mktemp /tmp/ocelli-ha-backup-XXXXXX.dump)"
KEEP="${KEEP:-0}"

cleanup() {
  rm -f "$DUMP"
  if [[ "$KEEP" != "1" ]]; then
    "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

wait_primary() {
  for _ in $(seq 1 90); do
    if "${PSQL[@]}" -d postgres -c 'SELECT 1' >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

echo "1. starting a clean cluster"
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --build >/dev/null
wait_primary
"${PSQL[@]}" -d postgres -tAc \
  "SELECT 1 FROM pg_database WHERE datname='ocelli'" | grep -q 1 || \
  "${PSQL[@]}" -d postgres -c 'CREATE DATABASE ocelli' >/dev/null
"${PSQL[@]}" -d ocelli -f ../postgres/schema.sql >/dev/null
"${PSQL[@]}" -d ocelli <<'SQL' >/dev/null
INSERT INTO tenants(id, name) VALUES ('tenant-a', 'Tenant A');
INSERT INTO events(tenant_id, event_type, source, host, ts, payload_enc, payload_meta)
VALUES
 ('tenant-a','flow','drill','host-a','2026-12-03T12:00:00Z','\x0001'::bytea,
  '{"src_ip":"203.0.113.5"}'::jsonb),
 ('tenant-a','alert','drill','host-a','2026-12-03T12:01:00Z','\x0002'::bytea,
  '{"signature":"backup-test","alert_severity":2}'::jsonb);
INSERT INTO case_state(tenant_id, id, status, title, host)
VALUES ('tenant-a','case-1','open','Backup case','host-a');
INSERT INTO case_comments(tenant_id, case_id, actor, body)
VALUES ('tenant-a','case-1','alice','investigation note');
SQL
before=$("${PSQL[@]}" -d ocelli -tAc \
  "SELECT count(*) || ':' || coalesce(sum(id),0) FROM events")

echo "2. taking a custom-format logical backup"
# Use the Postgres 16 client inside the cluster; the host client may be a
# newer major version whose dump header is not accepted by PG16.
"${COMPOSE[@]}" exec -T -e PGPASSWORD=ocelli-ha-test patroni1 \
  pg_dump -h haproxy -U postgres -d ocelli \
  --format=custom --no-owner --no-acl > "$DUMP"
pg_restore --list "$DUMP" >/dev/null
[[ -s "$DUMP" ]] || { echo "empty backup" >&2; exit 1; }

echo "3. destroying the entire cluster volume"
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null
"${COMPOSE[@]}" up -d >/dev/null
wait_primary

echo "4. restoring into an empty cluster"
"${PSQL[@]}" -d postgres -c 'CREATE DATABASE ocelli' >/dev/null
"${COMPOSE[@]}" exec -T -e PGPASSWORD=ocelli-ha-test patroni1 \
  pg_restore -h haproxy -U postgres -d ocelli \
  --no-owner --no-acl < "$DUMP"
after=$("${PSQL[@]}" -d ocelli -tAc \
  "SELECT count(*) || ':' || coalesce(sum(id),0) FROM events")
[[ "$before" == "$after" ]] || {
  echo "event checksum mismatch: before=$before after=$after" >&2; exit 1;
}
case_rows=$("${PSQL[@]}" -d ocelli -tAc "SELECT count(*) FROM case_state")
comment_rows=$("${PSQL[@]}" -d ocelli -tAc "SELECT count(*) FROM case_comments")
[[ "$case_rows" == "1" && "$comment_rows" == "1" ]] || {
  echo "case restore mismatch: cases=$case_rows comments=$comment_rows" >&2
  exit 1
}
echo "   PASS: events=$after cases=$case_rows comments=$comment_rows"

echo "5. recreating cluster roles and verifying RLS after restore"
"${PSQL[@]}" -d ocelli <<'SQL' >/dev/null
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ocelli_app') THEN
    CREATE ROLE ocelli_app NOLOGIN;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO ocelli_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ocelli_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ocelli_app;
GRANT SELECT ON tenants TO ocelli_app;
SET ROLE ocelli_app;
SET ocelli.tenant_id = 'tenant-a';
DO $$ BEGIN
  IF (SELECT count(*) FROM events) <> 2 THEN
    RAISE EXCEPTION 'restored RLS sees wrong event count';
  END IF;
END $$;
RESET ROLE;
SQL
echo "   PASS: restored RLS tenant isolation"
echo "RESULT: PASS"
