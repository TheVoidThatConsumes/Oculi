#!/usr/bin/env bash
# Disposable PostgreSQL HA drill: leader kill, automatic failover, write
# continuity, and replica rejoin. Run from this directory.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
COMPOSE=(docker compose -f docker-compose.yml)
export PGPASSWORD=ocelli-ha-test
PSQL=(psql -h 127.0.0.1 -p 15432 -U postgres -v ON_ERROR_STOP=1)
KEEP="${KEEP:-0}"

cleanup() {
  if [[ "$KEEP" != "1" ]]; then
    "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "1. starting etcd + two Patroni nodes + HAProxy"
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --build

echo "2. waiting for the HAProxy primary"
for _ in $(seq 1 90); do
  if "${PSQL[@]}" -d postgres -c 'SELECT 1' >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
"${PSQL[@]}" -d postgres -c 'SELECT 1' >/dev/null

if ! "${PSQL[@]}" -d postgres -tAc \
    "SELECT 1 FROM pg_database WHERE datname='ocelli'" | grep -q 1; then
  "${PSQL[@]}" -d postgres -c 'CREATE DATABASE ocelli' >/dev/null
fi
"${PSQL[@]}" -d ocelli -f ../postgres/schema.sql >/dev/null
"${PSQL[@]}" -d ocelli -c \
  "INSERT INTO tenants(id,name) VALUES ('tenant-a','Tenant A') ON CONFLICT DO NOTHING" >/dev/null
"${PSQL[@]}" -d ocelli -c \
  "INSERT INTO events(tenant_id,event_type,source,host,ts,payload_enc,payload_meta)
   VALUES ('tenant-a','flow','drill','before','2026-12-03T12:00:00Z','\\x00'::bytea,'{}'::jsonb)" >/dev/null

leader_port=""
for port in 8008 8009; do
  if curl -fsS "http://127.0.0.1:${port}/primary" >/dev/null 2>&1; then
    leader_port="$port"
    break
  fi
done
[[ -n "$leader_port" ]] || { echo "no Patroni primary found" >&2; exit 1; }
if [[ "$leader_port" == "8008" ]]; then
  leader=patroni1; replica=patroni2; replica_port=8009
else
  leader=patroni2; replica=patroni1; replica_port=8008
fi
echo "   leader=${leader} port=${leader_port}"

echo "3. killing the leader (${leader})"
"${COMPOSE[@]}" stop "$leader" >/dev/null

echo "4. waiting for automatic failover"
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${replica_port}/primary" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS "http://127.0.0.1:${replica_port}/primary" >/dev/null
# Patroni promotes before HAProxy's next health check; wait for the proxy
# rather than racing the first write.
for _ in $(seq 1 60); do
  if "${PSQL[@]}" -d ocelli -c 'SELECT 1' >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
"${PSQL[@]}" -d ocelli -c 'SELECT 1' >/dev/null
"${PSQL[@]}" -d ocelli -c \
  "INSERT INTO events(tenant_id,event_type,source,host,ts,payload_enc,payload_meta)
   VALUES ('tenant-a','flow','drill','after','2026-12-03T12:01:00Z','\\x01'::bytea,'{}'::jsonb)" >/dev/null
rows=$("${PSQL[@]}" -d ocelli -tAc "SELECT count(*) FROM events")
[[ "$rows" == "2" ]] || { echo "expected 2 rows after failover, got $rows" >&2; exit 1; }
echo "   PASS: new primary accepted writes; both rows present"

echo "5. restarting the old leader and waiting for replica rejoin"
"${COMPOSE[@]}" start "$leader" >/dev/null
rejoined=0
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${leader_port}/replica" >/dev/null 2>&1; then
    rejoined=1
    break
  fi
  sleep 2
done
[[ "$rejoined" == "1" ]] || { echo "old leader did not rejoin as replica" >&2; exit 1; }
echo "   PASS: ${leader} rejoined as a replica"

echo "6. final topology"
"${PSQL[@]}" -d ocelli -c \
  "SELECT pg_is_in_recovery() AS replica, inet_server_addr() AS addr"
echo "RESULT: PASS"
