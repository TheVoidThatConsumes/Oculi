#!/usr/bin/env bash
# Local disposable PostgreSQL verifier for the enterprise schema.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NAME="ocelli-pg-verify-$$"
PORT="15432"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$NAME" \
  -e POSTGRES_PASSWORD=ocelli-test \
  -e POSTGRES_DB=ocelli \
  -p "127.0.0.1:${PORT}:5432" \
  postgres:16 >/dev/null

for _ in $(seq 1 60); do
  if docker exec "$NAME" psql -U postgres -d ocelli -c 'SELECT 1' >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker exec -i "$NAME" psql -v ON_ERROR_STOP=1 -U postgres -d ocelli \
  < "$ROOT/enterprise/postgres/schema.sql" >/dev/null
docker exec -i "$NAME" psql -v ON_ERROR_STOP=1 -U postgres -d ocelli \
  < "$ROOT/enterprise/postgres/verify.sql"
