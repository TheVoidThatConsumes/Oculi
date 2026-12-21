#!/usr/bin/env bash
# Local disposable PostgreSQL verifier for the enterprise schema.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NAME="oculi-pg-verify-$$"
PORT="15432"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$NAME" \
  -e POSTGRES_PASSWORD=oculi-test \
  -e POSTGRES_DB=oculi \
  -p "127.0.0.1:${PORT}:5432" \
  postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a >/dev/null

for _ in $(seq 1 60); do
  if docker exec "$NAME" psql -U postgres -d oculi -c 'SELECT 1' >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker exec -i "$NAME" psql -v ON_ERROR_STOP=1 -U postgres -d oculi \
  < "$ROOT/enterprise/postgres/schema.sql" >/dev/null
docker exec -i "$NAME" psql -v ON_ERROR_STOP=1 -U postgres -d oculi \
  < "$ROOT/enterprise/postgres/verify.sql"
