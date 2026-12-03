# Ingest response contract

`POST /ingest` accepts one event object or an array. It is the only producer
boundary; auth is a bearer token with the `agent` or `admin` role.

## Success (HTTP 200)

Successful parsing and validation **always** returns a JSON object:

```json
{
  "accepted": 2,
  "duplicates": 1,
  "rejected": [{"error": "host must be a non-empty string", "id": "bad-1"}],
  "alerts_generated": 0
}
```

- Batch processing is **partial**: some events can be accepted while others
  are rejected in the same HTTP 200 response.
- `rejected[].id` is the producer's stable event id (or null when the envelope
  did not contain one). Producers must dead-letter those ids, not retry the
  whole batch.
- `duplicates` counts stable ids already stored. Duplicates are success, not
  errors.
- A missing/empty body, invalid JSON, auth failure, rate limit, quota, wrong
  content type, or oversized body uses a non-200 status and the whole request
  is not processed.

## Error semantics

| Status | Meaning | Producer action |
|---|---|---|
| 400 | invalid JSON / malformed request | dead-letter the request |
| 401/403 | missing/invalid token or role | block and alarm; do not spin |
| 413 | body exceeds 16 MiB | split the batch |
| 415 | `Content-Type` is not `application/json` | fix the producer |
| 429 | rate limit or tenant quota | retry with `Retry-After` and jitter |
| 5xx | Ocelli internal failure | retry with backoff |

`401/403` are configuration/security failures, not transient. `429` is
transient by contract but can persist when a tenant quota is full.

## Limits

- Request body: 16 MiB.
- Default ingest rate: 6000 events/minute with a 2000-event burst, per client
  IP (`server.rate_limit.ingest_per_minute` / `ingest_burst`).
- Optional per-tenant event quotas (`tenancy.quotas` /
  `tenancy.max_events_per_tenant`). Once full, ingest returns 429 until
  retention frees rows.
- There is no server-side queue; producers own their durable outbox.

## Dedupe and retention

Stable `id` values are deduplicated per tenant in SQLite and survive restarts.
Dedupe is bounded by retention (default 90 days): replaying an event after its
row has been pruned can be accepted again. Producers should not replay events
older than the configured retention window.

## Health

Wyrmwood (formerly Wyrm) emits `source=wyrm-health`, `event_type=health`; it
is stale after 900 seconds by
default (`health.stale_after_seconds`). A 60-second heartbeat is aligned. The
health contract requires `data.status`; extra backlog fields under
`data.health` are accepted and visible in the API.

## Source names

`wyrm` and `wyrm-ids` are both accepted for the IDS producer. `wyrm` is the
legacy name; it remains in the migration window until a dated deprecation is
announced. New producers should emit `wyrm-ids`.
