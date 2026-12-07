# Cases

Status: first-class case API and persistence implemented; UI pending.
Date: 2026-12-07.

The grouped case view at `GET /api/cases` remains the triage queue. It is not
the case identity. A case is now a stored object with a stable UUID, tenant,
SLA timestamps, linked alerts, observables, comments, evidence, attachments,
and activity.

## Model

`cases` stores:

- `id` as a UUID4
- `tenant`
- `title`, `summary`
- `status`: `open`, `acknowledged`, `investigating`, `resolved`, `closed`
- `severity`, `category`, `assignee`
- `created_by`, `created_at`, `updated_at`
- `acknowledged_at`, `investigating_at`, `resolved_at`, `closed_at`
- `sla_due_at`
- `idempotency_key`
- `legacy_key` for migrated grouped state

`case_alerts` links alert IDs with a `primary` or `related` role.
`case_observables` stores type, value, source, confidence, and first/last seen.

Existing comments, evidence, attachments, and activity tables work with the new
UUID. The old `case_state` table remains for the grouped triage view.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/cases?status=&limit=` | list first-class cases |
| `POST` | `/api/v1/cases` | create a case; idempotent with `idempotency_key` or `Idempotency-Key` |
| `GET` | `/api/v1/cases/<uuid>` | case, linked alerts, observables, activity |
| `POST` | `/api/v1/cases/<uuid>` | update status, assignee, severity, category, summary, title, or SLA |
| `POST` | `/api/v1/cases/<uuid>/observables` | add an observable |

Analysts can use these routes through the `save_search` action; viewers have
read-only access. All mutations are audited.

Example create:

```json
{
  "title": "Credential theft",
  "severity": "HIGH",
  "category": "credential-access",
  "assignee": "alice",
  "alert_ids": ["alert-1", {"id": "alert-2", "role": "related"}],
  "observables": [
    {"type": "ip", "value": "192.0.2.10", "source": "dns"}
  ],
  "sla_due_at": "2026-12-08T00:00:00Z",
  "idempotency_key": "ticket-123"
}
```

Status transitions set the first acknowledgement, investigation, resolution,
and closure timestamps. Reopening a resolved or closed case clears the resolved
and closed timestamps while keeping the acknowledgement time.

## Migration

`backfill_legacy_cases()` groups old `case_state` rows by title, host, and
tenant, not by the old time bucket. It creates one stable case per group and
records `case.backfill` activity. The server runs it at startup; it is
idempotent by `legacy_key`.

## Still pending

- Case UI for creating, linking alerts, observables, SLA display, and queues.
- Merge and split operations for the new object.
- Alert metadata enrichment on link (signature, rule revision, first/last seen).
- Per-tenant SLA policies and escalation jobs.

No release claim is made here.
