# Metadata confidentiality boundary

Status: current behavior, 2026-12-14.

Oculi encrypts the event payload with per-tenant envelope encryption, but a
searchable projection is stored in clear text. This document states exactly
what stays clear so producers and operators do not assume more protection than
exists.

## What stays clear

`oculi/envelope.py::extract_metadata()` copies an explicit allowlist
(`_META_PATHS`) from each event:

- Envelope: `event_id`, `event_type`, `source`, `host`, `sensor_id`, `ts`,
  `severity`, `tenant`.
- Network: source/destination IP and port, protocol, application,
  `community_id`, GeoIP country codes and names.
- Names and content hints: DNS query, HTTP host/URL/method, TLS SNI, JA3,
  file path and hashes, user, process and parent process, message.
- Detection context: alert signature/id/category/severity, rule, action,
  status, VPN/honeypot/RF fields, WiFi BSSID/vendor/MACs, device
  MAC/kind/vendor/SSID/stability.

The payload itself is not in this projection, and the allowlist is deliberate:
new event fields do not become clear automatically.

## What this means

- Anyone who can read the database, a backup, or a query result can see the
  metadata above without any key. That includes IP addresses, domain names,
  URLs, SNI, usernames, process names, file paths, and WiFi identifiers.
- `oculi/sanitize.py` only replaces control characters that would break JSON
  or terminals. It does **not** redact passwords, tokens, or PII.
- Metadata is retained with the event for the configured retention period
  (90 days by default) and appears in exports and the Web UI.
- Encryption protects message bodies and any field outside the allowlist, not
  the metadata listed above.

## Producer obligations

Do not put PSKs, bearer tokens, passwords, private keys, or raw personal data
into fields that appear in the projection. In particular, do not repurpose
`data.message`, `data.user`, `data.path`, `data.dns.query`, `data.http.url`,
`data.tls.sni`, or the device/WiFi fields for secrets. Wyrmwood and other
producers are told this at the boundary.

## Operator guidance

- Restrict access to the database, backups, and the state directory
  (`0700`/`0600`).
- Treat backups as sensitive as the live database.
- If metadata must be less sensitive, configure a redaction/retention policy
  at the producer or in a future Oculi policy layer; silently dropping fields
  would break hunting and correlation.

## Deduplication and retention

Event deduplication uses the stable `id` (tenant-scoped unique index). It only
survives while the event is retained: a producer replaying an event after the
retention window cannot be deduplicated. Keep producer replay windows
(`outbox_replay_max_days` on Wyrmwood) below Oculi's retention period. When
Wyrmwood exposes `thresholds.outbox_replay_max_days`, the edge console warns if
it exceeds Oculi's configured retention.

`ingest.strict_sources` (a list, default empty) rejects events from those
sources when they lack a stable `id` or a declared `schema_version`.
`ingest.strict_contracts` (default `false`) applies the same rule to every
source and also enforces the source registry.

Prefer the scoped form: on this deployment only the Wyrm sources satisfy the
contract (rsyslog, journald, auditd, sigma, fim and inventory send neither
`id` nor `schema_version`), so a global strict mode would reject most events.
The live server scopes it to the Wyrm sources. Wyrmwood's enqueue validation
(`64ff4b9`) is the producer-side prerequisite and is deployed.

List views and CSV exports mask the fields above (registrable domain, URL
origin, initial-only user, OUI-only MAC, basename); the event detail keeps full
values for authorized users. A tenant-configurable masking policy and a
metadata redaction job are still future work.

## Masking policy

Display and export masking is server-configured:

```json
"privacy": {
  "metadata_masking": "standard",
  "tenants": {"tenant-a": "off"}
}
```

`standard` masks the fields above in lists and CSV exports; `off` shows raw
values for that tenant. The event detail keeps full values either way for
authorized users. Invalid values fall back to `standard`.

A metadata **redaction** job is available:

```bash
# dry run (default); reads the storage backend from the Oculi config
python scripts/redact_metadata.py --config /etc/oculi/server.json --days 14

# real run: a verified state archive and the explicit token are required
python scripts/redact_metadata.py --config /etc/oculi/server.json --days 14 \
  --backup /var/backups/wyrm-state-YYYY-MM-DD.tgz --confirm REDACT
```

Set `privacy.metadata_retention_days` to make the day count the default. The
job keeps identity/index fields (`id`, tenant, timestamp, type, source, host,
sensor), rewrites the sensitive dimensions, commits in bounded batches, and
writes one audit entry per batch.

For the recurring run, use the wrapper instead of the job directly:

```bash
python scripts/redact_metadata_daily.py --config /etc/oculi/server.json
```

It takes a consistent SQLite copy through the backup API, archives it
(`<state>/redaction-backups/events-*.tar.gz`, latest 7 kept), and passes it to
the job, which refuses a real run without a verified backup. The first
confirmed run on 2026-12-15 redacted 13,407 events in 29 audited batches;
identity fields were verified identical against the pre-run backup and every
remaining payload parsed as JSON. A systemd user timer
(`oculi-redact.timer`, daily, persistent) runs it with lingering enabled.

PostgreSQL is supported through the same script: it rewrites `payload_meta`
per tenant (`--tenant` or every tenant visible to the connecting role). The
sealed `payload_enc` is deliberately left untouched, so this reduces the clear
projection but is not full erasure for anyone holding the tenant key.

A 2026-12-16 drill on a throwaway PostgreSQL instance (25 events older than
the window plus one recent event) redacted the 25 old rows: `src_ip`,
`dst_ip` and `dns_query` were masked in `payload_meta`, the recent event was
untouched, one `privacy_redact` audit entry was written, and the sealed
payload still decrypted to the original values. Reduced exposure, not
erasure, confirmed end to end.
