# Ocelli normalization contract

Every collector emits the same envelope:

```json
{
  "event_type": "flow",
  "timestamp": "2026-12-01T12:00:00Z",
  "source": "suricata",
  "host": "sensor-1",
  "id": "optional-stable-id",
  "data": {}
}
```

The envelope is validated by `schema/event.schema.json`; known producer
payloads are additionally validated by `ocelli/contracts.py`.

`data` always preserves the source payload. Collectors add common fields so
search, correlation, GeoIP, and the Web views do not need source-specific
queries.

## Common fields

| Field | Meaning |
|---|---|
| `data.src_ip` / `data.dest_ip` | Network endpoints when known |
| `data.src_port` / `data.dest_port` | Numeric ports when known |
| `data.proto` / `data.proto_name` | Transport protocol |
| `data.app_proto` | Application protocol (HTTP, DNS, TLS, …) |
| `data.message` | Human-readable event/alert text |
| `data.program` / `data.pid` | Producing process when known |
| `data.user` | Local/remote user when known |
| `data.file.path` | File path for FIM, SCA, malware |
| `data.alert.signature` | Alert signature/rule title |
| `data.alert.category` | Alert category |
| `data.alert.severity` | Numeric 1 (critical) … 5 (info) |
| `data.alert.signature_id` | Source signature/rule ID when known |
| `data.query` / `data.dns.query` | DNS query name |
| `data.http.hostname` / `data.http.url` | HTTP host and URL |
| `data.tls.sni` | TLS server name |

Source timestamps are converted to RFC3339 UTC when the source provides one.
Periodic collectors use collection time.

## Source mapping

### Suricata

- Top-level `src_ip`, `dest_ip`, `src_port`, `dest_port` are preserved.
- Numeric `proto` is preserved and `proto_name` is added.
- `dns.query` (list) becomes a string plus `dns.query_records` and
  `dns.answers`.
- `http_hostname/http_url/http_method/http_user_agent` are mirrored to
  `hostname/url/method/user_agent`.
- `alert` is preserved; `message` is the alert signature.
- `fileinfo` is mirrored to `file`.

### Zeek

- `id.orig_h` → `src_ip`, `id.resp_h` → `dest_ip`.
- `id.orig_p` → `src_port`, `id.resp_p` → `dest_port`.
- `query` → `query` and `dns.query`.
- `host`, `uri`, `method`, `user_agent` → `http.*`.
- `server_name` → `sni` and `tls.sni`.

### syslog

- RFC3164 prefix parsing yields `program`, `pid`, `syslog_host`, and the
  message body.
- `from <IPv4>` in sshd/sudo text yields `src_ip`.
- The event timestamp uses the parsed syslog time with the current year
  (previous year for a future December/January rollover).

### journald

- `MESSAGE` → `message`; `SYSLOG_IDENTIFIER`/`_COMM`/`UNIT` → `program`;
  `_PID` → `pid`; `_HOSTNAME` → `hostname`.
- `__REALTIME_TIMESTAMP` is used for the event timestamp.

### auditd

- `type=`, `pid=`, `uid=`, `comm=`, `exe=`, `key=`, and other key/value
  fields are preserved.
- `comm` → `program`; `uid` → `user`; `audit(<epoch>:...)` supplies the
  event timestamp.

### nftables

- Syslog prefix fields are preserved.
- `SRC`/`DST`/`SPT`/`DPT`/`PROTO` → `src_ip`/`dest_ip`/`src_port`/
  `dest_port`/`proto`.

### FIM / SCA

- `file.path`, `message`, and the original `path` are present.
- `change` is `added`, `modified`, or `removed` for FIM.
- `check` carries the configured path/issue/expected/actual for SCA.

### inventory / malware

- Inventory carries OS/system/release/machine/python/hostname.
- Malware carries `path`, `rules`, `file.path`, and a message.

## Wyrmwood producers (formerly Wyrm)

Wyrmwood is the edge sensor. The event source values intentionally keep the
`wyrm-*` prefix for compatibility; nothing on the Ocelli boundary is renamed.

- `wyrm`, `wyrm-ids`: alert with signature/category/severity.
- `wyrm-vpn`: alert with `data.vpn.event` plus alert metadata.
- `wyrm-honeypot`: alert with `data.honeypot` required fields; captured
  payload/credential/private-key fields are rejected.
- `wyrm-health`: health with `data.status` and optional health details.
- `wyrm-devices`: inventory with `data.device` (MAC, AP/client kind, vendor,
  SSIDs, channels, PMF, signal, counters). `entities.mac` is always set;
  AP observations also set `entities.bssid`.
- `wyrm-rf`: alert with `data.alert.category=rf` and aggregate `data.rf`
  metrics (`channel_congestion`, `noise_anomaly`, `frame_visibility_drop`,
  `jamming_suspected`). MAC/BSSID/SSID, payload, credentials, keys, cookies,
  and session material are rejected.

Unknown sources are accepted at the envelope level; they do not get a
source-specific contract.
