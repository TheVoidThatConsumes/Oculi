# Ocelli

Self-hosted, offline-first SIEM. One binary, two roles.

Ocelli is a lightweight SIEM that follows the suite philosophy: **collect on
the endpoint where traffic is already decrypted, store and analyze on a box
you own, reuse existing parts on-demand, and never phone home.**

## Why Ocelli

Commercial SIEMs (Splunk, Sentinel, QRadar, Falcon, Elastic) deliver
`alert`/`dns`/`http`/`tls`/`ssh`/`flow` events by placing an **agent on the
endpoint** — the OS already decrypted the traffic before the agent sees it.
Ocelli does the same thing, without the pricing, the cloud, or the weight:

- No Wazuh, no OpenSearch, no Elastic, no Splunk, no SaaS.
- SQLite retention (WAL mode), TLS + mTLS, RBAC, a JSON event schema.
- Optional on-demand addons: Suricata, Zeek, rsyslog, Sagan, Sigma, YARA,
  GeoIP, gossamer-suite (with Gossamer Web as the viewer, replacing EveBox).

## The golden rule

**Never sniff WPA2 from a monitor radio.** A monitor-mode interface sees
encrypted 802.11 frames and cannot decrypt them without driver-level WPA
support (which MediaTek `mt76`/`mt7603u` does not expose). Instead, run the
agent where traffic is already plaintext:

1. **On the endpoint** — its own NIC (e.g. a managed `wlan0`) is already
   decrypted by the Wi-Fi driver; Suricata/Zeek there see full IP packets.
2. **On the router/AP bridge** — WPA terminates at the AP, so `br-lan` carries
   plaintext LAN traffic (only if you own the router; optional).

## Install

PyPI-installable, pure-Python, and cross-platform (Linux, macOS, Windows) —
same `Operating System :: OS Independent` stance as the rest of the Gossamer
suite. Certificate generation uses `cryptography`, not the `openssl` CLI, so
there is no platform-specific toolchain.

```bash
pip install ocelli            # installs jsonschema, rfc3339-validator, cryptography
ocelli init --role server      # scaffolds server.json + CA + server cert
ocelli init --role agent       # scaffolds agent.json + agent cert (reuses the CA)
ocelli doctor                  # verify schema + runtime
```

Optional extras reuse suite parts on demand (nothing is a hard dependency):

```bash
pip install ocelli[gossamer]   # pulls gossamer-suite for the supply-chain collector
pip install ocelli[full]       # suricata + sigma + yara + geoip + gossamer
```

## Run (single machine — both roles on one PC)

```bash
ocelli server --config server.json &
ocelli agent  --config agent.json &
```

Then open the bundled dashboard: **`https://127.0.0.1:8443`** (server-TLS,
same-origin — no CORS, nothing sent anywhere). The agent tails
`/var/log/suricata/eve.json` and `/var/log/syslog`, normalizes each event to
the Ocelli envelope, and POSTs it over TLS to `/ingest`. The server stores it
in SQLite and serves the query API + dashboard from the same origin.

### TLS model

- **Web/read endpoints** — plain server-TLS (browser trusts the local CA).
- **Agent → `/ingest`** — server TLS; enable mTLS with `tls.client_auth: true`
  (the agent already presents its client cert when configured).
- No `Access-Control-Allow-Origin` is ever emitted — the dashboard is served
  same-origin, so CORS is unnecessary and absent.

### API

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/` | bundled Gossamer Web dashboard |
| `GET`  | `/health` | liveness + event counts |
| `GET`  | `/counts` | event_type histogram |
| `GET`  | `/events?event_type=alert&limit=100` | query stored events |
| `GET`  | `/gossamer/audit` | gossamer aggregate-report shape (findings + adapted Suricata alerts) for Gossamer Web |
| `POST` | `/ingest` | accept one event or a JSON array |

## Architecture

```
wlan0 → Suricata → eve.json ─┐
rsyslog/journald/auditd/nft ─┼─→ ocelli agent ──(TLS)──▶ ocelli server ──▶ SQLite
gossamer audit --json ───────┘                                      └─▶ Gossamer Web / API
```

- **agent** = collectors (sensors + logs), normalization, shipping.
- **server** = retention (SQLite), validation, query API, and the Web viewer
  (Gossamer Web) — analysis/enrichment/response addons live here.

## Addons (optional, all offline when pre-staged)

| Addon | Role | Sits on |
|---|---|---|
| Suricata | sensor/IDS + eve | agent (plaintext NIC) |
| Zeek | network logs | agent |
| rsyslog / auditd / journald / nft | system + firewall events | agent |
| FIM / SCA / inventory / malware (YARA) | host security | agent |
| Sigma | detection rules | server |
| Sagan | correlation | server |
| GeoIP | enrichment | server |
| SOAR | response (separate) | server |
| gossamer-suite / gossamer-threat-feed | supply-chain intel | server |
| Gossamer Web | viewer (bundled + served same-origin; replaces EveBox) | server |
| Postgres / OpenSearch / S3 / cluster | optional scale | server |

## License

GPL-3.0-or-later.
