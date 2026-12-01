# Ocelli

Ocelli is a lightweight, self-hosted SIEM that follows the Gossamer philosophy in its own right: **it collects on
the endpoint where traffic is already decrypted, stores and analyzes on a box
you own, reuse existing parts on-demand, and never phones home.**


## Why Ocelli

Commercial SIEMs (Splunk, Sentinel, QRadar, Falcon, Elastic) deliver
`alert`/`dns`/`http`/`tls`/`ssh`/`flow` events by placing an **agent on the
endpoint**, so the OS already decrypts the traffic before the agent sees it.
Ocelli does the same thing, without the pricing, the cloud, or the weight:

- No Wazuh, no OpenSearch, no Elastic, no Splunk, no SaaS.
- SQLite retention (WAL mode), TLS + mTLS, session RBAC, correlation->alerts, free-text search, SSE push, and a JSON event schema (SIEM event types only — no supply-chain `finding` type).
- Essential (albeit optional) addons: Suricata, Zeek, rsyslog, Sagan, Sigma, YARA, GeoIP
- Bundled **Gossamer Web**: one dashboard skeleton with two tabs — **SIEM** (this server's `/events` + `/stream`) and **Supply Chain** (loads Gossamer-suite reports). Ocelli itself is SIEM-only and does not surface supply-chain findings; the Supply Chain tab consumes reports produced by gossamer-suite tools.


## Install

PyPI-installable, pure-Python, and cross-platform (Linux, macOS, Windows). Certificate generation uses `cryptography`, not the `openssl` CLI, so
there is no platform-specific toolchain.

```bash
pip install ocelli            # + gossamer-web (the Web UI assets), cryptography, …
ocelli init --role server      # scaffolds server.json + CA + server cert
ocelli init --role agent       # scaffolds agent.json + agent cert (reuses the CA)
ocelli doctor                  # verify schema + runtime
```

Optional extras reuse suite parts on demand (nothing is a hard dependency):

```bash
pip install ocelli[full]   # all detection add-ons (suricata/sigma/yara/geoip)
# Gossamer Web's Supply Chain tab loads reports produced separately by gossamer-suite.
```

## Run (single machine)

```bash
ocelli server --config server.json &
ocelli agent  --config agent.json &
```
*(run agent on other client machines as well if you have more than one to monitor)*


Then open the bundled dashboard: **`https://127.0.0.1:8443`** (server-TLS,
same-origin). The agent tails
`/var/log/suricata/eve.json` and `/var/log/syslog`, normalizes each event to
the Ocelli envelope, and POSTs it over TLS to `/ingest`. The server stores it
in SQLite and serves the query API + dashboard from the same origin.


### Users and auth

Auth is **on as soon as a user exists** (or `auth.rbac: true`). Browser sessions
use an HttpOnly cookie; agents and integrations use persistent Bearer tokens:

```bash
ocelli user add  --username admin --role admin     # prompts for a password
ocelli user token --username agent                 # persistent token (role agent)
ocelli user list
ocelli user passwd --username admin
```

Put the agent token in `agent.json` as `"auth_token": "…"`. The dashboard shows
a sign-in panel on the first 401; `Ctrl-C`/restart invalidates browser sessions,
not persistent tokens.

### Hunting, alert triage, SBOMs

- Hunting supports free-text plus field/operator/value conditions and **saved
  hunts** (stored via `/api/objects`, type `hunt`).
- Click an alert row to **acknowledge / assign / close** it; state is stored per
  event in SQLite (`alert_state`).
- Supply-chain reports are stored server-side. Import a CycloneDX/SPDX SBOM
  directly; the Dependencies view renders its packages and can diff two stored
  reports (added, removed, upgraded/downgraded, severity changes):

```bash
ocelli report import --file sbom.json --config server.json
ocelli report list --config server.json
```

- Settings & health shows per-collector last-seen, persistent ingest
  accepted/rejected counters, and the last 500 rejected events with validation
  errors. Rejected batches also generate a throttled `data-quality` alert.
- Login failures are rate-limited (5 per 5 minutes per IP/username → 429 with
  `Retry-After`).

### Run as a user service (Linux, survives logout/reboot)

The bundled units assume an install at `~/.local/share/ocelli-venv` and config
in `~/.config/ocelli`:

```bash
mkdir -p ~/.config/systemd/user
cp systemd/user/*.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now ocelli-server ocelli-agent
loginctl enable-linger "$USER"        # already done on most desktops
```

`journalctl --user -u ocelli-server -u ocelli-agent -f` follows both.

### TLS trust

TLS is on by default (`ca.crt` / `server.crt` / `server.key`). To avoid a
browser warning, add the CA to your user trust store once:

```bash
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Ocelli Local CA" -i ~/.config/ocelli/ca.crt
```


### TLS model

- **Web/read endpoints** — plain server-TLS (browser trusts the local CA).
- **Agent → `/ingest`** — server TLS; enable mTLS with `tls.client_auth: true`
  (the agent already presents its client cert when configured).
- No `Access-Control-Allow-Origin` is ever emittedb as the dashboard is served same-origin.


### GeoIP (optional, offline after fetch)

```bash
ocelli geoip fetch   # downloads the free DB-IP country MMDB (CC BY 4.0, no key)
```

Sets `enrichment.geoip_db` (default `~/.config/ocelli/GeoLite2-Country.mmdb`); the
server then annotates public `src_ip`/`dest_ip` with country at ingest. Explicit
fetch only — nothing is downloaded automatically.

### API

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/` | bundled Gossamer Web dashboard |
| `GET`  | `/health` | liveness + event counts |
| `GET`  | `/counts` | event_type histogram |
| `GET`  | `/events?event_type=&source=&host=&since=&until=&q=&limit=` | query events (free-text `q`, time range) |
| `GET`  | `/stream` | Server-Sent Events push |
| `POST` | `/ingest` | accept one event or a JSON array (runs correlation -> generated alerts) |
| `POST` | `/auth/login` · `/auth/logout` | session token (RBAC when users configured) |
| `GET/POST/DELETE` | `/api/searches` | saved searches |


## Web viewer

The **Gossamer Web** dashboard belongs to the gossamer-suite; Ocelli *consumes* it
(single source of truth, no fork). Ocelli resolves the Web directory in this order:

1. `web.dir` in the server config
2. `OCELLI_WEB_DIR` environment variable
3. the installed **`gossamer-web`** package (`gossamer_web.WEB_DIR`)
4. a legacy installed `gossamer` package's sibling `web/`
5. a `gossamer-suite/packages/gossamer-web` source checkout (development)
6. a local fallback `ocelli/web` (only if present)

`gossamer-web` is an assets-only package (dashboard + static files), so
`pip install ocelli` pulls the UI **without** the gossamer-suite CLI or any
suite member. Until it is on PyPI, install it from a suite checkout:
`pip install gossamer-suite/packages/gossamer-web`. Ocelli uses Web to visualize its SIEM findings (its own tab),
separate from the suite's Supply Chain aggregation.

## Architecture

```
wlan0 → Suricata → eve.json ─┐
rsyslog/journald/auditd/nft ─┼─→ ocelli agent ──(TLS)──▶ ocelli server ──▶ SQLite
                              └─▶ Gossamer Web (SIEM tab) / API
```

- **agent** = collectors (sensors + logs), normalization, shipping.
- **server** = retention (SQLite), validation, query API, and the Web viewer
  (Gossamer Web) — analysis/enrichment/response addons live here.

### Collectors (agent)

All optional, all degrade gracefully (a missing tool/file/dependency yields no
events, not a crash):

| Kind | Collector | What it ingests |
|---|---|---|
| continuous | Suricata | `eve.json` (alert/dns/http/tls/ssh/flow) |
| continuous | rsyslog | syslog text |
| continuous | Zeek | `conn/dns/http/ssl/ssh` logs → flow/dns/http/tls/ssh |
| continuous | journald | systemd journal (Linux only) |
| continuous | auditd | audit log (Linux only) |
| continuous | nft | nftables drop lines from syslog (Linux only) |
| periodic | FIM | file-integrity (hash diff against a path-scoped baseline) |
| periodic | SCA | security config assessment (file existence/mode) |
| periodic | inventory | OS + host + Python identity |
| periodic | malware | YARA scan over watched paths |

Continuous log collectors accept optional noise filters in `agent.json`:
`rsyslog_include` / `journald_include` and `rsyslog_exclude` / `journald_exclude`
(case-insensitive regex over the line, `MESSAGE`, unit or comm) plus
`journald_max_priority` (0 emerg … 7 debug). Without them, every syslog/journal
line is shipped. A bad unit that logs bare strings can be excluded by unit name.


## Addons (most optional, all offline when pre-staged)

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
| Gossamer Web | bundled 2-tab dashboard (SIEM + Supply Chain) | server |
| Postgres / OpenSearch / S3 / cluster | optional scale | server |



## License

GPL-3.0-or-later.
