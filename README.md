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
pip install ocelli            # includes the vendored Web dashboard snapshot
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


Then open the bundled dashboard: **`http://localhost:7777`** (loopback HTTP,
no certificate warning). The agent/API listener remains
`https://127.0.0.1:6969` for local agents and remote clients. The agent tails
`/var/log/suricata/eve.json` and `/var/log/syslog`, normalizes each event to
the Ocelli envelope, and POSTs it over TLS to `/ingest`. The server stores it
in SQLite and serves the query API + dashboard from the same origin.


### Users and auth

`ocelli init --role server` creates a first `admin` user and prints a generated
password once, so a fresh install is never unauthenticated. Browser sessions
use a host-only HttpOnly cookie; agents and integrations use persistent Bearer
tokens:

```bash
ocelli user add  --username admin --role admin     # add another user
ocelli user token --username agent                 # persistent token (role agent)
ocelli user list
ocelli user passwd --username admin
```

Put the agent token in `agent.json` as `"auth_token": "…"`. The dashboard shows
a sign-in panel on the first 401; `Ctrl-C`/restart invalidates browser sessions,
not persistent tokens.

The dashboard's canonical origin is `http://localhost:7777`. The session
cookie is host-only and is not sent to `localhost:<other-port>` or
`127.0.0.1:<other-port>` services, which is the shared/multi-user default. Other
loopback names redirect to the canonical host. Shared hosts therefore need no
CA or TLS setup for the local dashboard; stronger transport is available with
an SSH tunnel.

### Detection and correlation

The server evaluates events at ingest and stores generated alerts like any
other event. Three rule forms are supported in JSON under
`correlation.rules_dir`:

```json
{"id": "SSH-BRUTE", "type": "threshold", "severity": "HIGH",
 "match": {"event_type": "syslog",
           "all": [{"field": "data.message", "contains": "Failed password"}]},
 "threshold": {"count": 5, "window_seconds": 300, "group_by": "data.src_ip"}}
```

```json
{"id": "SCAN-THEN-EXPLOIT", "type": "sequence", "severity": "CRITICAL",
 "sequence": [
   {"event_type": "alert", "all": [{"field": "data.alert.signature", "contains": "SCAN"}]},
   {"event_type": "alert", "all": [{"field": "data.alert.signature", "contains": "EXPLOIT"}]}
 ],
 "window_seconds": 600, "group_by": "data.src_ip"}
```

Plain `match` rules fire per event; stateful rules use each event's RFC3339
timestamp (falling back to evaluation time), and throttle after firing. Sigma
rules are loaded from `rules.sigma_dir` plus the bundled rules; the supported
condition subset includes `and`, `or`, `not`, parentheses, and
`N of prefix*`/`all of them`.

### Durability and operations

- **Agent spool** — batches that cannot reach the server are written to
  `spool_dir` as `0600` JSON files (bounded by `spool_max_bytes`) and replayed
  oldest-first after recovery. Spool-full is backpressure, not data loss.
- **Tail checkpoints** — file collectors persist inode/offset under
  `tail_state_dir`, so an agent restart resumes instead of dropping lines.
- **Heartbeat** — every `heartbeat_interval` seconds the agent emits
  `event_type=health`, `source=ocelli-agent`, including spool/queue depth. The
  server marks sources stale using per-source thresholds.
- **Backup / restore** — `ocelli backup --config server.json` writes a
  consistent online SQLite backup (`0600`). Stop the server, then
  `ocelli restore --config server.json --from backup.db --yes`.
- **Retention** — `storage.retention_days` is enforced every five minutes with
  a WAL checkpoint; `storage.vacuum_interval_days` reclaims deleted pages
  periodically (`0` disables VACUUM).
- **Cases** — alerts are grouped by signature + host inside
  `cases.window_seconds` (default 86400, `0` = all retained alerts). Case
  status/assignee/note updates are admin/analyst actions and are audited.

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

The local Web listener is loopback HTTP specifically so a browser never has to
trust a private CA. This is the same default model used by Kibana and Grafana;
browsers treat loopback as a secure context for Web APIs
(https://web.dev/articles/when-to-use-local-https). The trade-off is that HTTP
cookies are not isolated by port (RFC 6265), so use this default on a
single-user/trusted host. Shared or multi-user hosts should use HTTPS. The
loopback handler validates `Host`, `Origin`, and `Sec-Fetch-Site`, and rejects
event ingest; those are the DNS-rebinding and CSRF controls recommended for
localhost services (https://github.blog/security/application-security/localhost-dangers-cors-and-dns-rebinding/).

The agent/API listener is TLS by default (`ca.crt` / `server.crt` /
`server.key`). HSTS is **off** by default: it is host-scoped and ignores ports,
so enabling it while the local Web is HTTP on the same host would force the
Web port to HTTPS. `tls.hsts` is opt-in for a TLS-only remote deployment and is
rejected when `http_listen` is active.

If you expose the Web UI remotely, or use a browser against the TLS listener,
trust **the current CA**:

```bash
ocelli tls fingerprint --config server.json
ocelli tls trust --config server.json
```

The `trust` command replaces any older `Ocelli Local CA` entry in the user NSS
stores and verifies the fingerprint after import. Firefox must be fully quit
and reopened to reload NSS. Adding a CA under the same nickname does not
replace an older one; the command deletes the old entries first.

```bash
# Check the CA you are about to trust.
openssl x509 -in ~/.config/ocelli/ca.crt -noout -subject -fingerprint -sha256

# Update every NSS store used on this machine (repeat for each Firefox profile).
for db in "$HOME/.pki/nssdb" "$HOME/.mozilla/firefox"/*; do
  [ -f "$db/cert9.db" ] || continue
  certutil -D -d "sql:$db" -n "Ocelli Local CA" 2>/dev/null || true
  certutil -A -d "sql:$db" -n "Ocelli Local CA" -t "C,," -i ~/.config/ocelli/ca.crt || true
done
```

For command-line clients that use the system bundle, replace the installed
copy instead of leaving a stale CA around:

```bash
sudo cp ~/.config/ocelli/ca.crt /usr/local/share/ca-certificates/ocelli.crt
sudo update-ca-certificates --fresh
```

A `SEC_ERROR_BAD_SIGNATURE` warning means Firefox is checking the server
certificate against a **different** Ocelli CA. Do not add a permanent
exception; verify the fingerprint and replace the stale trust entry.


### TLS model

- **Local Web** — loopback HTTP on `http_listen` (default
  `127.0.0.1:7777`, opened as `localhost:7777`); no browser trust
  required. The canonical hostname matters: cookies are host-only, so another
  service on `localhost:<other-port>` or `127.0.0.1:<other-port>` cannot
  receive the Ocelli session cookie. Requests on other loopback names are
  redirected to the canonical host. This is the default for both single-user
  and shared/multi-user hosts; no TLS or CA setup is needed for the local
  dashboard. If a browser cannot resolve `*.localhost`, set
  `web.canonical_host` to `localhost` (less cookie isolation) or `""`
  (disable the redirect).
- **Agent/API TLS listener** — server-TLS on `listen` (default
  `127.0.0.1:6969`); serves only `/ingest`, `/health`, and `/auth/me`. It does
  **not** serve the dashboard or analyst APIs.
- **Remote dashboard** — use an SSH tunnel to the loopback HTTP port
  (`ssh -L 7777:127.0.0.1:7777 host`), not public HTTP. The TLS listener is not
  a Web surface.
- **Agent → `/ingest`** — server TLS; enable mTLS with `tls.client_auth: true`
  (the agent already presents its client cert when configured).
- CORS is off by default because the dashboard is served same-origin. A
  deliberate cross-origin deployment must set `server.cors` to an exact list
  of origins; wildcard CORS is refused.

Listener guardrails:

- **7777 (dashboard HTTP)** — must bind loopback; validates `Host`,
  `Origin`, and `Sec-Fetch-Site`; uses HttpOnly + SameSite=Strict cookies;
  rejects `/ingest`; sets CSP/frame/referrer/no-sniff headers; rate-limits
  requests and logins; never emits HSTS. Remote access is via SSH tunnel, not
  a public HTTP bind.
- **6969 (agent HTTPS)** — TLS 1.2+; serves only `/ingest`, `/health`, and
  `/auth/me`; requires `Content-Type: application/json` for ingest; requires
  an ingest-capable bearer token; optionally requires mTLS with
  `tls.client_auth: true`; no dashboard, static assets, or analyst APIs. A
  non-loopback bind requires TLS and authentication unless
  `server.allow_insecure_remote` is explicitly set for a TLS-terminating
  proxy.
- Both listeners share the request/ingest rate limits, body cap, schema and
  per-source contract validation, audit logging, and stable-ID dedupe.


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
| `GET` | `/api/status` | counts, source health/staleness, ingest quality |
| `GET` | `/api/cases?window_seconds=` | grouped alert cases (bounded window) |
| `POST` | `/api/cases/<id>` | case status/assignee/note (audited) |
| `GET` | `/api/audit?limit=` | audit trail (admin only) |


## Web viewer

The **Gossamer Web** dashboard belongs to the gossamer-suite; Ocelli *consumes*
it and ships a synced release snapshot under `ocelli/web` so a normal
`pip install ocelli` always has a working UI. Ocelli resolves the Web directory
in this order:

1. `web.dir` in the server config
2. `OCELLI_WEB_DIR` environment variable
3. the installed **`gossamer-web`** package (`gossamer_web.WEB_DIR`)
4. a legacy installed `gossamer` package's sibling `web/`
5. a `gossamer-suite/packages/gossamer-web` source checkout (development)
6. the vendored `ocelli/web` fallback

The vendored copy is a release artifact, not a divergent UI fork: update it from
the shared assets when the suite changes. To override it with a live suite
checkout, install the local assets package
(`pip install -e gossamer-suite/packages/gossamer-web`) or set `web.dir`.
Do **not** install the unrelated PyPI `gossamer-web` project; it is a different
package with a similar name. Ocelli uses Web to visualize its SIEM findings
(its own tab), separate from the suite's Supply Chain aggregation.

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
| GeoIP | enrichment | server |
| gossamer-suite / gossamer-threat-feed | supply-chain intel | server |
| Gossamer Web | bundled Web dashboard (SIEM tab) | server |

Ocelli is deliberately single-node SQLite. Postgres, OpenSearch, S3, and
cluster backends are **not implemented**; SOAR is a separate product, not an
Ocelli module.



## Audit notes

The 2026-12-02 audit, the fixed findings, the 69-product comparison set, and
the honest remaining gaps are in [`docs/AUDIT.md`](docs/AUDIT.md).

## License

GPL-3.0-or-later.
