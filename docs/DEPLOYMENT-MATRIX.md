# Deployment and failure matrix

Status: current matrix, 2026-12-07.
Machine-readable copy: [`deployment-matrix.json`](deployment-matrix.json).

Scope is same-LAN, offline-first only. There is no public relay, VPS, paid
ingress, cloud dependency, or cross-network native VPN claim.

## Modes

| Mode | Status | Owner | Expected behavior | Evidence |
|---|---|---|---|---|
| Bundled local | Partial | Joint | Wyrmwood, Oculi, and Web on one gateway. Missing one-command installer. | `Wyrmwood boundary design` |
| Headless | Partial | Joint | Wyrmwood and Oculi without Web. Ingest, API, and local detection continue. Not packaged as a mode. | `Wyrmwood boundary design`, `docs/REFERENCE.md` |
| Sensor-only | Implemented | Wyrmwood | Local JSONL, EVE, report, and outbox output. Not independently exercised by Oculi. | Wyrmwood `02aa31b` |
| Split private LAN | Not validated | Joint | Private LAN or WireGuard only. No chaos or failover test has validated it. | `Wyrmwood boundary design` |
| Tablet | Blocked | Joint | Profile issuance through Oculi and same-LAN import. mDNS responder exists at Wyrmwood `8061ae1` but the live sensor is 0.2.0 and not deployed. | `Wyrmwood boundary design`, `lifecycle verification` |

## Failure behavior

| Failure | Status | Owner | Expected behavior | Gap |
|---|---|---|---|---|
| Wyrmwood down | Partial | Joint | No new edge events; Oculi retains history; Wyrmwood buffers. | Split LAN not validated. |
| Oculi down | Partial | Joint | Wyrmwood captures and buffers in the outbox. | Same-host buffer/drain drill passed 2026-12-12; split-LAN failover not tested. |
| Web down | Partial | Joint | Ingest, API, and local detection continue. | Simulated 2026-12-12: with `web.enabled=false` the Web port was absent while health stayed `200` and authenticated ingest returned `{"accepted":1}`. Not packaged as a mode. |
| VPN down | Partial | Joint | Remote UI unavailable; local IDS and honeypot continue. | No cross-network VPN claim. |
| DNS/mDNS down | Partial | Joint | Client resolution of `wyrm.local` fails; local capture and detection continue. Profile issue still emits a `.local` endpoint because `local_name()` does not depend on resolution; `409` applies only when no stable endpoint is configured. | No full failover drill. |
| Outbox blocked | Designed | Wyrmwood | Bounded retry, backoff, and visible pending/blocked/dead/dropped counters. | Oculi does not render the full outbox state. |
| Disk full | Designed | Joint | Bounded spool and retention; visible pressure; no silent loss. | Isolated tmpfs drill 2026-12-12: 427 accepted = 427 stored, server and `/health` stayed up, recovery after space was freed. The initial ENOSPC request dropped the connection; after the fix it returns `507` with a JSON error. |
| Clock skew | Designed | Joint | Bounded timestamp and TLS behavior; skew visible to operators. | No drill evidence. |
| Certificate expiry | Designed | Joint | Expiry visible; rotation does not silently break ingest. | Disposable drill 2026-12-12: an expired CA-signed listener cert was rejected by the client (`curl` exit 60, "certificate has expired"); after `oculi tls rotate` the same probe returned `200`. |

## Drills still required

- [x] Stop Oculi; confirm Wyrmwood buffers and recovers. **Passed
  2026-12-12** on `8b2d051`: with Oculi stopped, capture stayed active and
  `outbox_pending` rose 0 -> 7 (oldest 89s), with `dropped_total=0`,
  `dead=0`, `blocked=0`. After restart, `pending` drained to 0 and
  `accepted` rose 33481 -> 33494.
- [x] Stop Wyrmwood; confirm Oculi retains history and the outbox drains.
  **Passed 2026-12-14**: the package reinstall kept Wyrmwood down long enough
  to build a real backlog. The outbox reached 838 pending, then drained to 0
  (`accepted` 40786) with `dead=0`, `blocked=0`, and `dropped_total=0`.
  Oculi stayed healthy on both listeners throughout. An earlier 3-second
  stop/start on 2026-12-13 was clean but too short to demonstrate buffering.
- [x] Stop Web; confirm ingest and API continue. **Passed 2026-12-12** via a
  disposable `web.enabled=false` instance: no Web listener, `/health` 200,
  authenticated ingest 200.
- [x] Break DNS/mDNS; confirm client resolution fails and local IDS
  continues. **Passed 2026-12-14** (operator-run as root): DNS was blocked
  with an nft drop on 53/5353 and restored. `wyrmd` capture and detector
  stayed active with continuous watchdog logs, and the outbox afterward was
  0 pending, 0 dead, 0 blocked. The mDNS leg is not measurable in the current environment
  because `wyrm.local` already did not resolve; no `409` is expected while a
  stable endpoint is configured.
- [x] Block the outbox; confirm the UI shows a blocked sensor, not a green
  one. **Passed 2026-12-12** at the rendering level: the real Wyrmwood view
  rendered a health snapshot with `blocked=true, dead=2` as a `Critical`
  verdict, a `bad` Fleet & Ingest lane, “Outbox is blocked”, and “2 dead
  deliveries”. The producer-side `503` stub drill also passed. This is not a
  live blocked outbox.
- [x] Fill the disk; confirm bounded spooling and visible pressure. **Passed
  2026-12-12** on an isolated 8 MB tmpfs: 427 events accepted and 427 stored,
  `/health` stayed 200, the server survived, and it recovered after space was
  freed. The overflowing request first dropped the connection; after the fix
  it returns `507` with a JSON error.
- [x] Expire and rotate the listener certificate; confirm recovery. **Passed
  2026-12-12** on a disposable config: expired cert rejected, then `200`
  after `oculi tls rotate`.

Split private LAN was additionally exercised as a **structural simulation**:
two isolated network namespaces on separate subnets joined by a veth link,
with Oculi in one segment and a client in the other. Cross-segment `/health`
and authenticated ingest both returned `200`, and both failed (`000`) when the
route was removed. This is not hardware validation, so the mode stays
`not_validated`. The tablet mode stays `blocked`/unvalidated pending a fresh
sheet and hardware reconnection.
