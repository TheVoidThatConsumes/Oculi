# Enterprise sensor/Ocelli topology

## Reference split

```
                    ┌──────────────────────────────┐
                    │ Core/distribution switch     │
                    │  SPAN / mirror port          │
                    └──────────────┬───────────────┘
                                   │ mirrored Ethernet (no IP)
                    ┌──────────────▼───────────────┐
                    │ Dedicated capture sensor     │
                    │  mirror NIC: no IP, promisc  │
                    │  Suricata (+ optional Zeek)  │
                    │  local bounded spool         │
                    └──────────────┬───────────────┘
                                   │ mTLS /ingest
                    ┌──────────────▼───────────────┐
                    │ Ocelli management plane      │
                    │ API + Web + Postgres/HA      │
                    │ cases, correlation, retention│
                    └──────────────▲───────────────┘
                                   │ mTLS /ingest
                    ┌──────────────┴───────────────┐
                    │ Wireless sensor (Wyrmwood)   │
                    │  monitor NIC + local spool   │
                    └──────────────────────────────┘
```

- **Ocelli** owns storage, search, correlation, cases, identity, retention,
  UI, and tenancy. It is not a packet-capture appliance.
- **Capture sensor** owns the mirror NIC, Suricata/Zeek, packet loss, local
  buffering, and event normalization.
- **Wireless sensor** owns monitor-mode capture, Wyrmwood producers, and its
  local outbox.
- All sensor-to-Ocelli traffic is mTLS over the management network. Sensors do
  not write the database and Ocelli does not manage sensor interfaces.

For a small single-site deployment, co-location is acceptable. For an
air-gapped/enterprise deployment, separate the capture plane from the
management plane. Ocelli can be HA/failed over without moving packet capture.

## Multi-sensor behavior

Ocelli `/ingest` is already multi-sensor:

- Every event carries `host`; the server does not assume one sensor.
- `source_health` is grouped by `(source, host)` and supports source-specific
  staleness thresholds (`wyrm-health` = 900s).
- Agent tokens can be tenant-scoped; `tenancy` keeps event ids, cases, audits,
  and quotas tenant-local.
- Stable `id` is deduplicated per tenant. It must be unique for the semantic
  event and include the sensor identity if the same logical event can be seen
  at multiple capture points.

### Required sensor identity

Use a stable, human-meaningful `host` per capture point, not an IP:

- `sensor-core-span` (wired mirror)
- `sensor-wifi` (wireless monitor)
- `sensor-edge-01` (remote site)

If one physical host runs two capture roles, give each role a distinct host
label or a distinct `sensor_id`/`capture_interface` in health and events.
Otherwise `source_health` merges them and a dead interface can look healthy
because the other interface is still reporting.

The agent accepts multiple `suricata_eve` entries, each with its own tail
state and optional `sensor_id`:

```json
"suricata_eve": [
  "/var/log/suricata/eve.json",
  {"path": "/var/log/suricata/xfrmi-eve.json",
   "sensor_id": "sensor-vpn-l7"}
]
```

Keep a WireGuard entry only while that capture path is active; a static
`wg0-eve.json` otherwise appears as a permanently stale source. The same
multi-path mechanism supports the main interface, xfrmi/strongSwan, and wg0
side by side when all three are live.

## Event requirements for the split

Every producer should include:

- stable `host` (asset/FQDN or explicit sensor role);
- event-time `timestamp`, synchronized by NTP/PTP;
- stable `id` including host and, for multi-interface sensors, interface;
- `source` (`suricata`, `wyrm-ids`, `wyrm-vpn`, `wyrm-honeypot`,
  `wyrm-health`, `wyrm-rf`);
- source-specific alert metadata (`data.alert.signature`, `category`,
  `severity`, optional `signature_id`);
- entities used by correlation: `data.src_ip`, `dest_ip`, ports, user, MAC,
  BSSID, SSID, channel, community id;
- `wyrm-health` every 60s with `data.status` and, where available,
  outbox/capture counters.

### Correlating Suricata and Wyrmwood across hosts

Do not try to share one event id across Suricata and Wyrmwood. They observe
different planes. Correlate on:

- `community_id` (best when both producers can compute the same flow hash);
- 5-tuple and event-time proximity;
- host/interface/channel/BSSID/SSID;
- shared entities (`src_ip`, `user`, `mac`, `peer`) and alert timing.

Suricata signature IDs and Wyrmwood 910xxx/911xxx/912xxx/913xxx IDs live in
different namespaces; Ocelli stores and displays them as producer metadata.
A cross-source case is built by entity/time correlation, not by forcing a
single ID.

## Ideal placement of SPAN and Suricata

Use a **dedicated capture sensor**, separate from Ocelli:

1. SPAN/mirror at the distribution/core switch.
2. Dedicated mirror NIC with no IP, no routes, no DHCP/IPv6 RA, promiscuous
   mode, NetworkManager unmanaged.
3. Suricata (and optionally Zeek) on that sensor host.
4. Local bounded spool and health telemetry.
5. mTLS to Ocelli over the management network.

Why not the Ocelli host:

- capture is CPU, PCIe, ring-buffer and disk intensive; indexing/query load on
  the same box causes packet loss;
- a compromise of Ocelli/Web would expose the capture plane;
- Ocelli failover/HA should not move NICs or mirror configuration;
- sensor tuning and sensor lifecycle are independent of SIEM retention.

The wireless sensor can share the dedicated capture host only when it has
separate adapters and enough CPU/thermal headroom. Otherwise keep it separate.

## Middle path: second NIC on the existing box, no IP

This is acceptable as a **transitional lab/edge** design, but not as the
airtight end state, unless the box is treated as a dedicated sensor and Ocelli
is moved off it.

Checklist:

- mirror NIC has no IP, no default route, no DHCP, no IPv6 RA, no bridge;
- NetworkManager does not manage it; verify with `ip -details link`;
- promiscuous mode on the mirror NIC; endpoint `wlan0` stays managed and
  non-promiscuous;
- separate Suricata instance/config for the mirror feed; do not mix it with the
  endpoint `wlan0` instance;
- AF_PACKET ring/block sizes, CPU affinity, RSS/IRQ placement, offload settings
  and drop counters monitored;
- mirror port capacity and oversubscription understood; a 1G mirror cannot
  carry a full-duplex 10G segment;
- VLAN tags preserved/stripped consistently; configure Suricata VLAN handling;
- NTP/PTP on the sensor; event timestamps, not ingest time, drive correlation;
- local spool bounded and health reports `outbox_pending`, oldest age, drops;
- Ocelli/DB/Web not competing for the same CPU/disk during capture;
- SPAN sees ciphertext for TLS; full L7 plaintext requires termination,
  keys, or an AP/decrypt mirror. Do not overclaim L7 visibility.

If the existing box must run Ocelli and capture temporarily, use cgroups/CPU
pinning, separate disks, a dedicated mirror NIC, and explicit drop/backlog
alerts. Move Ocelli off before calling the deployment airtight.

## Alignment with Wyrmwood's producer model

The comparison is valid at the producer/platform boundary:

| Plane | Owner |
|---|---|
| Capture | sensor host (SPAN/TAP, wireless monitor) |
| Sensor/detect | Suricata/Zeek/Wyrmwood |
| Transport | mTLS, stable IDs, bounded outbox |
| Platform | Ocelli Postgres/HA, search, cases, retention, identity, UI |
| Trust | internal CA, Vault/HSM, offline-signed updates, air-gap mirror |

It is not a justification for a single-box enterprise deployment, and it does
not make Wyrmwood a second SIEM platform. Wyrmwood stays headless: capture,
normalize, spool, health, deliver. Ocelli owns the platform and UI.

Deployment profiles:

- **Edge/lab:** co-location acceptable; second no-IP mirror NIC allowed; not
  called airtight.
- **Enterprise/air-gapped:** dedicated capture sensor(s), separate Ocelli
  management plane, Postgres/Patroni/Vault/Keycloak, mTLS over the management
  network, sensor-local spools, internal time, offline-signed updates.
