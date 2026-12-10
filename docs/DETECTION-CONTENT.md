# Detection content and analytics

Ocelli ships an original, offline detection pack.  It does not silently import
third-party rule text; external Sigma rules can be added through
`correlation.sigma_dir` after reviewing their license and field mappings.

## Pack contents

The bundle contains three complementary layers:

| Layer | Location | Purpose |
|---|---|---|
| Sigma rules | `ocelli/rules/sigma/` | Per-event and stateful detection over normalized events |
| Correlation rules | `ocelli/rules/correlate/` | Threshold and ordered multi-event behavior |
| Auditd watches | `ocelli/rules/auditd/` | Low-volume Linux telemetry for persistence and credential access |

The initial pack covered SSH, auditd account creation, FIM on sensitive files,
web probes/SQLi, DNS length, VPN failures, wireless deauth/rogue AP/RF jamming,
honeypots, and YARA.  The expanded pack adds:

- Linux persistence: cron, systemd services/timers/generators, SSH
  `authorized_keys`, `ld.so.preload`, shell profiles, rc/local init scripts,
  XDG autostart, account/PAM files
- Linux execution and defense evasion: reverse/bind shells, download-and-exec,
  encoded payload execution, log/history tampering, auditd disable, firewall
  flush/disable, kernel modules from temporary paths, setuid/setgid/capability
  changes, timestamp manipulation
- Credential access and discovery: shadow/sudoers/SSH directory access,
  private-key access, account-file enumeration, network-scanner execution
- Web and network: path traversal, command injection, Log4Shell JNDI probes,
  web-shell paths, long DNS TXT queries, large outbound transfers
- Spray detection: one source failing SSH for more than five distinct users in
  five minutes
- Multi-stage correlation: SSH success after failures, web probe then SQLi,
  scan then exploit, wireless deauth then rogue AP

Run the headless replay to see what the pack does against stored data:

```bash
ocelli rules test --config server.json --limit 20000
ocelli rules test --config server.json --limit 20000 --json
# Streaming backtest over all retained events, with bounded memory:
ocelli rules test --config server.json --limit 0 --batch-size 2000 --json
```

`--limit 0` streams until the retained dataset is exhausted.  Run it against
a read replica or exported copy for a multi-million-event backtest; the live
server also uses bounded batches but the replay is CPU-heavy.

For a repeatable retention and replay drill without touching live data:

```bash
python scripts/replay_retention_drill.py \
  --events 2000000 --replay-limit 200000 --json
```

This builds a disposable SQLite database with a 30-day retention boundary,
prunes it, and replays a bounded sample through the real rule runner. A full
2,000,000-event replay is a maintenance-window run; the bounded sample proves
the path and reports ingest, prune, and replay timings.

## Tuning baseline

A 200,000-event replay of the oldest retained telemetry produced this profile:

| Rule | Hits | Tuning decision |
|---|---:|---|
| Honeypot interaction | 975 | Lowered to medium; internet-exposed deception surfaces see constant scanner contact |
| Downloaded content piped into a shell | 26 | Keep high; review installer/automation sources |
| Systemd service/timer changed | 26 | Lowered to medium/test; package and service management changes are routine |
| Network scanning tool execution | 15 | Keep medium/low confidence; authorized admin scans are common |
| Network scan signature | 9 | Keep existing |
| Large outbound transfer | 6 | Keep low confidence; backups and software distribution are expected |
| Account/PAM file changed | 6 | Lowered to medium/test; package updates and onboarding are routine |
| Reverse/bind shell command | 6 | Keep high; these need operator review |
| Sensitive account/sudoers FIM | 1 | Keep existing |
| Sudo authentication failure | 1 | Keep existing |

The generic cron, systemd, account-file, and shell-profile rules are tuned as
context signals rather than automatic incidents.  The SSH success-after-failure
correlation now requires **three failures followed by a success**, not one typo
followed by a login.  Honeypot contact remains intentionally noisy because the
deception surface is expected to be probed.

## Auditd deployment

See `docs/AUDITD.md` for the one-host dry run, apply, volume measurement, and
rollback procedure. The watches require root or an approved maintenance window.

## Deploying Linux audit watches

The Sigma rules that match `type: EXECVE` need process execution telemetry.
The FIM and `cred_access` rules need the corresponding audit watches.  The
provided watch file is intentionally low-volume:

```bash
sudo install -m 0640 ocelli/rules/auditd/ocelli-detection.rules \
  /etc/audit/rules.d/ocelli-detection.rules
sudo augenrules --load
sudo auditctl -l | grep -E 'persist_|cred_access|perm_mod'
```

Uncomment the optional `execve` rule only after measuring audit volume and
retention on the host.  A host without auditd still gets the syslog, journald,
FIM, HTTP, DNS, TLS, flow, wireless, and honeypot rules.

## Rule metadata and confidence

Every shipped rule should carry:

- stable `id`; generated Sigma alerts use that id as `signature_id` and carry
  a `signature_rev` content revision (the manifest SHA-256 for pack rules, a
  canonical rule hash otherwise)
- `status` (`stable`, `test`, `experimental`)
- `description`
- ATT&CK `tags` (`attack.t...`)
- `level` (`informational` … `critical`)
- `confidence` (0–100)
- `falsepositives`
- references where applicable

`confidence` is a detection-engineering estimate, not a probability.  It is
propagated into alert metadata and used by risk scoring.  A high-severity rule
with low confidence should not outrank a high-confidence critical rule.

## Scoped suppressions

Allowlists are durable and narrow: one rule id plus one alert field.  They are
stored 0600 under the state directory and expire unless explicitly left open.

```http
GET  /api/v1/admin/detections/suppressions
POST /api/v1/admin/detections/suppressions
DELETE /api/v1/admin/detections/suppressions/{id}
```

Example:

```json
{"rule_id": "SIGMA-HTTP-PATH-TRAVERSAL", "field": "data.src_ip",
 "op": "cidr", "value": "203.0.113.0/24",
 "reason": "authorized scanner", "expires": 1798761600}
```

Operators are `equals`, `contains`, `regex`, and `cidr`.  Mutations require
admin access and step-up; each mutation is audited.  Suppressed generated
alerts are counted in the ingest response but are not stored or scored.

## Entity risk scoring

The server scores alert entities with an explainable, time-decayed model:

```text
risk contribution = severity weight × confidence × exp(-age / half-life)
```

- Severity weights: critical 100, high 60, medium 30, low 10, info 2.
- Half-life: 12 hours.
- Entities: source/destination IP, user, host, MAC/BSSID, session, VPN peer,
  honeypot peer, and DNS query where present.
- Scope: persisted to the Ocelli state directory for v1, with a short write
  debounce and 0600 permissions.  Restarting the server retains the ranking;
  the UI still labels the score as process-scoped because it is not a
  cluster-wide calculation.

The ranking is exposed at `GET /api/risk` and in the System/Operations health
panel.

## ATT&CK coverage

`GET /api/detections` includes a `coverage` object derived from the loaded
rules, not from alert volume:

```json
{
  "total_rules": 48,
  "tagged_rules": 48,
  "untagged_rules": 0,
  "techniques": [{"id": "T1053.003", "name": "Cron", "rules": ["..."]}],
  "tactics": [{"id": "TA0003", "name": "Persistence", "rules": 14}]
}
```

This is rule coverage only.  It does not claim that a technique is *detected
well* in a given environment; that requires replay, false-positive review, and
telemetry validation.

## Known limits

- The Sigma engine supports a deliberate subset: `and`/`or`/`not`,
  parentheses, `N/all/any of prefix*`, `contains`/`startswith`/`endswith`/`re`/
  `exists`/numeric modifiers, and stateful `count`, `count_distinct`, `sum`,
  `avg`, `min`, `max` windows.  Full Sigma conversion is not implemented.
- Aggregation windows and risk state are process-local.  They reset on restart.
- `execve`-based audit rules are opt-in because they are high volume.
- Confidence and risk weights are heuristic and should be tuned per
  environment, not treated as a compliance control.
