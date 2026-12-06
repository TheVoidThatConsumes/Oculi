# Auditd pilot

The Ocelli audit watches are opt-in because Linux audit policy is host-wide and
the `execve` watch is high volume.  This pilot is for one approved host, not a
fleet-wide rollout.

## 1. Dry run

```bash
sudo enterprise/free/auditd/install-pilot.sh
```

The dry run prints the target file, the exact rule count, and the currently
loaded audit rules.  Missing watch directories are reported and skipped; a
single missing `-F dir=` path would otherwise make `augenrules` reject the
entire rule file.  The dry run does not write anything.

## 2. Apply the low-volume watches

```bash
sudo enterprise/free/auditd/install-pilot.sh --apply --measure
```

This starts auditd if it is not running, verifies `auditctl -s` reports
`enabled 1`, installs `/etc/audit/rules.d/ocelli-detection.rules`, backs up any
previous copy, runs `augenrules --load`, prints the loaded watches, and samples
audit volume for 30 seconds.  If auditd cannot start, start it explicitly:

```bash
sudo systemctl enable --now auditd
sudo auditctl -s
```

The watches cover:

- cron and at spool paths
- systemd units and generators
- `/etc/ld.so.preload` and `ld.so.conf.d`
- SSH config and root `authorized_keys`
- shell profiles and rc/init scripts
- shadow/gshadow/sudoers and root SSH access
- permission changes (`perm_mod`)

They do **not** enable `execve`.  The EXECVE Sigma rules therefore stay quiet
until that watch is added.

## 3. Measure before enabling EXECVE

Review:

```bash
sudo auditctl -l | grep -E 'persist_|cred_access|perm_mod'
sudo ausearch --start today -m EXECVE | wc -l
df -h /var/log/audit
```

If the host can afford the volume and retention, enable the two commented
`-S execve` lines in the installed rule file or run:

```bash
sudo enterprise/free/auditd/install-pilot.sh --apply --enable-execve --measure
```

Start with one host.  Do not enable EXECVE across a fleet before measuring.

## 4. Validate Ocelli telemetry

The agent should tail `/var/log/audit/audit.log` and ship `event_type=auditd`
events.  On the control plane, verify:

```bash
ocelli rules test --config server.json --limit 5000 --json
```

Look for `SIGMA-LNX-SHADOW-ACCESS`, `SIGMA-LNX-PRIVATE-KEY-ACCESS`, and the
EXECVE rules only after the corresponding watches are live.

## 5. Rollback

```bash
sudo mv /etc/audit/rules.d/ocelli-detection.rules.bak.* \
  /etc/audit/rules.d/ocelli-detection.rules
sudo augenrules --load
```

The current session has no `CAP_AUDIT_CONTROL`; the pilot cannot be applied
from this sandbox.  It requires root or an approved host-maintenance window.
