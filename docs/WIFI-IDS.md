# WiFi IDS capture paths

There is no safe way to get **network-wide** IDS coverage by putting the
managed WiFi adapter into promiscuous mode. That path can destabilize the
driver and the very connectivity the sensor depends on.

## Choose the coverage model first

| Model | Capture point | Coverage | Cost |
|---|---|---|---|
| Endpoint | Managed `wlan0`, AF_PACKET, promiscuous **off** | Traffic decrypted by this host | Lowest; no other devices |
| Monitor radio | Dedicated `wlan1` in monitor mode | All frames on one channel | WPA2 needs PSK; WPA3/SAE limitations |
| AP mirror / TAP | Wired mirror port or WiFi AP mirror | All traffic on the mirrored SSID/VLAN | Hardware/AP support |
| Host agent | eBPF/auditd/FIM | Host activity, not network packets | No packet capture |

## Endpoint mode

Use a managed interface with promiscuous mode disabled. The OS decrypts this
host's traffic and AF_PACKET sees the local packets.

```yaml
af-packet:
  - interface: wlan0
    disable-promisc: yes
```

This does **not** see other clients on the WiFi network. It is appropriate when
the SIEM's job is to monitor the endpoint itself.

Verify:

```bash
ip -details link show wlan0 | grep promiscuity   # must be 0
```

## Dedicated monitor radio

`wlan1` must be in monitor mode on the AP channel. Suricata 8 can use the
WPA2 PSK in its `wireless` configuration to decrypt captured frames:

```yaml
af-packet:
  - interface: wlan1
    cluster-type: cluster_flow
    wireless:
      wpa-psk: "…"   # keep this out of world-readable files
```

Keep `wlan0` managed and non-promiscuous. Sharing `wlan1` with Wyrm's tcpdump
is possible, but both consumers must tolerate concurrent capture and channel
changes.

### WPA3/SAE limitation

WPA2-PSK decryption does not apply to WPA3-SAE. If the target SSID uses SAE,
a monitor adapter with a PSK will not recover application-layer traffic.
Options then are:

- AP/router mirror to a wired sensor;
- a vendor-supported monitor/decapsulation path;
- endpoint-only capture on the managed interface.

Do not claim full L7 coverage for WPA3 from a PSK monitor capture.

## AP mirror / TAP

The most reliable network-wide design is a mirror port on the AP/switch or a
TAP in front of the AP uplink. Feed that interface to Suricata. It is
independent of WiFi encryption and driver behavior.

## Required verification

```bash
# wlan0 must not be held promiscuous
ip -details link show wlan0 | grep promiscuity

# Suricata must be listening on the intended interface
ss -0 -p | grep -E 'wlan0|wlan1'

# Confirm app-layer events, not just 802.11 frames
tail -f /var/log/suricata/eve.json | grep -E '"event_type":"(http|dns|tls|alert)"'
```

If `eve.json` only shows `stats`/`flow` and no decrypted application events,
the capture path is not providing the coverage you think it is.

## Security

A WPA PSK in a Suricata config is a credential. Keep the config mode `0600`,
remove stale backups containing the PSK, rotate the PSK if it has been exposed,
and do not place it in a repository.
