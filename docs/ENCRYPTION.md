# Tenant encryption

Ocelli uses per-tenant envelope encryption:

- each tenant has a random 256-bit DEK;
- the DEK is wrapped by Vault Transit (HSM-backed in production) or a local
  0600 root key for air-gapped/test deployments;
- payloads use AES-256-GCM with the tenant id and key id bound as associated
  data, so a ciphertext cannot be replayed across tenants;
- searchable metadata is extracted from an explicit allowlist and stays clear.

## Configuration

```json
"storage": {
  "encryption": {
    "enabled": true,
    "provider": "local",
    "key_file": "/var/lib/ocelli/encryption-kek.bin",
    "key_store": "/var/lib/ocelli/tenant-keys.json"
  }
}
```

Vault:

```json
"storage": {
  "encryption": {
    "enabled": true,
    "provider": "vault",
    "key_store": "/var/lib/ocelli/tenant-keys.json",
    "vault": {
      "addr": "https://vault.internal:8200",
      "token_env": "VAULT_TOKEN",
      "mount": "transit",
      "key_name": "ocelli-dek",
      "namespace": "ocelli",
      "cafile": "/etc/ocelli/vault-ca.pem"
    }
  }
}
```

Enable Vault Transit with a PKCS#11-backed key; do not use Vault dev mode.
The Vault token should be short-lived and injected by the service manager.

**Seal-loss warning.** Auto-unseal is a single point of failure. If the
TPM/HSM seal key is lost, every tenant DEK wrapped by that transit key is
unreadable. Export and escrow the transit key offline, and run a seal-loss
drill before production. The 2026-12-09 incident made this concrete; see
[`INCIDENT-2026-12-09-TPM.md`](INCIDENT-2026-12-09-TPM.md).

## What is encrypted now

- Case evidence attachments are encrypted at rest when encryption is enabled.
- `ocelli migrate postgres` encrypts every event payload into `payload_enc`
  and stores clear `payload_meta`.
- Legacy plaintext attachments remain readable; new attachments use the
  envelope format (`OCL1`).

The SQLite hot event table still stores event JSON for search compatibility.
Moving event payloads to encrypted Postgres is the enterprise cutover path;
until then, use full-disk encryption for the SQLite edge tier.

## Rotation

`ocelli keys status --config ...` lists tenant key ids.
`ocelli keys rotate --config ... --tenant tenant-a` creates a new active DEK.
Old payloads remain readable because old wrapped keys are retained. Payload
re-encryption is a separate maintenance operation; re-wrapping DEKs is handled
by Vault key rotation (`transit/keys/.../rotate`), which keeps old ciphertext
decryptable.
