# Vault Transit validation

`enterprise/vault/validate_transit.py` starts a disposable Vault dev server,
enables Transit, creates `ocelli-dek`, and exercises:

- tenant-bound wrap/unwrap;
- envelope encryption of a payload containing a secret-looking field;
- cross-tenant decryption rejection;
- Transit key rotation plus a new wrapped DEK (`vault:v1` → `vault:v2`);
- old payload decryption after rotation.

Run it:

```bash
python enterprise/vault/validate_transit.py
```

Dev mode is only for contract testing. Production must use Vault with a
PKCS#11-backed HSM, TLS, short-lived tokens, and audited key custody.
