# Bandit triage

Command used by `.github/workflows/security.yml`:

```bash
bandit -q -r ocelli -ll -iii -s B608,B310 -f txt
```

`-ll` reports medium and high severity, `-iii` reports high confidence, and the
two skipped IDs are reviewed below. Any other medium/high finding fails CI.

## B608 — possible SQL built by string formatting

Current findings are in `ocelli/storage.py`, `ocelli/pgstorage.py`, and
`ocelli/pgmigrate.py`. The interpolated fragments are internal identifiers
(table/column names, aggregate field names, partition suffixes), not values.
Values are bound with `?`/`%s` parameters. User-controlled search aggregation
fields are validated against a strict allowlist; regression coverage:

- `tests/test_hardening.py::test_search_rejects_injection_in_terms_field`
- `tests/test_hardening.py::test_search_rejects_injection_in_histogram_split`
- `tests/test_hardening.py::test_search_accepts_valid_aggregation_and_caps`

Do not add B608 suppressions for new code without the same allowlist and tests.

## B310 — urlopen with a non-HTTP scheme

Current findings are in agent, alerting, envelope, geoip, OIDC, and replica
code. Each path validates or explicitly configures its scheme:

- agent/replica default to HTTPS and require an explicit `allow_http` opt-in;
- OIDC/Vault endpoints come from operator configuration;
- GeoIP is an explicit `ocelli geoip fetch`, never automatic;
- no user-supplied URL is passed to `urlopen` without validation.

If a new caller accepts a URL from an untrusted report or event, fix it instead
of adding it to this skip list.
