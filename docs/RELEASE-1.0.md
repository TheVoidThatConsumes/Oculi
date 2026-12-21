# Oculi 1.0 gate

Status: proposed criteria, 2026-12-21. A 1.0 claim is allowed only when every
box below is checked with evidence linked from this file.

## Supported matrix for 1.0

- **Server**: Linux with systemd user units. SQLite is the default backend;
  PostgreSQL is supported for a team deployment.
- **Clients**: the Web console on desktop and tablet browsers; the agent on
  Linux endpoints. A macOS agent is claimed only after it is validated.
- **Edge**: Wyrmwood is a separate product with its own releases; Oculi supports
  the artifact delivery and health display described in `WYRM-BOUNDARY.md`.
- **Not in 1.0**: multi-node or HA storage, Windows server, public relay or
  cloud ingress, cross-network VPN.

## Gate criteria

- [ ] **Install and upgrade.** A clean `pip install` + `oculi up` reaches a
  working console on the supported matrix, and `oculi upgrade` moves a 0.3.x
  deployment forward with its backup taken and its config migrated - or rolled
  back - with the session intact.
  _Verified 2026-12-21: `oculi upgrade` on a scratch SQLite instance took its
  backup, ran the migration dry run, applied it and exited 0. A `pip install`
  from the source tree into a brand-new venv, followed by `oculi up`, served
  `/` and `/health` with 200 on 7800 (ports pre-seeded because the live
  deployment owns the defaults). 0.3.0 is now published on PyPI and installs
  from there (`pip install oculi==0.3.0`, `oculi --version`, demo init all
  pass). Still open: the session surviving an upgrade._
- [x] **Backup and restore drill.** A backup is restored into a scratch
  instance on both backends, including the pre-restore safety copy.
  _Verified 2026-12-21 on SQLite: a 240-event scratch instance was backed up
  (495 KB) and restored to exactly 240 events. Postgres, same day: a 240-event
  database was backed up (189 KB) and restored with `oculi restore` over a
  7-event database - 240 events after, none stale, the encrypted sample
  decrypted, and the pre-restore safety dump written. The drill ran on
  `postgres:18` because this host only has the 18 client (no sudo to install
  16); `oculi restore` refuses a client/server major mismatch by design. It
  also exposed a real bug: `pg_restore --clean` cannot drop inherited
  partition constraints, so the restore now resets the public schema instead
  (regression test: `test_postgres_cli_restore_round_trips`, which skips
  without a matching client)._

  Postgres procedure:
  1. Start `postgres:16` and apply `enterprise/postgres/schema.sql`.
  2. Open a scratch `PostgresStorage` with a throwaway envelope, insert a
     known number of events, and `backup(<file>)`.
  3. `pg_restore --clean --if-exists` the dump into a second database with
     the same schema, then count the rows.
  4. Record: events before, events after, dump size, and the exact commands.
     The restore must also be preceded by the CLI's automatic pre-restore
     dump (see `oculi restore`).

  Postgres procedure (not yet executed):
  1. Start `postgres:16` and apply `enterprise/postgres/schema.sql`.
  2. Open a scratch `PostgresStorage` with a throwaway envelope, insert a
     known number of events, and `backup(<file>)`.
  3. `pg_restore --clean --if-exists` the dump into a second database with
     the same schema, then count the rows.
  4. Record: events before, events after, dump size, and the exact commands.
     The restore must also be preceded by the CLI's automatic pre-restore
     dump (see `oculi restore`).
- [x] **Tests.** The full Python suite and the render checks pass on the
  release commit; the TLS context, SAML replay, tenant isolation and role maps
  are covered by tests (not only by review).
  _Verified 2026-12-21 at `be3cdd3`: 585 passed, 2 skipped in 104s. The skips
  are environment-conditional (declared in the suite: docker, pg client
  major, node, gpg, optional checkouts), not failures._
- [ ] **Security.** No open high-severity finding from the 2026-12 code review;
  every remaining medium is either fixed or recorded here with its reasoning.
- [ ] **Failure drills.** The drills listed in `DEPLOYMENT-MATRIX.md` are
  passed or explicitly excluded from the 1.0 claim.
- [ ] **Contracts.** The event contract, HTTP API and CLI surface are documented
  and covered by the versioning policy in `CHANGELOG.md`.
- [ ] **Docs.** The README quick start has been followed verbatim on a clean
  machine, the operator docs match the code (ports, paths, permissions, roles),
  and the changelog is current.
- [x] **Container.** The single-node image serves the console, `/health` and
  `/ca.crt` on its published port with the Host allowlist enforced.
  _Verified 2026-12-21: `oculi:test` on port 6006 returned 200 for `/`,
  `/health` and `/ca.crt` with the allowed Host, and 403 with a rogue Host
  header; the image runs as non-root with all capabilities dropped._
- [ ] **Hardware.** Every claim in the supported matrix has been exercised on
  that hardware, or the matrix has been narrowed to what was.

## Explicitly not required for 1.0

- A public community size or telemetry (Oculi collects none).
- Feature parity with distributed SIEMs.
- A stable on-disk format beyond what `oculi backup`/`restore` and config
  migration already guarantee.
