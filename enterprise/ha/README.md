# PostgreSQL HA drill

Disposable two-node Patroni cluster with a three-member etcd DCS and HAProxy.
This proves single-writer failover and replica rejoin; it is **not** a
multi-writer or sharded design.

Validated 2026-12-03: leader kill -> automatic promotion -> write continuity ->
old leader rejoined as a replica (`RESULT: PASS`).

```bash
cd enterprise/ha
./failover-drill.sh
./backup-restore-drill.sh
```

`backup-restore-drill.sh` takes a custom-format logical backup through the
Postgres 16 client, destroys the entire cluster volume, restores into an empty
cluster, compares event/case/comment counts, recreates the application role,
and verifies RLS tenant isolation.

The drill:

1. builds and starts etcd ×3, Patroni ×2, HAProxy;
2. creates the `ocelli` database and applies the RLS schema through HAProxy;
3. writes a marker row;
4. stops the current leader;
5. waits for automatic failover, writes through HAProxy, and checks both rows;
6. restarts the old leader and waits for it to rejoin as a replica;
7. removes the containers and volumes unless `KEEP=1`.

Ports on the host: `15432` (HAProxy/Postgres), `8404` (HAProxy stats),
`8008`/`8009` (Patroni REST). Credentials are disposable:
`postgres` / `ocelli-ha-test`.

Production still requires:

- Patroni + etcd on separate failure domains;
- a real backup/restore and logical-replication plan;
- a managed VIP/DNS or service discovery layer instead of this HAProxy;
- monitoring of DCS quorum, replication lag, and failover events.
