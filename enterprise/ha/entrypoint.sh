#!/bin/sh
set -e
mkdir -p /data/patroni
chown postgres:postgres /data
chown -R postgres:postgres /data/patroni
chmod 700 /data/patroni
exec gosu postgres patroni /etc/patroni.yml
