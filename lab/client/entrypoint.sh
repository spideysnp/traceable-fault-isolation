#!/bin/sh
# Point the stub resolver at the lab resolver directly. Docker embedded DNS at
# 127.0.0.11 would otherwise forward queries and hide resolver faults from the
# probes. timeout:2 and attempts:1 keep a dead resolver from stalling ping and
# curl for long.
set -eu
cat > /etc/resolv.conf <<CONF
nameserver ${TFI_RESOLVER:-10.77.2.53}
options timeout:2 attempts:1
CONF
exec "$@"
