#!/bin/sh
set -e

DATA="${ARREL_DATA:-/data}"

# Docker creates a missing bind-mount folder as root: give it to uid/gid 1000
# (Umbrel's app data owner), then run Arrel as that user. The folder holds the
# DNSSEC private keys, so only that user may read it.
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$DATA"
  chown -R 1000:1000 "$DATA"
  chmod 700 "$DATA"
  exec su-exec node "$@"
fi

exec "$@"
