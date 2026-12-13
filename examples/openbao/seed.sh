#!/bin/sh
# Waits for OpenBao, stores a demo secret and creates a read-only token.
set -eu
i=0
until bao status >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || { echo "OpenBao did not start"; exit 1; }
  sleep 1
done
bao kv put secret/demo message="hello from OpenBao" >/dev/null
printf 'path "secret/data/demo" {\n  capabilities = ["read"]\n}\n' | bao policy write demo-read - >/dev/null
bao token create -orphan -id="$DEMO_TOKEN" -policy=demo-read >/dev/null
echo "Seeded secret/demo and a read-only token."
