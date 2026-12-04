#!/usr/bin/env bash
# Run the store and node runtime regressions on a disposable PostgreSQL 16 instance.
set -euo pipefail

export POSTGRES_PASSWORD
POSTGRES_PASSWORD="$(openssl rand -hex 24)"
container="$(docker run -d --rm -e POSTGRES_PASSWORD -p 127.0.0.1::5432 postgres:16)"
trap 'docker stop --time 3 "$container" >/dev/null' EXIT
port="$(docker port "$container" 5432/tcp)"
export SPIDERTRON_TEST_PG_URL="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:${port##*:}/postgres"

for (( attempt = 0; attempt < 120; attempt++ )); do
  if docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres; then
    break
  fi
  sleep 0.5
done
docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres

cargo test --locked "$@" -p spidertron-store --lib compliance_tests -- --test-threads=1
cargo test --locked "$@" -p spidertron-node --test api_integration live_postgres_node_serves_saved_site_map_when_configured
