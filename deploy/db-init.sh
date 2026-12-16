#!/bin/sh
# Apply all migrations (they are idempotent) and set the auth_app password.
# Runs as the postgres superuser; safe to run on every stack start.
set -eu
: "${PGHOST:=db}"
: "${PGUSER:=postgres}"
: "${PGDATABASE:=auth}"
: "${MIGRATIONS_DIR:=/migrations}"
: "${AUTH_APP_DB_PASSWORD:?AUTH_APP_DB_PASSWORD is not set}"
export PGHOST PGUSER PGDATABASE
# PGPASSWORD comes from the environment (POSTGRES_PASSWORD in docker-compose.yml)

i=0
until pg_isready -q; do
  i=$((i + 1))
  [ "$i" -ge 60 ] && { echo "database not ready after 60s" >&2; exit 1; }
  sleep 1
done

for f in "$MIGRATIONS_DIR"/*.sql; do
  echo "applying $(basename "$f")"
  psql -X -v ON_ERROR_STOP=1 -q -f "$f"
done

# 001_setup.sql sets a placeholder password; replace it. :'pw' makes psql quote the value.
psql -X -v ON_ERROR_STOP=1 -q -v pw="$AUTH_APP_DB_PASSWORD" <<'SQL'
ALTER ROLE auth_app WITH PASSWORD :'pw';
SQL
echo "database ready"
