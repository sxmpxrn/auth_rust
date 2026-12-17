#!/usr/bin/env bash
# Print the stack's environment variables with fresh secrets, ready to paste into
# Portainer (Stacks > Add stack > Environment variables > Advanced mode).
#   ./deploy/gen-env.sh <auth-host> <db-host> <db-name> > stack.env
#     auth-host  IP or DNS name(s) clients use to reach auth-service, comma separated
#     db-host    host of the existing PostgreSQL;  db-name  its database
#
# AUTH_APP_DB_PASSWORD is a new random one: set it on the DB (as a superuser) with
#   ALTER ROLE auth_app WITH PASSWORD '<value>';
# or replace it with auth_app's current password (it must be URL-safe: letters/digits).
#
# BACK UP the output: losing AUTH_PEPPER or AUTH_DATA_KEY means every password must be
# reset and encrypted birth dates can no longer be read. Never commit it.
set -euo pipefail
usage="usage: gen-env.sh <auth-host>[,<more>] <db-host> <db-name>"
hosts="${1:?$usage}"; db_host="${2:?$usage}"; db_name="${3:?$usage}"
command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
b64() { openssl rand -base64 32 | tr -d '\r\n'; }
hex() { openssl rand -hex 24 | tr -d '\r\n'; }
cat <<EOF
AUTH_HOSTS=$hosts
AUTH_PORT=9444
DB_HOST=$db_host
DB_PORT=5432
DB_NAME=$db_name
DB_SSLMODE=prefer
AUTH_APP_DB_PASSWORD=$(hex)
AUTH_PEPPER=$(b64)
AUTH_HMAC_KEY=$(b64)
AUTH_DATA_KEY=$(b64)
EOF
