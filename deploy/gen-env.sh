#!/usr/bin/env bash
# Print the stack's environment variables with fresh secrets, ready to paste into
# Portainer (Stacks > Add stack > Environment variables > Advanced mode).
#   ./deploy/gen-env.sh 192.168.1.50 > stack.env
# Argument: IP or DNS name(s) clients use to reach auth-service, comma separated.
#
# BACK UP the output: losing AUTH_PEPPER or AUTH_DATA_KEY means every password must be
# reset and encrypted birth dates can no longer be read. Never commit it.
set -euo pipefail
hosts="${1:?usage: gen-env.sh <auth-service host/IP>[,<more>]}"
command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
b64() { openssl rand -base64 32 | tr -d '\r\n'; }
hex() { openssl rand -hex 24 | tr -d '\r\n'; }
cat <<EOF
AUTH_HOSTS=$hosts
AUTH_PORT=9444
POSTGRES_PASSWORD=$(hex)
AUTH_APP_DB_PASSWORD=$(hex)
AUTH_PEPPER=$(b64)
AUTH_HMAC_KEY=$(b64)
AUTH_DATA_KEY=$(b64)
EOF
