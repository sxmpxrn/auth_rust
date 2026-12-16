#!/usr/bin/env bash
# One-shot (config-init service): on the first start, generate certs, keys and configs
# into the stack's volumes; on later starts keep them. Private keys never leave the host.
# Always prints the CA certificate, which clients of auth-service need (it is public).
set -euo pipefail
ROOT="${CONFIG_ROOT:-/config}"
: "${AUTH_HOSTS:?set AUTH_HOSTS (IP or DNS name clients use to reach auth-service)}"

if [ -f "$ROOT/sts/sts.toml" ] && [ -f "$ROOT/auth/auth.toml" ]; then
  echo "config already exists; keeping it (delete the volumes to regenerate)"
else
  gen="$(mktemp -d)/gen"
  AUTH_HOSTS="$AUTH_HOSTS" STS_ISSUER="${STS_ISSUER:-https://sts:8443}" \
    "$(dirname "$0")/gen-config.sh" "$gen" >/dev/null
  mkdir -p "$ROOT/sts" "$ROOT/auth" "$ROOT/ca"
  cp -a "$gen/sts/." "$ROOT/sts/"
  cp -a "$gen/auth/." "$ROOT/auth/"
  cp -a "$gen/ca/." "$ROOT/ca/"          # ca.key stays in its own volume, mounted nowhere else
  rm -rf "$(dirname "$gen")"
  echo "generated new config for AUTH_HOSTS=$AUTH_HOSTS"
fi

# the app containers run as uid 10001 and mount these read-only
chown -R 10001:10001 "$ROOT/sts" "$ROOT/auth" 2>/dev/null || true
chmod 700 "$ROOT/sts" "$ROOT/auth" "$ROOT/ca"
chmod 600 "$ROOT"/sts/* "$ROOT"/auth/* "$ROOT"/ca/*

echo "---- CA certificate: save as ca.crt on machines that call auth-service ----"
cat "$ROOT/ca/ca.crt"
