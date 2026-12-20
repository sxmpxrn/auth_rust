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
  AUTH_HOSTS="$AUTH_HOSTS" STS_ISSUER="${STS_ISSUER:-https://sts:8443}" TOKEN_TTL_SECS="${TOKEN_TTL_SECS:-28800}" \
    "$(dirname "$0")/gen-config.sh" "$gen" >/dev/null
  mkdir -p "$ROOT/sts" "$ROOT/auth" "$ROOT/ca"
  cp -a "$gen/sts/." "$ROOT/sts/"
  cp -a "$gen/auth/." "$ROOT/auth/"
  cp -a "$gen/ca/." "$ROOT/ca/"          # ca.key stays in its own volume, mounted nowhere else
  rm -rf "$(dirname "$gen")"
  echo "generated new config for AUTH_HOSTS=$AUTH_HOSTS"
fi

# TOKEN_TTL_SECS also applies to an existing config (the STS must be restarted to pick it up)
if [ -n "${TOKEN_TTL_SECS:-}" ]; then
  case "$TOKEN_TTL_SECS" in *[!0-9]*) echo "TOKEN_TTL_SECS must be a number" >&2; exit 1 ;; esac
  if [ "$TOKEN_TTL_SECS" -lt 1 ] || [ "$TOKEN_TTL_SECS" -gt 28800 ]; then
    echo "TOKEN_TTL_SECS must be 1..28800" >&2; exit 1
  fi
  sed -i "s/^token_ttl_secs = .*/token_ttl_secs = $TOKEN_TTL_SECS/" "$ROOT/sts/sts.toml"
  echo "access token lifetime: $TOKEN_TTL_SECS s"
fi

# the app containers run as uid 10001 and mount these read-only
chown -R 10001:10001 "$ROOT/sts" "$ROOT/auth" 2>/dev/null || true
chmod 700 "$ROOT/sts" "$ROOT/auth" "$ROOT/ca"
chmod 600 "$ROOT"/sts/* "$ROOT"/auth/* "$ROOT"/ca/*

echo "---- CA certificate: save as ca.crt on machines that call auth-service ----"
cat "$ROOT/ca/ca.crt"
