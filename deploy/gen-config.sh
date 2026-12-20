#!/usr/bin/env bash
# Generate the files the services read: internal CA + TLS certs, STS signing key,
# auth-service client key, sts.toml / auth.toml. Secrets (env vars) come from gen-env.sh.
#
# The stack runs this itself on first start (config-init service, see config-init.sh).
# Run it by hand only to prepare config outside Docker:
#   AUTH_HOSTS="auth.example.local,10.0.0.5" ./deploy/gen-config.sh [out_dir]
#
#   AUTH_HOSTS  names/IPs clients use to reach auth-service (comma separated; default auth.local)
#   STS_ISSUER  `iss` of every token (default https://sts:8443, the in-stack address)
#   TOKEN_TTL_SECS  access token lifetime, 1..=28800 (default 28800 = 8 h)
#
# The output holds private keys: never commit it (deploy/out is gitignored).
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would mangle "/CN=..."

OUT="${1:-$(dirname "$0")/out}"
AUTH_HOSTS="${AUTH_HOSTS:-auth.local}"
STS_ISSUER="${STS_ISSUER:-https://sts:8443}"
TOKEN_TTL_SECS="${TOKEN_TTL_SECS:-28800}"
DAYS_CA=3650
DAYS_LEAF=825

case "$STS_ISSUER" in https://*) ;; *) echo "STS_ISSUER must start with https://" >&2; exit 1 ;; esac
case "$TOKEN_TTL_SECS" in ""|*[!0-9]*) echo "TOKEN_TTL_SECS must be a number" >&2; exit 1 ;; esac
if [ "$TOKEN_TTL_SECS" -lt 1 ] || [ "$TOKEN_TTL_SECS" -gt 28800 ]; then echo "TOKEN_TTL_SECS must be 1..28800" >&2; exit 1; fi
if [ -e "$OUT" ]; then
  echo "$OUT already exists; refusing to overwrite keys." >&2
  echo "Move it away first if you really want new ones (tokens signed with the old keys stop verifying)." >&2
  exit 1
fi
command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }

umask 077
mkdir -p "$OUT/ca" "$OUT/sts" "$OUT/auth"

# host part of the issuer: "https://sts.example:8443/x" -> "sts.example"
issuer_host="${STS_ISSUER#https://}"; issuer_host="${issuer_host%%/*}"; issuer_host="${issuer_host%%:*}"

san_list() { # "a,b,10.0.0.1" -> "DNS:a,DNS:b,IP:10.0.0.1"
  local out="" h
  local -A seen=()
  IFS=',' read -ra hs <<<"$1"
  for h in "${hs[@]}"; do
    h="$(echo "$h" | tr -d '[:space:]')"; [ -z "$h" ] && continue
    [ -n "${seen[$h]:-}" ] && continue
    seen[$h]=1
    if [[ "$h" =~ ^[0-9.]+$ || "$h" == *:* ]]; then out+="IP:$h,"; else out+="DNS:$h,"; fi
  done
  echo "${out%,}"
}

# ---- internal CA (rustls rejects a lone self-signed server cert, so CA and leaf are separate)
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/ca/ca.key" 2>/dev/null
openssl req -x509 -new -key "$OUT/ca/ca.key" -sha256 -days "$DAYS_CA" \
  -subj "/CN=auth internal CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OUT/ca/ca.crt"

leaf() { # leaf <dir> <cn> <san>
  local dir="$1" cn="$2" san="$3" ext
  ext="$dir/ext.cnf"   # not mktemp: Git Bash openssl can't see /tmp
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$san" >"$ext"
  openssl ecparam -name prime256v1 -genkey -noout -out "$dir/tls.key.sec1" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$dir/tls.key.sec1" -out "$dir/tls.key"
  rm -f "$dir/tls.key.sec1"
  openssl req -new -key "$dir/tls.key" -subj "/CN=$cn" -out "$dir/tls.csr"
  openssl x509 -req -in "$dir/tls.csr" -CA "$OUT/ca/ca.crt" -CAkey "$OUT/ca/ca.key" -CAcreateserial \
    -sha256 -days "$DAYS_LEAF" -extfile "$ext" -out "$dir/tls.crt"
  rm -f "$dir/tls.csr" "$ext"
}
leaf "$OUT/sts"  sts          "$(san_list "sts,localhost,$issuer_host")"
leaf "$OUT/auth" auth-service "$(san_list "auth-service,localhost,$AUTH_HOSTS")"
rm -f "$OUT/ca/ca.srl"
cp "$OUT/ca/ca.crt" "$OUT/auth/ca.crt"

# ---- Ed25519 keys (PKCS#8 PEM, same format as `stsctl keygen`)
ed_pub() { # raw 32-byte public key, base64url without padding
  openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='
}
openssl genpkey -algorithm ed25519 -out "$OUT/sts/signing.pem"
openssl genpkey -algorithm ed25519 -out "$OUT/auth/client.pem"
CLIENT_PUB="$(ed_pub "$OUT/auth/client.pem")"

# ---- configs (paths are inside the containers)
cat >"$OUT/sts/sts.toml" <<EOF
issuer = "$STS_ISSUER"
listen = "0.0.0.0:8443"

# first = active signing key; add a new key ON TOP to rotate (see sts/README.md)
signing_keys = ["/etc/sts/signing.pem"]

token_ttl_secs = $TOKEN_TTL_SECS
max_assertion_ttl_secs = 60
clock_skew_secs = 30
max_delegation_depth = 4

tls_cert = "/etc/sts/tls.crt"
tls_key  = "/etc/sts/tls.key"

[[clients]]
id = "auth-service"
public_keys = ["$CLIENT_PUB"]
user_grants = { employee-api = ["employees:self", "employees:read", "employees:write", "employees:pii"] }
EOF

cat >"$OUT/auth/auth.toml" <<EOF
listen = "0.0.0.0:9443"
# DATABASE_URL comes from the environment (docker-compose.yml)

sts_url     = "https://sts:8443"
sts_issuer  = "$STS_ISSUER"
sts_ca_cert = "/etc/auth/ca.crt"

client_id  = "auth-service"
client_key = "/etc/auth/client.pem"
audience   = "employee-api"

lockout_threshold = 5
work_hours = [7, 20]
tz_offset_secs = 25200
# reverse proxies in front of auth-service (IPs/CIDRs); only they may set the client IP via
# X-Forwarded-For. In the stack, set env AUTH_TRUSTED_PROXIES instead of editing this file.
trusted_proxies = []
# alert_webhook = "https://hooks.slack.com/services/..."

tls_cert = "/etc/auth/tls.crt"
tls_key  = "/etc/auth/tls.key"

[role_scopes]
employee = ["employees:self"]
hr       = ["employees:self", "employees:read", "employees:write", "employees:pii"]
EOF

chmod 700 "$OUT" "$OUT"/ca "$OUT"/sts "$OUT"/auth
chmod 600 "$OUT"/ca/* "$OUT"/sts/* "$OUT"/auth/*

cat <<MSG
Generated in $OUT
  ca/    internal CA (keep ca.key offline; give ca.crt to clients of auth-service)
  sts/   mount at /etc/sts in the sts container
  auth/  mount at /etc/auth in the auth-service container
The containers run as uid 10001: those files must be readable by it.
MSG
