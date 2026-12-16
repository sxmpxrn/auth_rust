#!/usr/bin/env bash
# Generate everything the Docker stack needs, except the image itself:
#   internal CA + TLS certs, STS signing key, auth-service client key,
#   sts.toml / auth.toml, and stack.env (secrets to paste into Portainer).
#
# Needs only bash + openssl. Run once, on a trusted machine:
#   AUTH_HOSTS="auth.example.local,10.0.0.5" ./deploy/gen-config.sh [out_dir]
#
#   AUTH_HOSTS  names/IPs clients use to reach auth-service (comma separated; default auth.local)
#   STS_ISSUER  `iss` of every token (default https://sts:8443, the in-stack address)
#   CONFIG_DIR  where out_dir will live on the Docker host (default /opt/auth)
#
# The output holds private keys and secrets: never commit it (deploy/out is gitignored).
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would mangle "/CN=..."

OUT="${1:-$(dirname "$0")/out}"
AUTH_HOSTS="${AUTH_HOSTS:-auth.local}"
STS_ISSUER="${STS_ISSUER:-https://sts:8443}"
CONFIG_DIR="${CONFIG_DIR:-/opt/auth}"
DAYS_CA=3650
DAYS_LEAF=825

case "$STS_ISSUER" in https://*) ;; *) echo "STS_ISSUER must start with https://" >&2; exit 1 ;; esac
if [ -e "$OUT" ]; then
  echo "$OUT already exists; refusing to overwrite keys and secrets." >&2
  echo "Move it away first if you really want new ones (existing data then becomes unreadable)." >&2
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

token_ttl_secs = 300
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
# set to the number of reverse proxies in front of auth-service, or per-IP limits count the proxy
trust_proxy_hops = 0
# alert_webhook = "https://hooks.slack.com/services/..."

tls_cert = "/etc/auth/tls.crt"
tls_key  = "/etc/auth/tls.key"

[role_scopes]
employee = ["employees:self"]
hr       = ["employees:self", "employees:read", "employees:write", "employees:pii"]
EOF

# ---- stack.env: paste into Portainer (Stack > Environment variables > Advanced mode)
b64() { openssl rand -base64 "$1" | tr -d '\n'; }
cat >"$OUT/stack.env" <<EOF
CONFIG_DIR=$CONFIG_DIR
AUTH_PORT=9443
POSTGRES_PASSWORD=$(openssl rand -hex 24)
AUTH_APP_DB_PASSWORD=$(openssl rand -hex 24)
AUTH_PEPPER=$(b64 32)
AUTH_HMAC_KEY=$(b64 32)
AUTH_DATA_KEY=$(b64 32)
EOF

chmod 700 "$OUT" "$OUT"/ca "$OUT"/sts "$OUT"/auth
chmod 600 "$OUT"/ca/* "$OUT"/sts/* "$OUT"/auth/* "$OUT/stack.env"

cat <<EOF
Generated in $OUT
  ca/       internal CA (keep ca.key offline; give ca.crt to clients of auth-service)
  sts/      -> copy to $CONFIG_DIR/sts on the Docker host
  auth/     -> copy to $CONFIG_DIR/auth on the Docker host
  stack.env -> Portainer stack environment variables. BACK IT UP: losing AUTH_PEPPER or
               AUTH_DATA_KEY means every password must be reset and birth dates are lost.

On the Docker host the containers run as uid 10001:
  sudo chown -R 10001:10001 $CONFIG_DIR/sts $CONFIG_DIR/auth
  sudo chmod -R u=rwX,go= $CONFIG_DIR/sts $CONFIG_DIR/auth
EOF
