# STS — Security Token Service ภายใน (Rust)

ระบบออก token ให้ service คุยกันอย่างปลอดภัย ออกแบบเอง ยึดมาตรฐาน OAuth 2.0 เท่าที่จำเป็น
(RFC 7523 client auth, RFC 8693 token exchange, RFC 9068 JWT access token) เพื่อให้ภาษาอื่น verify ได้ด้วย library มาตรฐาน

```
          (1) client assertion (เซ็นด้วย private key ของ orders)
 orders ───────────────────────────────────────────────► STS  /token
   │    ◄─────────────── access token (aud=payments, 5 นาที) ──┘
   │ (2) Bearer token                                        ▲
   ▼                                                         │ (3) token exchange
 payments ── verify เองในเครื่อง (JWKS cache, ~50µs) ─────────┘   subject_token = token ของ orders
   │    ◄──────── token ใหม่ aud=ledger, sub=orders, act={sub:payments}
   ▼
 ledger  ── verify เอง รู้ว่า "payments ทำแทน orders"
```

## หลักการออกแบบ

| เรื่อง | ทางที่เลือก | เหตุผล |
|---|---|---|
| ลายเซ็น | **Ed25519 อย่างเดียว** (`alg=EdDSA`) | เร็ว (sign ~20µs, verify ~50µs), key/ลายเซ็นเล็ก, ไม่มี alg ให้สับสน — ปฏิเสธ `none`/HS256/RSA ตั้งแต่ parse |
| ยืนยันตัว service | **private_key_jwt** | STS เก็บแค่ public key → DB รั่วก็ปลอมตัวไม่ได้; ไม่มี client secret ให้หลุด |
| กัน replay | `jti` ใช้ได้ครั้งเดียว + assertion อายุ ≤ 60s | ดัก assertion ได้ก็ใช้ซ้ำไม่ได้ |
| Token | JWT `typ=at+jwt`, อายุ 5 นาที, **aud เดียว** | token หลุดใช้ได้แค่ service เดียว และสั้น จึงไม่ต้องมี revocation list |
| Verify | ทำที่ service ปลายทางเอง ด้วย JWKS | ไม่มี network call ต่อ request, STS ล่มชั่วคราว token เดิมยังใช้ได้ |
| Delegation | Token exchange + `act` chain | ปลายทางเห็นทั้ง "ใครเป็นต้นเรื่อง" (`sub`) และ "ใครส่งต่อ" (`act`) |
| สิทธิ์ | policy ต่อ client: `grants` (เรียกเอง) แยกจาก `exchange` (เรียกแทนคนอื่น) | least privilege, ขอ scope เกินถูก **reject** ไม่ใช่ตัดเงียบๆ |
| แยกชนิด token | `typ` header บังคับ | เอา access token มาใช้เป็น client assertion ไม่ได้ |
| Key rotation | `kid` = RFC 7638 thumbprint, JWKS เผยแพร่ key เก่า | หมุน key ได้โดยไม่ downtime; verifier ตรวจว่า kid ตรงกับ key จริง |
| อื่นๆ | TLS (rustls), body ≤16KB, timeout 5s, `Cache-Control: no-store`, error ไม่บอกรายละเอียด (log ไว้ภายในแทน), audit log JSON ทุกการออก token พร้อม IP ผู้ขอ (`span.peer`), assertion ที่ถูกใช้ซ้ำแจ้งเป็น `target=security_alert` | |

## Token ของผู้ใช้ (user_grants)

Login service ที่ลงทะเบียนเป็น client (เช่น `auth-service`) ส่ง **user assertion** (`typ=user-assertion+jwt`, อายุ ≤ 60 วินาที, ใช้ได้ครั้งเดียว)
มาแลกเป็น token ผ่าน token exchange ได้ token ที่มี `sub = "user:<id>"`
- ทำได้เฉพาะ client ที่มี `user_grants` และได้ scope ไม่เกินที่กำหนดไว้
- ชื่อ client ที่ขึ้นต้นด้วย `user:` ถูกห้าม เพื่อไม่ให้มี service ไหนออก token ที่ปลอมเป็นผู้ใช้ได้

```toml
[[clients]]
id = "auth-service"
public_keys = ["..."]
user_grants = { employee-api = ["employees:self", "employees:read", "employees:write", "employees:pii"] }
```

## Endpoint

- `POST /token` — `grant_type=client_credentials` หรือ `urn:ietf:params:oauth:grant-type:token-exchange`
- `GET /.well-known/jwks.json` — public keys (cache 5 นาที)
- `GET /.well-known/oauth-authorization-server` — metadata
- `GET /healthz`

## เริ่มใช้งาน

```bash
cargo build --release
./target/release/stsctl keygen /etc/sts/keys/2026-12.pem   # key ของ STS
./target/release/stsctl keygen orders.pem                  # key ของแต่ละ service → เอา public_key ใส่ config
cp sts.example.toml sts.toml && vi sts.toml
./target/release/sts sts.toml
```

ฝั่ง service ขอ token:

```bash
A=$(stsctl assert orders.pem orders https://sts.internal/token)
curl https://sts.internal/token \
  -d grant_type=client_credentials \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode client_assertion=$A \
  -d audience=payments -d scope=payments:charge
```

ใน production ให้ service สร้าง assertion เอง (header `{"alg":"EdDSA","typ":"client-authentication+jwt"}`,
claims `iss=sub=<client_id>`, `aud=<token endpoint>`, `exp=now+60`, `jti=random`) และ cache access token ไว้จนใกล้หมดอายุ

ฝั่ง service ปลายทาง verify (Rust):

```rust
let v = sts::verifier::Verifier::from_jwks_json("https://sts.internal", "payments", &jwks_json)?;
let claims = v.authorize(sts::verifier::bearer(auth_header).unwrap(), "payments:charge")?;
```
ภาษาอื่น: ใช้ JWT library ที่รองรับ EdDSA ตั้งค่า `algorithms=["EdDSA"]`, ตรวจ `iss`, `aud` = ชื่อ service ตัวเอง, `exp`, `typ=at+jwt`

## Key rotation

1. `stsctl keygen new.pem` → ใส่ไว้ **บนสุด** ของ `signing_keys` (key เก่าคงไว้) → restart
2. รอ ≥ token TTL + เวลา cache JWKS ของ verifier (~10 นาที)
3. เอา key เก่าออก → restart

Client หมุน key เองได้แบบเดียวกัน: ใส่ public key ใหม่เพิ่มใน `public_keys` → สลับไปเซ็นด้วย key ใหม่ → ลบอันเก่า

## ผลทดสอบ

- 14 integration tests ผ่านทั้งหมด (`cargo test`) — รวมกรณีโจมตี: replay, alg `none`/HS256, key ผิด, ปลอมเป็น client อื่น,
  aud ผิด, assertion อายุยาว/หมดอายุ, แก้ payload, ใช้ access token เป็น assertion, exchange token ที่ไม่ได้ส่งถึงตัวเอง, JWKS ปลอม
- Benchmark (`cargo run --release --example bench`, เครื่อง 2 cores, ไม่รวม TLS/TCP):
  ออก token **~19,900 token/s** (p50 84µs, p99 167µs) · verify **~53µs/ครั้ง/core** · token ~450 bytes

## สิ่งที่ควรทำต่อเมื่อขยายระบบ

- **หลาย replica**: replay cache ตอนนี้อยู่ใน memory ของแต่ละ process → ย้ายไป Redis (`SET key 1 NX EX ttl`) หรือ sticky routing ต่อ client
- **เก็บ signing key ใน KMS/HSM** (หรืออย่างน้อย secret manager + ไฟล์ 0600) — ตอนนี้โหลดจากไฟล์ PEM
- **Sender-constrained token** (mTLS-bound `cnf.x5t#S256` หรือ DPoP) ถ้าต้องการให้ token ที่หลุดใช้ไม่ได้เลย
- **Token ของผู้ใช้**: เพิ่ม trusted issuer (IdP ภายใน) ให้ exchange token ของ user → token ภายในได้
- Rate limit ต่อ client, metrics (Prometheus), hot-reload config
