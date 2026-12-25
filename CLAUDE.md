# CLAUDE.md: ระบบ auth ภายใน

ระบบยืนยันตัวตนภายในองค์กร มี 2 ส่วนที่เขียนด้วย Rust และใช้ PostgreSQL ผู้ใช้หลักคุยภาษาไทย ให้ตอบเป็นภาษาไทย ส่วนโค้ด, ชื่อตัวแปร และ comment ในโค้ดใช้ภาษาอังกฤษ

## โครงสร้าง

```
sts/                      Security Token Service (crate: sts, มีทั้ง lib และ bin)
  src/jwt.rs              JWT แบบเข้มงวด: Ed25519 (alg=EdDSA) เท่านั้น, บังคับ typ
  src/sts.rs              POST /token (client_credentials, token-exchange, user assertion), JWKS, metadata
  src/config.rs           sts.toml → clients, grants / exchange / user_grants
  src/keys.rs             keyring + rotation, kid = RFC 7638 thumbprint
  src/replay.rs           cache ของ jti (กัน replay)
  src/verifier.rs         lib ให้ service ปลายทางใช้ verify token เองในเครื่อง
  src/bin/stsctl.rs       keygen / pubkey / assert
  tests/e2e.rs            integration tests (ไม่ต้องใช้ DB)
  examples/bench.rs       benchmark

auth-service/             login พนักงาน + ข้อมูลพนักงาน (ใช้ sts เป็น path dependency)
  src/api.rs              routes ทั้งหมด, authenticate(), ตรวจสิทธิ์
  src/crypto.rs           argon2id + pepper, AES-256-GCM (AAD = employee id), HMAC username, password policy
  src/audit.rs            auth_events แบบ hash chain + verify_chain
  src/guard.rs            ตัวนับต่อ IP: spraying / brute force / rate limit (อยู่ใน memory)
  src/alerts.rs           แจ้งเตือน → log target=security_alert + webhook (กันแจ้งซ้ำ 10 นาที)
  src/web.rs              เสิร์ฟ web/admin.html ที่ GET /admin พร้อม CSP แบบ hash (ห้ามใช้ inline style=/onclick= และห้ามเก็บ token ลง storage)
  web/admin.html          หน้าจัดการพนักงาน ไฟล์เดียว ฝังใน binary
  src/sts_client.rs       ขอ token จาก STS, ดึง JWKS ใหม่เป็นรอบ
  src/bin/authctl.rs      gen-secrets / create-hr / verify-log
  migrations/             001_setup.sql, 002_roles_actor.sql (รันด้วย postgres)
  tests/integration.rs    ต้องใช้ PostgreSQL จริง
```

## คำสั่งที่ใช้บ่อย

```bash
# STS
cd sts && cargo test && cargo clippy --all-targets
cargo run --release --example bench

# auth-service: unit tests (ไม่ต้องใช้ DB)
cd auth-service && cargo test --lib

# auth-service: integration tests (ต้องใช้ DB สำหรับทดสอบ ห้ามชี้ไป DB จริง)
ADMIN_DATABASE_URL=postgres://postgres@localhost:5432/authtest ./scripts/test-integration.sh
```

เสร็จงานแล้วต้องผ่านทั้งหมดนี้: `cargo test` ทั้งสอง crate และ `cargo clippy --all-targets` ไม่มี warning
Rust edition 2024 ใช้ let-chains (`if let ... && ...`) ได้

## กฎความปลอดภัยที่ห้ามทำผิด

ถ้างานไหนต้องผ่อนกฎเหล่านี้ ให้หยุดแล้วถามผู้ใช้ก่อน

**STS**
- รับเฉพาะ `alg = EdDSA` ห้ามเพิ่ม HS256, RSA หรือ `none` และต้องตรวจลายเซ็นด้วย `verify_strict`
- ทุก token ต้องมี `typ` และตรวจให้ตรงชนิด: `at+jwt` / `client-authentication+jwt` / `user-assertion+jwt`
- Access token มี `aud` ได้ค่าเดียว และอายุไม่เกิน 28800 วินาที (8 ชม., `MAX_TOKEN_TTL_SECS`) ค่าเริ่มต้นในโค้ดคือ 300 และ deploy ใช้ 28800 ตามที่ผู้ใช้เลือก (ผ่อนจาก 3600 เมื่อ 2026-12-20) ห้ามขยายเกินนี้
- Assertion ทุกชนิดใช้ได้ครั้งเดียว (`jti`) และอายุไม่เกิน `max_assertion_ttl`
- ชื่อ client ห้ามขึ้นต้นด้วย `user:` เพราะ namespace นี้สงวนไว้ให้ผู้ใช้
- ถ้าขอ scope เกินสิทธิ์ ต้อง **reject** ห้ามตัดลดเงียบๆ
- Error ที่ส่งให้ client ห้ามบอกเหตุผลละเอียด (เช่นตอบแค่ `invalid_client`) รายละเอียดให้ไปอยู่ใน log ภายใน

**auth-service**
- ห้ามเก็บ, log หรือส่งรหัสผ่านกลับไปใน response ในรูปตัวจริงเด็ดขาด เก็บได้แค่ `password_hash` (argon2id + pepper)
- รหัสผ่านขั้นต่ำ 5 ตัว (`MIN_PASSWORD_LEN`) ตามที่ผู้ใช้ยืนยันเมื่อ 2026-12-25 (ผ่อนจาก 12) ห้ามลดต่ำกว่านี้ และห้ามถอดการตรวจรหัสเดาง่าย (`COMMON`, ตัวเรียง, ตัวซ้ำ, เหมือน username ทั้งคำ) ถ้าเปลี่ยนตัวเลขต้องแก้ข้อความใน crypto.rs, web/admin.html และ docs/MANUAL.md ด้วย
- วันเกิดเก็บในรูปเข้ารหัสเท่านั้น (`birth_date_enc`) และต้องใช้ employee id เป็น AAD
- ห้ามใส่ข้อมูลส่วนตัว (ชื่อ, วันเกิด) ลงใน token ใส่ได้แค่ `sub = user:<uuid>`
- Login ที่ล้มเหลวทุกกรณีต้องตอบ `ApiError::InvalidCredentials` เหมือนกัน และกรณีไม่มี user ต้องเรียก `verify_dummy` ให้ใช้เวลาเท่ากัน
- ถ้าขอข้อมูลคนอื่นโดยไม่มีสิทธิ์ ให้ตอบ **404** ไม่ใช่ 403
- งาน argon2 ต้องผ่าน `App::hash_blocking` เสมอ (มี semaphore + spawn_blocking)
- เหตุการณ์ด้านความปลอดภัยใหม่ทุกอย่างต้องบันทึกผ่าน `audit::append` เท่านั้น ห้าม INSERT เข้า `auth_events` ตรงๆ เพราะจะทำให้ hash chain พัง
- ถ้าเพิ่ม field ใน `audit::Event` ต้องเพิ่มใน `canonical()` ด้วย ถ้าแก้ canonical ของแถวเดิม log เก่าทั้งหมดจะตรวจไม่ผ่าน
- secret (`AUTH_PEPPER`, `AUTH_HMAC_KEY`, `AUTH_DATA_KEY`) อ่านจาก env เท่านั้น ห้ามย้ายไปไว้ใน config หรือ DB

**ฐานข้อมูล**
- แอปต่อ DB ด้วย `auth_app` ส่วนตารางเป็นของ `auth_owner` ห้ามให้แอปต่อ DB ในฐานะเจ้าของตาราง
- ห้าม GRANT สิทธิ์ UPDATE, DELETE หรือ TRUNCATE ของ `auth_events` ให้ `auth_app`
- ใน SQL ต้อง bind ค่าทุกครั้ง (`$1`) ห้ามต่อ string

## การเพิ่ม endpoint ใหม่ใน auth-service

1. ใช้ extractor `Caller` (ตรวจ token ให้แล้ว) และ `Meta` (IP + user agent)
2. ตรวจสิทธิ์ด้วย `app.require(&caller, &meta, "scope", "<ชื่อ action>", target).await?` (บันทึก `access_denied` ให้เอง) หรือ `caller.user_id()` สำหรับข้อมูลของตัวเอง ถ้าต้องปฏิเสธด้วยเงื่อนไขอื่น ให้ใช้ `app.deny(...)` อย่าคืน error เงียบๆ
3. ถ้ามีการแก้ข้อมูล หรือดูข้อมูลส่วนตัวของคนอื่น ให้บันทึก `audit::append` พร้อมใส่ `actor = caller.0.sub`
4. ถ้าเพิ่ม scope ใหม่ ต้องเพิ่มทั้ง `user_grants` ใน sts.toml และ `role_scopes` ใน auth.toml
5. เขียน integration test ทั้งกรณีที่ได้รับอนุญาตและกรณีที่ต้องถูกปฏิเสธ

## Migration

- สร้างไฟล์ใหม่เป็น `migrations/00N_*.sql` ห้ามแก้ไฟล์เดิมที่ผู้ใช้รันไปแล้ว
- ต้องรันซ้ำได้ (`IF NOT EXISTS`, ใช้ `DO $$` ตรวจก่อนสร้าง) และใช้ได้ใน pgAdmin, DBeaver, SQL Editor ของ Supabase
- **ห้ามใช้ psql meta-command** (`\password`, `\c` ฯลฯ) และหลีกเลี่ยง `SET ROLE` ให้สร้างตารางก่อนแล้ว `ALTER TABLE ... OWNER TO auth_owner` แทน
- ก่อนส่งให้ผู้ใช้ ต้องทดสอบกับ PostgreSQL จริงว่ารันได้ทั้งรอบแรกและรอบซ้ำ
- ถ้าต้องเพิ่มคอลัมน์ ให้เพิ่มใน `scripts/test-integration.sh` ด้วยถ้าจำเป็น

## ปัญหาที่เคยเจอ

- TLS ของ STS: rustls ไม่รับ cert แบบ self-signed ตัวเดียว (`CaUsedAsEndEntity`) ต้องสร้าง CA แล้วออก cert ของ server แยก และให้ auth-service ชี้ `sts_ca_cert` ไปที่ไฟล์ CA
- issuer ของ STS ต้องขึ้นต้นด้วย `https://` ถ้าทดสอบในเครื่อง ให้แยก `sts_url` (ที่อยู่ที่ต่อจริง) ออกจาก `sts_issuer` (ค่าในตัว token)
- argon2 ใน test ใช้ `Passwords::new_insecure_for_tests` ห้ามใช้ใน production
- integration tests รันพร้อมกันบน DB เดียว ทุก test ต้องสุ่ม username และ IP เอง (ดู `uniq()` / `rand_ip()`)

## ข้อจำกัดที่รู้อยู่แล้ว (งานที่ทำต่อได้)

- replay cache ของ STS และตัวนับต่อ IP ของ auth-service อยู่ใน memory ถ้ารันหลาย instance ต้องย้ายไป Redis
- token เพิกถอนไม่ได้: คนที่ถูก disable หรือ reset รหัสผ่านยังใช้ token เดิมได้จนหมดอายุ (สูงสุด 8 ชม.) ถ้าต้องการปิดช่องนี้ ให้ทำ refresh token หรือเช็ค `disabled_at` ใน `Caller`
- ยังไม่มี MFA (TOTP สำหรับบัญชี HR), rate limit ฝั่ง STS, metrics (Prometheus) และการเก็บ signing key ใน KMS
