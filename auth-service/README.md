# auth-service: ระบบ login และข้อมูลพนักงาน

ทำงานคู่กับ STS ผู้ใช้ login ด้วย username และรหัสผ่าน แล้ว auth-service จะขอ token จาก STS ให้ ได้ token ที่มี `sub = user:<uuid>`
ข้อมูลที่เก็บมีแค่ ชื่อ, สกุล, รหัสพนักงาน, username, รหัสผ่าน (เก็บเฉพาะ hash) และวันเกิด (เข้ารหัสไว้)

```
ผู้ใช้ ──POST /login──► auth-service ──ตรวจ argon2id──► PostgreSQL
                           │  (ถ้าผ่าน) user assertion + client assertion
                           ▼
                          STS ──► access token (sub=user:<uuid>, aud=employee-api, 5 นาที)
ผู้ใช้ ◄──────── token ─────┘
ผู้ใช้ ──GET /employees/me + Bearer──► auth-service (ตรวจ token เองด้วย JWKS)
```

## API

| Endpoint | ต้องใช้ | ผลลัพธ์ |
|---|---|---|
| `POST /login` `{username, password}` | – | token หรือ `403 password_change_required` |
| `POST /password/change` `{username, old_password, new_password}` | – | 204 |
| `GET /employees/me` | token ของผู้ใช้ | ข้อมูลของตัวเองครบทุก field รวมวันเกิด |
| `GET /admin` | — | หน้าเว็บจัดการพนักงาน (`web/admin.html` ฝังใน binary) เรียก API ข้างล่างด้วย token ของคนที่ login |
| `GET /employees` | `employees:read` | รายชื่อ + ค้นหา (`q`, `offset`, `limit`) ไม่มีวันเกิด · บันทึก log ทุกครั้ง |
| `GET /employees/{id}` | `employees:read` | ชื่อ, สกุล, รหัสพนักงาน · ถ้ามี `employees:pii` จะเห็นวันเกิดด้วย และระบบจะบันทึก log ทุกครั้ง |
| `POST /employees` | `employees:write` | สร้างพนักงานพร้อมรหัสชั่วคราว (แสดงครั้งเดียว) |
| `POST /employees/{id}/reset-password` | `employees:write` | รหัสชั่วคราวใหม่ + ปลดล็อก |
| `POST /employees/{id}/disable` | `employees:write` | ปิดบัญชี (กรณีลาออก) |

สิทธิ์ตาม role: `employee` → `employees:self` · `hr` → read, write, pii
ถ้าขอข้อมูลของคนอื่นโดยไม่มีสิทธิ์ ระบบจะตอบ **404** ไม่ใช่ 403 เพื่อไม่ให้รู้ว่ามี id นั้นอยู่จริง

## มาตรการความปลอดภัย

**ข้อมูล**
- รหัสผ่าน: hash ด้วย argon2id (64 MiB, 3 รอบ) และใส่ **pepper** ที่อยู่นอก DB ถ้า DB หลุดไปอย่างเดียวจะเดารหัสไม่ได้เลย
- วันเกิด: เข้ารหัสด้วย AES-256-GCM โดยผูก ciphertext ไว้กับ id ของพนักงาน ถ้าคัดลอกค่าที่เข้ารหัสไปใส่แถวอื่น จะถอดรหัสไม่ได้
- Username ที่ไม่มีในระบบจะเก็บเป็น HMAC เท่านั้น เพราะบางคนพิมพ์รหัสผ่านลงช่อง username
- เก็บ secret ทั้ง 3 ตัว (`AUTH_PEPPER`, `AUTH_HMAC_KEY`, `AUTH_DATA_KEY`) ไว้ใน env หรือ secret manager ไม่เก็บใน DB หรือไฟล์ config

**กัน brute force**
- ล็อกบัญชีเมื่อผิดติดกัน 5 ครั้ง ล็อก 1, 2, 4 … สูงสุด 60 นาที (เก็บใน DB จึงไม่หายตอน restart) และไม่ล็อกถาวร เพื่อไม่ให้คนร้ายสั่งล็อกบัญชีคนอื่นได้
- IP เดียวลอง ≥10 username หรือผิด ≥20 ครั้งใน 10 นาที → บล็อก IP 15 นาที
- จำกัด 30 ครั้งต่อนาทีต่อ IP
- ตอบ error ข้อความเดียวกันทุกกรณี และใช้เวลาตอบใกล้เคียงกัน (ไม่มี user นี้ก็ยัง hash หลอก) วัดจริงได้ ~0.13 วินาทีทั้งสองกรณี
- จำกัดจำนวน hash ที่ทำพร้อมกัน ถ้ามี login ถล่มเข้ามา ระบบจะตอบ 503 แทนที่จะใช้ RAM จนเครื่องล่ม

**Log การ login (`auth_events`)**
- บันทึกทุกเหตุการณ์ เช่น login สำเร็จ/ล้มเหลว, ล็อก, บล็อก IP, เปลี่ยน/รีเซ็ตรหัส, สร้าง/ปิดบัญชี, ดูข้อมูลของคนอื่น (`employee_viewed`, หรือ `pii_viewed` ถ้าเห็นวันเกิด) พร้อมข้อมูลว่าใครทำ
- คำขอที่ถูกปฏิเสธสิทธิ์ (`access_denied` พร้อม actor และ id ที่พยายามเข้าถึง) และ token ที่ตรวจไม่ผ่าน (`token_rejected` พร้อมเหตุผล เช่น `bad_signature`) ส่วน token ที่แค่หมดอายุจะไม่บันทึก
- สองอย่างหลังนี้ใครก็สั่งให้เกิดซ้ำได้ จึงบันทึกลงตารางได้ไม่เกิน 20 แถวต่อ IP หรือต่อผู้ใช้ใน 10 นาที ที่เกินจากนั้นยังเห็นใน log ของ process
- แต่ละแถวต่อ hash กับแถวก่อนหน้า (hash chain) ตรวจได้ด้วย `authctl verify-log`
- ใน DB แอปเพิ่มแถวได้อย่างเดียว ส่วน trigger กันการแก้และการลบแม้แต่จากเจ้าของตาราง

| ตรวจจับ | risk | แจ้งเตือน |
|---|---|---|
| login สำเร็จหลังผิด ≥3 ครั้ง | 80 | high |
| password spraying / IP brute force | 90 | high |
| login บัญชีที่ปิดแล้วด้วยรหัสที่ถูก | 60 | high |
| เปลี่ยนรหัสภายใน 30 นาทีหลัง login ที่ผิดปกติ | 80 | high |
| login จาก IP ที่ไม่เคยใช้ใน 90 วัน | 40 | medium |
| login นอกเวลางาน | 20 | – (นับรวมกับข้ออื่น) |
| บัญชีถูกล็อก / สร้างบัญชี HR | 60 / 40 | medium |
| token ลายเซ็นผิด / alg หรือ typ ผิด | 80 / 70 | high |
| token ใช้ kid ที่ไม่รู้จัก (หลัง refresh JWKS แล้ว) | 60 | medium |
| ถูกปฏิเสธสิทธิ์ | 30 | – |

การแจ้งเตือนจะเขียนลง log (`target=security_alert`) และส่งไป `alert_webhook` ถ้าตั้งค่าไว้ เรื่องเดียวกันจะแจ้งซ้ำไม่เกิน 1 ครั้งต่อ 10 นาที

## ติดตั้ง

```bash
# 1) ฐานข้อมูล (รันด้วย postgres)
psql -f migrations/001_setup.sql      # ถ้ารันไปแล้วข้ามได้
psql -f migrations/002_roles_actor.sql   # เพิ่ม role ของพนักงาน + คอลัมน์ actor

# 2) key และ secret
stsctl keygen /etc/auth/auth-service.pem      # เอา public_key ไปใส่ sts.toml (ดูข้างล่าง)
authctl gen-secrets > /etc/auth/secrets.env   # chmod 600, หรือเก็บใน secret manager
#    ⚠️ ถ้าทำ AUTH_PEPPER หรือ AUTH_DATA_KEY หาย = ทุกคนต้องรีเซ็ตรหัส และวันเกิดจะอ่านไม่ได้อีก ต้องสำรองไว้

# 3) เพิ่ม client ใน sts.toml แล้ว restart STS
#    [[clients]]
#    id = "auth-service"
#    public_keys = ["<public_key>"]
#    user_grants = { employee-api = ["employees:self", "employees:read", "employees:write", "employees:pii"] }

# 4) สร้างบัญชี HR คนแรก แล้วเริ่ม service
export DATABASE_URL=postgres://auth_app:<รหัส>@db.internal/hr
set -a; . /etc/auth/secrets.env; set +a
authctl create-hr HR-001 สมศรี มีสุข 1988-03-14 somsri.m
auth-service auth.toml
```

TLS ของ STS ต้องเป็น cert ที่ออกโดย CA (แม้จะเป็น CA ภายในก็ได้) ใช้ cert แบบ self-signed ตัวเดียวไม่ได้ เพราะ rustls จะปฏิเสธ cert ที่เป็นทั้ง CA และ server ในตัวเดียวกัน

## ทดสอบ

```bash
ADMIN_DATABASE_URL=postgres://postgres@localhost/authtest ./scripts/test-integration.sh
```
ทดสอบกับ PostgreSQL จริงและ STS ที่รันผ่าน TCP จริง ผ่าน 10 กรณี: flow เต็มของ HR และพนักงาน, ดูข้อมูลคนอื่นไม่ได้, ล็อกบัญชีแล้วให้ HR รีเซ็ต,
error ของ unknown user กับรหัสผิดเหมือนกัน, password spraying, rate limit, สำเร็จหลังผิดหลายครั้ง, IP ใหม่ + เปลี่ยนรหัส, บัญชีที่ปิดแล้ว,
การเข้ารหัสวันเกิด + สลับ ciphertext ข้ามแถว, การแก้ log ถูกตรวจพบ

## ข้อจำกัดตอนนี้
- ตัวนับต่อ IP อยู่ใน memory ถ้ารันหลาย instance ต้องย้ายไป Redis
- ยังไม่มี MFA (แนะนำ TOTP สำหรับบัญชี HR เป็นขั้นต่อไป)
- ยังไม่มีการแจ้งเตือนถึงตัวพนักงานเอง (ตอนนี้แจ้งไปที่ webhook ของทีม IT)
