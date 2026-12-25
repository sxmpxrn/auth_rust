# คู่มือการใช้งานระบบ auth ภายใน

คู่มือนี้สำหรับทีมที่ใช้งานและดูแลระบบ แบ่งเป็น 3 ส่วน:

1. [ผู้ใช้ทั่วไปและ HR](#1-ผู้ใช้ทั่วไปและ-hr) ใช้ login, เปลี่ยนรหัส และจัดการพนักงาน
2. [นักพัฒนาที่เรียก API](#2-นักพัฒนาที่เรียก-api) มีรายการ endpoint, รูปแบบข้อมูล และ error
3. [ผู้ดูแลระบบ](#3-ผู้ดูแลระบบ) ดูแลเรื่อง deploy, อัปเดต, สำรอง secret และแก้ปัญหา

วิธีติดตั้งตั้งแต่ศูนย์อยู่ใน [`deploy/README.md`](../deploy/README.md)

---

## ภาพรวม

| ส่วน | หน้าที่ | เข้าถึงจาก |
|---|---|---|
| **auth-service** | login, เปลี่ยนรหัสผ่าน, ข้อมูลพนักงาน, บันทึก audit log | `https://<host>:9444` |
| **STS** | ออก access token (JWT ลงลายเซ็น Ed25519) | ภายใน stack เท่านั้น |
| **PostgreSQL** | เก็บข้อมูลพนักงานและ log | auth-service เท่านั้น (role `auth_app`) |

ที่อยู่ของระบบเรา (ตรวจได้ที่ `/healthz` ต้องตอบ `ok`):

| เรียกจาก | URL |
|---|---|
| เครื่องในวง LAN 192.168.100.x (เครื่องนักพัฒนา, เครื่องพนักงาน) | **`https://192.168.100.130:9444`** |
| เครื่องในวง mgmt 192.168.30.x | `https://192.168.30.11:9444` |
| container บน webserver ที่ต่อ network `auth_internal` | `https://auth-service:9443` |
| บน webserver เอง | `https://localhost:9444` |

**สิ่งที่ระบบรับประกัน**
- ไม่เก็บรหัสผ่านตัวจริง เก็บเฉพาะ hash (argon2id + pepper)
- วันเกิดเก็บแบบเข้ารหัส (AES-256-GCM)
- token มีแค่ `sub = user:<uuid>` ไม่มีชื่อหรือข้อมูลส่วนตัว และมีอายุ **8 ชั่วโมง**
- ทุกการ login, การเปลี่ยนรหัส และการดูข้อมูลคนอื่น ถูกบันทึกใน audit log แบบ hash chain ถ้ามีคนแก้ log จะตรวจพบได้

### CA certificate (`ca.crt`)

ระบบใช้ CA ภายใน เครื่องที่จะเรียก API ต้องมีไฟล์ `ca.crt` ก่อน ขอไฟล์ได้จากผู้ดูแล ไฟล์นี้เปิดเผยได้ ไม่ใช่ความลับ

ตรวจว่าเป็นตัวที่ถูกต้อง: เปิดไฟล์ด้วย Notepad บรรทัดแรกต้องเป็น `-----BEGIN CERTIFICATE-----` และ**ต้องไม่มีบรรทัดว่างแทรกระหว่างบรรทัด** ถ้ามี ให้ขอไฟล์ใหม่จากผู้ดูแล (ดูวิธีเอาไฟล์ในหัวข้อ 3.6)

- **curl:** ใส่ `--cacert ca.crt` (บน Windows ต้องเพิ่ม `--ssl-no-revoke`)
- **Windows / PowerShell / .NET:** ติดตั้งให้ Windows เชื่อถือครั้งเดียว:
  ```powershell
  Import-Certificate -FilePath .\ca.crt -CertStoreLocation Cert:\CurrentUser\Root
  ```
  Windows จะถามยืนยัน ให้กด Yes ถ้าเคยติดตั้ง CA ตัวเก่า (ชื่อ `auth internal CA`) ไว้ ให้ลบออกก่อนที่ `certmgr.msc` → Trusted Root Certification Authorities
  ทดสอบ: `Invoke-RestMethod https://192.168.100.130:9444/healthz` ต้องได้ `ok`
- **Node.js:** ไม่ใช้ cert store ของ Windows ให้ตั้ง `NODE_EXTRA_CA_CERTS=C:\path\to\ca.crt`
- **Python (`requests`):** ใส่ `verify="ca.crt"`

cert ของ server ออกให้ `192.168.100.130`, `192.168.30.11`, `auth-service` และ `localhost` เท่านั้น ถ้าเรียกผ่าน IP หรือชื่ออื่นจะเจอ error ว่าชื่อไม่ตรง ถ้าต้องการเพิ่มชื่อ ให้แจ้งผู้ดูแล (ดูหัวข้อ 3.6)

---

## 1. ผู้ใช้ทั่วไปและ HR

### 1.1 บทบาท (role)

| role | ทำอะไรได้ |
|---|---|
| `employee` | ดูข้อมูลของตัวเอง และเปลี่ยนรหัสผ่านของตัวเอง |
| `hr` | ทำได้ทุกอย่างที่ employee ทำได้ และยังสร้างพนักงาน, ดูข้อมูลพนักงานคนอื่น (รวมวันเกิด), รีเซ็ตรหัส และปิดบัญชีได้ |

### 1.2 เข้าใช้งานครั้งแรก

1. HR สร้างบัญชีให้ แล้วส่ง **username และรหัสผ่านชั่วคราว** ให้ทางช่องทางที่ปลอดภัย
2. login ด้วยรหัสชั่วคราว ระบบจะตอบว่า `password_change_required` (403)
3. เปลี่ยนรหัสผ่านด้วย `POST /password/change`
4. login ด้วยรหัสใหม่ จะได้ access token

### 1.3 กฎของรหัสผ่าน

- ยาว **5–128 ตัวอักษร** แนะนำให้ใช้ 12 ตัวขึ้นไป โดยเฉพาะบัญชี HR
- ห้ามเหมือนกับ username ทั้งคำ (มี username เป็นส่วนหนึ่งได้ แต่ไม่แนะนำ เพราะเดาง่าย)
- ห้ามเป็นรหัสที่เดาง่าย (เช่น `admin`, `password`, `qwerty`), ตัวเรียงกันทั้งหมด (เช่น `12345`, `abcde`) หรือตัวอักษรเดียวซ้ำกันทั้งหมด
- ห้ามซ้ำกับรหัสเดิม
- ไม่บังคับให้ผสมตัวพิมพ์ใหญ่หรือสัญลักษณ์ (ตามแนวทาง NIST) **ความยาวสำคัญที่สุด** แนะนำให้ใช้ประโยคยาวๆ ที่จำง่าย

### 1.4 username

ต้องเป็นตัวพิมพ์เล็กเท่านั้น ใช้ได้ `a-z`, `0-9`, `.`, `_`, `-` และยาว 3–64 ตัว เช่น `somchai.j` หรือ `it_admin`

### 1.5 การล็อกบัญชี

| สถานการณ์ | ผล |
|---|---|
| ใส่รหัสผิดติดกัน 5 ครั้ง | บัญชีถูกล็อก 1 นาที ถ้าผิดซ้ำอีก เวลาล็อกจะเพิ่มเป็น 2, 4, 8 นาทีไปเรื่อยๆ สูงสุด 1 ชั่วโมง |
| เครื่องหนึ่ง (IP) ใส่ผิด 20 ครั้งใน 10 นาที หรือลองหลายบัญชี | IP นั้นถูกบล็อก 15 นาที |
| ส่งคำขอถี่เกิน 30 ครั้งต่อนาที | ได้ 429 ให้รอสักครู่ |

"IP" ในตารางคือ IP ของเครื่องผู้ใช้ ถ้าเว็บเรียก auth ผ่าน proxy ต้องตั้งค่าตามหัวข้อ 3.8 ก่อน ไม่อย่างนั้นทุกคนจะถูกนับเป็น IP เดียวกัน

ระบบตอบข้อความเดียวกันทุกกรณีที่ login ไม่ผ่าน คือ "username หรือรหัสผ่านไม่ถูกต้อง หรือบัญชีถูกระงับชั่วคราว" เพื่อไม่ให้คนนอกเดาได้ว่ามี username นี้อยู่หรือไม่ ถ้าลืมรหัสหรือโดนล็อก ให้ติดต่อ HR เพื่อรีเซ็ต

### 1.6 งานของ HR

เปิด **`https://192.168.100.130:9444/admin`** ในเบราว์เซอร์แล้ว login ด้วยบัญชี HR (เครื่องต้องติดตั้ง `ca.crt` ก่อน ไม่อย่างนั้นเบราว์เซอร์จะเตือนเรื่อง cert)

- ค้นหาและดูพนักงาน, เพิ่มพนักงาน, รีเซ็ตรหัสผ่าน และปิดบัญชีได้จากหน้านี้ พนักงานทั่วไปก็เข้าได้ แต่เห็นแค่ข้อมูลของตัวเองและหน้าเปลี่ยนรหัส
- ถ้าใช้รหัสชั่วคราวอยู่ หน้านี้จะให้ตั้งรหัสใหม่ทันที
- token ไม่ถูกเก็บลงเครื่อง ถ้า refresh หรือปิดแท็บต้อง login ใหม่ ใช้เสร็จให้กด "ออกจากระบบ"

| งาน | endpoint |
|---|---|
| ดูรายชื่อและค้นหาพนักงาน | `GET /employees` |
| สร้างพนักงาน (ได้รหัสชั่วคราวกลับมา **ครั้งเดียว**) | `POST /employees` |
| ดูข้อมูลพนักงาน | `GET /employees/{id}` |
| รีเซ็ตรหัสผ่าน (ได้รหัสชั่วคราวใหม่ ผู้ใช้ต้องเปลี่ยนตอน login) | `POST /employees/{id}/reset-password` |
| ปิดบัญชี (เช่น พนักงานลาออก) | `POST /employees/{id}/disable` |

- ระบบ**ไม่มีการลบพนักงาน** มีเฉพาะการปิดบัญชี ประวัติจึงยังอยู่ครบใน log
- ปิดบัญชีของตัวเองไม่ได้
- ทุกครั้งที่ HR ดูข้อมูลของคนอื่น ระบบจะบันทึกไว้ใน audit log ว่าใครดู
- ถ้าสร้างบัญชี HR ใหม่ ระบบจะส่งแจ้งเตือน (severity medium)

---

## 2. นักพัฒนาที่เรียก API

### 2.1 ข้อกำหนดทั่วไป

- ทุก request และ response เป็น JSON (`Content-Type: application/json`)
- body มีขนาดได้ไม่เกิน 16 KB
- ถ้าส่ง field ที่ระบบไม่รู้จัก จะได้ **400**
- endpoint ที่ต้องมี token ให้ส่ง `Authorization: Bearer <access_token>`
- token มีอายุ 8 ชั่วโมง (28800 วินาที ดูจาก `expires_in`) ถ้าหมดอายุให้ login ใหม่ ระบบไม่มี refresh token
- ⚠️ token เพิกถอนไม่ได้: ถ้า HR สั่ง disable พนักงานหรือ reset รหัสผ่าน token ที่ออกไปแล้วยังใช้ได้จนหมดอายุ ระบบปลายทางที่ต้องตัดสิทธิ์ทันทีต้องเช็คสถานะเอง และห้ามเก็บ token ไว้ใน log หรือ URL
- ทุก response มี header `Cache-Control: no-store`

### 2.2 Endpoints

| Method | Path | ต้องมี token | สิทธิ์ (scope) | สำเร็จ |
|---|---|---|---|---|
| GET | `/healthz` | ไม่ | ไม่ต้องมี | 200 `ok` |
| GET | `/admin` | ไม่ (login ในหน้าเว็บ) | ไม่ต้องมี | 200 HTML |
| POST | `/login` | ไม่ | ไม่ต้องมี | 200 |
| POST | `/password/change` | ไม่ (ใช้รหัสเดิม) | ไม่ต้องมี | 204 |
| GET | `/employees/me` | ✅ | token ของผู้ใช้ | 200 |
| GET | `/employees` | ✅ | `employees:read` | 200 |
| GET | `/employees/{id}` | ✅ | เป็นเจ้าของข้อมูล หรือมี `employees:read` | 200 |
| POST | `/employees` | ✅ | `employees:write` | 201 |
| POST | `/employees/{id}/reset-password` | ✅ | `employees:write` | 200 |
| POST | `/employees/{id}/disable` | ✅ | `employees:write` | 204 |

scope ของแต่ละ role:

| role | scope ที่ได้ |
|---|---|
| `employee` | `employees:self` |
| `hr` | `employees:self employees:read employees:write employees:pii` |

### 2.3 รายละเอียดแต่ละ endpoint

**POST /login**
```json
{ "username": "somchai.j", "password": "..." }
```
response 200:
```json
{ "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 28800, "scope": "employees:self" }
```
ถ้ายังไม่ได้เปลี่ยนรหัสชั่วคราว จะได้ **403** `password_change_required`

**POST /password/change**
```json
{ "username": "somchai.j", "old_password": "...", "new_password": "..." }
```
สำเร็จได้ 204 (ไม่มี body) ถ้ารหัสใหม่ไม่ผ่านกฎ จะได้ 400 พร้อมข้อความบอกว่าผิดข้อไหน

**GET /employees/me** และ **GET /employees/{id}**
```json
{
  "id": "6f1c...-uuid",
  "employee_code": "HR-001",
  "first_name": "สมชาย",
  "last_name": "ใจดี",
  "role": "employee",
  "disabled": false,
  "username": "somchai.j",
  "birth_date": "1990-01-01"
}
```
`username` และ `birth_date` จะมีก็ต่อเมื่อดูข้อมูลของตัวเอง หรือผู้เรียกมี scope `employees:pii`

**GET /employees** (HR) รับ query `q` (ค้นจากชื่อ, รหัสพนักงาน หรือ username), `offset` (เริ่มที่ 0) และ `limit` (1–100 ค่าเริ่มต้น 50)
```json
{ "total": 1, "items": [ { "id": "uuid", "employee_code": "EMP-0042", "first_name": "สมหญิง", "last_name": "ทดสอบ", "role": "employee", "disabled": false, "username": "somying.t" } ] }
```
ไม่มีวันเกิดในรายการนี้ ส่วน `username` จะแสดงและค้นได้ก็ต่อเมื่อมี scope `employees:pii` ทุกครั้งที่เรียก ระบบบันทึก `employees_listed` ใน audit log (ไม่บันทึกคำค้น)

**POST /employees** (HR)
```json
{
  "employee_code": "EMP-0042",
  "first_name": "สมหญิง",
  "last_name": "ทดสอบ",
  "birth_date": "1995-05-05",
  "username": "somying.t",
  "role": "employee"
}
```
- `role` ไม่บังคับ ถ้าไม่ส่งจะเป็น `employee` ใส่ได้แค่ `employee` หรือ `hr`
- `employee_code` ใช้ได้ `A-Z`, `0-9`, `-` และยาวไม่เกิน 32 ตัว
- ถ้า `employee_code` หรือ `username` ซ้ำกับที่มีอยู่ จะได้ **409**

response 201:
```json
{ "id": "uuid", "username": "somying.t", "temporary_password": "xxxxxxxxxxxxxxxx" }
```
ระบบแสดง `temporary_password` **ครั้งเดียว** และไม่เก็บตัวจริงไว้ที่ใดเลย

**POST /employees/{id}/reset-password** (HR) ได้ response 200 `{ "temporary_password": "..." }` และระบบจะปลดล็อกบัญชีให้ด้วย

**POST /employees/{id}/disable** (HR) ได้ response 204

### 2.4 Error

ทุก error มีรูปแบบเดียวกัน:
```json
{ "error": "invalid_credentials", "message": "ข้อความภาษาไทย" }
```

| HTTP | `error` | เมื่อไร |
|---|---|---|
| 400 | `bad_request` | ข้อมูลไม่ถูกต้อง เช่นรหัสสั้นไป, username ผิดรูปแบบ, field เกิน |
| 401 | `invalid_credentials` | login หรือเปลี่ยนรหัสไม่ผ่าน (รวมกรณีบัญชีถูกล็อกหรือปิดไปแล้ว) |
| 401 | `unauthorized` | ไม่มี token, token ผิด หรือหมดอายุ |
| 403 | `password_change_required` | ต้องเปลี่ยนรหัสชั่วคราวก่อน |
| 403 | `forbidden` | ไม่มีสิทธิ์ทำ action นี้ |
| 404 | `not_found` | ไม่พบข้อมูล **หรือไม่มีสิทธิ์ดูข้อมูลของคนอื่น** (ตั้งใจตอบ 404 แทน 403 เพื่อไม่ให้รู้ว่ามี id นี้อยู่) |
| 409 | `conflict` | รหัสพนักงานหรือ username ซ้ำ |
| 429 | `too_many_requests` | เรียกถี่เกินไป |
| 503 | `busy` | ระบบกำลังทำงานหนัก ให้ลองใหม่ |
| 500 | `internal` | ข้อผิดพลาดภายใน ให้แจ้งผู้ดูแลพร้อมเวลาที่เกิด |

### 2.5 ตัวอย่าง: PowerShell (Windows)

ต้องติดตั้ง `ca.crt` ตามหัวข้อ "CA certificate" ก่อน

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$api  = 'https://192.168.100.130:9444'
$cred = Get-Credential -Message 'login ระบบ auth'      # หน้าต่างให้กรอก username/password ไม่แสดงบนจอ
$body = @{ username = $cred.UserName; password = $cred.GetNetworkCredential().Password } | ConvertTo-Json
$tok  = Invoke-RestMethod -Method Post -Uri "$api/login" -ContentType 'application/json' -Body $body
$h    = @{ Authorization = "Bearer $($tok.access_token)" }

Invoke-RestMethod -Uri "$api/employees/me" -Headers $h
```

HR สร้างพนักงาน:
```powershell
$new = @{ employee_code='EMP-0042'; first_name='สมหญิง'; last_name='ทดสอบ'; birth_date='1995-05-05'; username='somying.t' } | ConvertTo-Json
$r = Invoke-RestMethod -Method Post -Uri "$api/employees" -Headers $h -ContentType 'application/json; charset=utf-8' `
       -Body ([Text.Encoding]::UTF8.GetBytes($new))
$r.id; $r.temporary_password
```
ต้องส่ง body เป็น UTF-8 bytes แบบในตัวอย่าง ไม่อย่างนั้นชื่อภาษาไทยจะเพี้ยนใน PowerShell 5.1

### 2.6 ตัวอย่าง: bash / curl (Linux)

```bash
set +H                                     # ไม่ให้ bash แปลความหมายเครื่องหมาย ! ในรหัส
API=https://192.168.100.130:9444
c() { curl -sS --cacert ca.crt -H 'Content-Type: application/json' -w '\nHTTP %{http_code}\n' "$@"; }

read -rp "username: " U; read -rsp "password: " P; echo
TOKEN=$(curl -sS --cacert ca.crt -H 'Content-Type: application/json' -X POST $API/login \
  -d "{\"username\":\"$U\",\"password\":\"$P\"}" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

c $API/employees/me -H "Authorization: Bearer $TOKEN"
unset P TOKEN
```

**ข้อควรระวัง**
- อย่าพิมพ์รหัสผ่านลงในบรรทัดคำสั่งตรงๆ เพราะจะติดอยู่ใน history ของ shell ให้ใช้ `read -s` หรือ `Get-Credential` แบบในตัวอย่าง
- อย่าเก็บ token ลงไฟล์ หรือเขียนลง log

---

## 3. ผู้ดูแลระบบ

### 3.1 ระบบที่ติดตั้งอยู่

| รายการ | ค่า |
|---|---|
| Portainer stack | `auth` บน environment **webserver** |
| Image | `ghcr.io/sxmpxrn/auth-rust` และ `ghcr.io/sxmpxrn/auth-rust-configinit` (build อัตโนมัติด้วย GitHub Actions) |
| auth-service | port **9444** บน webserver (`192.168.100.130` วง LAN, `192.168.30.11` วง mgmt) ควรตั้ง IP `.130` เป็นแบบคงที่ หรือทำ DHCP reservation ไว้ |
| `AUTH_HOSTS` ปัจจุบัน | `192.168.30.11,192.168.100.130` |
| Database | PostgreSQL ที่ `192.168.20.10:5432` (วง db-net) database `auth` |
| Container | `auth-config-init-1` (exited 0 ถือว่าปกติ), `auth-sts-1`, `auth-auth-service-1` |

ห้ามเพิ่ม replica ของ `sts` หรือ `auth-service` เพราะตัวนับต่อ IP และ replay cache เก็บอยู่ใน memory ของแต่ละตัว

### 3.2 คำสั่งที่ใช้บ่อย

รันจาก Portainer (Containers → `auth-auth-service-1` → Console) หรือ SSH เข้า webserver แล้วใส่ `docker exec auth-auth-service-1` นำหน้า

| คำสั่ง | ใช้ทำอะไร |
|---|---|
| `authctl create-hr <code> <ชื่อ> <สกุล> <YYYY-MM-DD> <username>` | สร้างบัญชี HR (ใช้ตอนเริ่มระบบ หรือเมื่อไม่มี HR เหลือ) |
| `authctl verify-log` | ตรวจว่า audit log ไม่ถูกแก้ไข ต้องได้ `OK — N events, hash chain intact` |

ดูสถานะและ log:
```bash
docker ps --format 'table {{.Names}}\t{{.Status}}'
docker logs --tail 50 auth-auth-service-1
curl -sk https://localhost:9444/healthz
```

### 3.3 อัปเดตเวอร์ชัน

1. push โค้ดขึ้น `main` แล้ว GitHub Actions จะ build image ให้ ดูผลได้ที่แท็บ Actions ต้องเป็น ✅
2. ถ้ามีไฟล์ migration ใหม่ (`auth-service/migrations/00N_*.sql`) ให้รันใน pgAdmin บน database `auth` ด้วย superuser **ก่อน**
3. Portainer → Stacks → `auth` → **Pull and redeploy**

ย้อนเวอร์ชัน: ตั้ง `IMAGE_TAG=<commit sha เต็ม>` ใน Environment variables ของ stack แล้ว redeploy

### 3.4 Environment variables ของ stack

| ตัวแปร | แก้ได้ไหม |
|---|---|
| `AUTH_PORT`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_SSLMODE` | ✅ แก้ใน Portainer แล้วกด Update the stack |
| `AUTH_APP_DB_PASSWORD` | ⚠️ ต้องรัน `ALTER ROLE auth_app WITH PASSWORD '...'` บน DB ให้ตรงกันด้วย |
| `AUTH_HOSTS` | ⚠️ ต้องสร้าง config ใหม่ ดูหัวข้อ 3.6 |
| `AUTH_TRUSTED_PROXIES` | ✅ IP ของ proxy ที่เชื่อถือ (ดูหัวข้อ 3.8) แก้แล้วกด Update the stack |
| `TOKEN_TTL_SECS` | ✅ อายุ access token เป็นวินาที 1–28800 (ค่าเริ่มต้น 28800 = 8 ชม.) แก้แล้วกด Update the stack จากนั้นรัน `docker restart auth-sts-1` |
| `AUTH_PEPPER`, `AUTH_HMAC_KEY`, `AUTH_DATA_KEY` | ❌ **ห้ามแก้** ถ้าแก้ ทุกคนจะ login ไม่ได้ และวันเกิดที่เข้ารหัสไว้จะอ่านไม่ได้อีกเลย |

### 3.5 สำรองข้อมูล (สำคัญ)

| ต้องสำรอง | เพราะ |
|---|---|
| ไฟล์ `stack.env` (โดยเฉพาะ 3 secret) | ถ้าหาย จะกู้รหัสผ่านและวันเกิดคืนไม่ได้ |
| database `auth` (`pg_dump`) | ข้อมูลพนักงานและ audit log |
| volume `auth_sts-config`, `auth_auth-config`, `auth_ca` | key และ cert ของระบบ ถ้าหายสร้างใหม่ได้ แต่ต้องแจก `ca.crt` ใหม่ |

- เก็บ `stack.env` ใน password manager หรือที่เก็บ secret ขององค์กร
- **ห้ามเอา `stack.env` ขึ้น git** เพราะ repo นี้เป็น public

### 3.6 เพิ่ม IP หรือชื่อใน cert (`AUTH_HOSTS`)

1. Stacks → `auth` → แก้ `AUTH_HOSTS` เช่น `192.168.30.11,192.168.100.130,auth.example.local` (คั่นด้วย `,`) แล้วกด **Update the stack**
2. ลบ container และ volume ของ auth (SSH เข้า webserver):
   ```bash
   docker ps -a --filter name=auth- --format 'table {{.Names}}\t{{.Status}}'   # ตรวจว่ามีแต่ของ auth
   docker rm -f $(docker ps -aq --filter name=auth-)
   docker volume rm auth_sts-config auth_auth-config auth_ca
   ```
   ถ้าลบ volume ไม่ได้เพราะ `volume is in use` แปลว่ายังมี container ของ auth เหลืออยู่ (รวมตัวที่ exited) ให้ลบ container ก่อน **ห้ามลบ `portainer_agent`**
3. Portainer → Stacks → `auth` → **Update the stack**
4. ตรวจ log ต้องขึ้นว่า `generated new config for AUTH_HOSTS=...`:
   ```bash
   docker logs auth-config-init-1 2>&1 | head -1
   ```
5. เอา CA ใหม่ออกมาเป็นไฟล์ ใช้วิธีนี้แทนการคัดลอกจากหน้า Logs ของ Portainer ซึ่งจะมีบรรทัดว่างแทรกทุกบรรทัดจนไฟล์ใช้ไม่ได้:
   ```bash
   docker logs auth-config-init-1 2>&1 | sed -n '/BEGIN CERT/,/END CERT/p' > ~/ca.crt
   ```
   แล้วดึงมาที่ Windows:
   ```powershell
   scp vboxuser@192.168.100.130:~/ca.crt C:\path\to\ca.crt
   ```
6. แจก `ca.crt` ตัวใหม่ให้ทีม เพราะตัวเดิมจะใช้ไม่ได้แล้ว ทุกคนต้องลบ CA ตัวเก่าออกแล้วติดตั้งตัวใหม่

ข้อมูลใน DB ไม่หาย token ที่ออกไปก่อนหน้าจะใช้ไม่ได้ ทุกคนต้อง login ใหม่

### 3.7 แก้ปัญหาที่เคยเจอ

| อาการ | สาเหตุ | วิธีแก้ |
|---|---|---|
| deploy ไม่ผ่าน: `x509: certificate signed by unknown authority` ตอนดึง image หรือ clone repo | firewall ขององค์กรบล็อกหรือดัก HTTPS ไปที่ `ghcr.io` / `github.com` | ทดสอบบน webserver ด้วย `curl -sk https://ghcr.io/v2/ \| grep -i block` ถ้าเจอหน้า "Web Page Blocked" ให้ผู้ดูแล firewall อนุญาต `ghcr.io`, `github.com` และ `*.githubusercontent.com` ในกฎที่ใช้กับ webserver (ถ้าข้อความเป็น "Fortiguard servers failed to respond" ให้เปิด "Allow websites when a rating error occurs" ใน Web Filter) |
| deploy ไม่ผ่าน: `lookup ghcr.io ... server misbehaving` | webserver ไม่มี DNS หรือไม่มี gateway | ตรวจ `ip route` และ `resolvectl status` บน webserver |
| `auth-auth-service-1` restart วน, log ขึ้น `PoolTimedOut` | ต่อ DB ไม่ได้ | ตรวจว่า `DB_HOST` เป็น `192.168.20.10` และทดสอบด้วย `timeout 3 bash -c '</dev/tcp/192.168.20.10/5432' && echo OPEN` |
| log ขึ้น `password authentication failed` | รหัส `auth_app` บน DB ไม่ตรงกับ env | `ALTER ROLE auth_app WITH PASSWORD '<AUTH_APP_DB_PASSWORD>'` |
| `column "role" ... does not exist` | ยังไม่ได้รัน migration `002` | รัน `002_roles_actor.sql` ใน pgAdmin |
| curl จาก Windows: `Connection refused` | auth-service ไม่ได้รันอยู่ (ล่มหรือถูก stop) | ดูสถานะและ log ของ container |
| curl: ชื่อใน cert ไม่ตรง / `SSL peer certificate ... was not OK` | เรียกผ่าน IP หรือชื่อที่ไม่อยู่ใน `AUTH_HOSTS` หรือ config ยังไม่ได้สร้างใหม่ | ใช้ `192.168.100.130` หรือ `192.168.30.11` หรือเพิ่มชื่อตามหัวข้อ 3.6 |
| `Import-Certificate` / openssl อ่าน `ca.crt` ไม่ได้ | คัดลอกจากหน้า Logs ของ Portainer แล้วมีบรรทัดว่างแทรก | เอาไฟล์ใหม่ด้วย `docker logs ... \| sed` + `scp` ตามหัวข้อ 3.6 ข้อ 5 |
| เรียก API แล้ว error `untrusted root` | ติดตั้ง CA ตัวเก่า หรือยังไม่ได้ติดตั้ง | ลบตัวเก่าใน `certmgr.msc` แล้ว `Import-Certificate` ตัวใหม่ |
| curl บน Windows: `revocation status is unknown` | CA ภายในไม่มีรายการเพิกถอน cert (CRL) | เพิ่ม `--ssl-no-revoke` |
| `authctl create-hr` ไม่ผ่านเพราะ username | username มีตัวพิมพ์ใหญ่ | ใช้ตัวพิมพ์เล็กเท่านั้น |

### 3.8 เว็บที่เรียก auth ผ่าน proxy (`AUTH_TRUSTED_PROXIES`)

ถ้าเว็บส่ง request ไปที่ auth ผ่าน proxy เช่น nginx ใน container หรือ Vite ตอน dev auth-service จะเห็นผู้ใช้ทุกคนมาจาก IP ของ proxy ตัวเดียว ผลคือกติกาที่นับต่อ IP (หัวข้อ 1.5) จะนับทุกคนรวมกัน:
- คนพิมพ์รหัสผิดรวมกัน 20 ครั้งใน 10 นาที → บล็อกทุกคน 15 นาที
- เรียกรวมกันเกิน 30 ครั้งต่อนาที → ทุกคนได้ 429
- การแจ้งเตือน "login จาก IP ใหม่" และ "password spraying" ใช้ไม่ได้

แก้ด้วยการบอก auth-service ว่า proxy ตัวไหนเชื่อถือได้ แล้ว auth-service จะอ่าน IP จริงของผู้ใช้จาก header `X-Forwarded-For` (หรือ `X-Real-IP`) **เฉพาะ request ที่มาจาก IP ของ proxy นั้น** ถ้าส่งมาจากเครื่องอื่น header เหล่านี้จะถูกเมิน จึงปลอม IP ไม่ได้

**1. หา IP ของ proxy:** ให้ใครสักคน login ผ่านเว็บ แล้วรันใน pgAdmin (database `auth`):
```sql
SELECT at, event, host(ip) FROM auth_events ORDER BY id DESC LIMIT 10;
```
ถ้าทุกแถวเป็น IP เดียวกัน ไม่ว่าใคร login จากเครื่องไหน IP นั้นคือ proxy

**2. ตั้งค่า:** Portainer → Stacks → `auth` → Environment variables → เพิ่ม
```
AUTH_TRUSTED_PROXIES=<IP ของ proxy>
```
ใส่หลายค่าได้ คั่นด้วย `,` และใช้แบบช่วงได้ เช่น `172.18.0.0/16` จากนั้นกด **Update the stack** ไม่ต้องลบ volume
ใน log ของ `auth-auth-service-1` จะขึ้นว่า `trusting X-Forwarded-For / X-Real-IP from these proxies only`

**3. ฝั่ง proxy ต้องส่ง header**
- nginx:
  ```nginx
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Real-IP       $remote_addr;
  ```
- Vite (`vite.config`): ใน `server.proxy` ใส่ `xfwd: true`

**4. ตรวจผล:** login ผ่านเว็บจากเครื่องต่างกัน แล้วรัน SQL ในข้อ 1 ซ้ำ คอลัมน์ IP ต้องเป็น IP ของเครื่องผู้ใช้แต่ละคน ไม่ใช่ IP ของ proxy แล้ว

**ข้อควรระวัง**
- ใส่เฉพาะ IP ของ proxy จริง **ห้ามใส่ทั้งวง LAN** เช่น `192.168.100.0/24` เพราะเครื่องในวงนั้นจะปลอม IP ของตัวเองได้ ระบบไม่ยอมรับ `0.0.0.0/0` อยู่แล้ว
- ถ้า nginx เป็น container บน webserver เครื่องเดียวกัน IP ที่เห็นมักเป็น gateway ของ Docker network เช่น `172.18.0.1` ให้ใส่ IP นั้นตัวเดียว
- Vite ตอน dev รันบนเครื่องนักพัฒนา IP ที่เห็นจึงเป็นเครื่องนักพัฒนาเอง ไม่จำเป็นต้องตั้งค่านี้กับระบบจริง ให้ใช้ระบบทดสอบแยกแทน
- ค่าเดิม `trust_proxy_hops` เลิกใช้แล้ว เพราะเชื่อ header จากทุกคน ถ้ามีค่าอื่นที่ไม่ใช่ 0 ใน `auth.toml` ระบบจะไม่ยอม start

### 3.9 แจ้งเตือนความปลอดภัย

auth-service เขียน log การแจ้งเตือนด้วย `target=security_alert` ส่วน webhook จะส่งได้ก็ต่อเมื่อตั้งค่า `alert_webhook` ไว้ใน `auth.toml` (ใน volume `auth_auth-config`)

การแจ้งเตือนที่มีอยู่:
- login ที่น่าสงสัย เช่นมาจาก IP ที่บัญชีนั้นไม่เคยใช้ (ถ้าเป็นนอกเวลา 07:00–20:00 ด้วย จะถือว่าเสี่ยงขึ้น)
- มีคนพยายาม login เข้าบัญชีที่ถูกปิดไปแล้ว
- มีการลองรหัสหลายบัญชีจาก IP เดียว (password spraying)
- token ปลอมหรือลายเซ็นไม่ถูกต้อง
- มีการสร้างบัญชี HR
- เปลี่ยนรหัสผ่านหลัง login ที่น่าสงสัย

ดูการแจ้งเตือนย้อนหลังได้ด้วย:
```bash
docker logs auth-auth-service-1 2>&1 | grep security_alert
```
