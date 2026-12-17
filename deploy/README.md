# Deploy ผ่านหน้าเว็บ Portainer

ทำผ่านหน้าเว็บ Portainer ได้ทั้งหมด ไม่ต้อง SSH หรือคัดลอกไฟล์ขึ้น host
stack นี้ **ไม่ได้สร้าง DB เอง** แต่ต่อ PostgreSQL ที่มีอยู่แล้ว (เช่นบน `Databaseserver` 192.168.30.10)
ส่วน cert, key และ config จะถูกสร้างใน stack เองตอน start ครั้งแรก และเก็บไว้ใน volume

| service | ทำอะไร |
|---|---|
| `config-init` | ครั้งแรก: สร้าง CA ภายใน, TLS cert, signing key, client key, `sts.toml`, `auth.toml` ครั้งต่อไป: ใช้ของเดิม แล้วจบ |
| `sts` | Security Token Service ที่ `https://sts:8443` ใช้ได้เฉพาะใน stack |
| `auth-service` | API login/พนักงาน เปิด HTTPS ที่ port **9444** ของ host (9443 เป็นของ Portainer) ต่อ DB ด้วย role `auth_app` |

ห้ามเพิ่ม replicas ของ `sts` หรือ `auth-service` เพราะ replay cache และตัวนับต่อ IP อยู่ใน memory

แนะนำให้ deploy stack นี้บน environment **webserver** (192.168.30.11) แล้วให้ต่อ DB บน **Databaseserver** (192.168.30.10)

## 1) เตรียม DB (บน Databaseserver ทำครั้งเดียว)

ใช้ pgAdmin / DBeaver ต่อ database `auth` ด้วย superuser (บน server นี้คือ `admin`) แล้วรันไฟล์ใน `auth-service/migrations/` ตามลำดับ:

1. `001_setup.sql` ถ้ายังไม่เคยรัน (ไฟล์นี้สร้าง role `auth_app`, `auth_owner` และตาราง ถ้ามีสอง role นี้แล้วแปลว่าเคยรันแล้ว)
2. `002_roles_actor.sql` (รันซ้ำได้)
3. ตั้งรหัสของ `auth_app` ให้ตรงกับ `AUTH_APP_DB_PASSWORD` ในขั้นที่ 2:
   ```sql
   ALTER ROLE auth_app WITH PASSWORD 'ค่า AUTH_APP_DB_PASSWORD';
   ```
   ถ้ารัน `001_setup.sql` ซ้ำภายหลัง รหัสจะถูกรีเซ็ตเป็นค่า CHANGE_ME ต้องรันคำสั่งนี้อีกรอบ

ตรวจด้วยว่า webserver ต่อ DB ได้:
- container ของ PostgreSQL บน Databaseserver ต้อง publish port (เช่น `5432:5432`)
- `pg_hba.conf` ต้องอนุญาต `auth_app` จาก 192.168.30.11 (ใช้ `scram-sha-256`)
- firewall ระหว่างสองเครื่องเปิด port นั้น

## 2) สร้าง environment variables (ในเครื่องตัวเอง)

**PowerShell** (แก้ 3 ค่าแรกก่อนรัน: IP ที่ใช้เรียก auth-service, host ของ DB, ชื่อ database):

```powershell
$authHost='192.168.30.11'; $dbHost='192.168.30.10'; $dbName='auth'; function New-RandomBytes($n) { $b = New-Object byte[] $n; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); return ,$b }; function New-Hex { ([BitConverter]::ToString((New-RandomBytes 24))).Replace('-','').ToLower() }; function New-B64 { [Convert]::ToBase64String((New-RandomBytes 32)) }; $f = Join-Path ([Environment]::GetFolderPath('Desktop')) 'stack.env'; "AUTH_HOSTS=$authHost`nAUTH_PORT=9444`nDB_HOST=$dbHost`nDB_PORT=5432`nDB_NAME=$dbName`nDB_SSLMODE=prefer`nAUTH_APP_DB_PASSWORD=$(New-Hex)`nAUTH_PEPPER=$(New-B64)`nAUTH_HMAC_KEY=$(New-B64)`nAUTH_DATA_KEY=$(New-B64)" | Set-Content -Encoding ascii $f; "saved: $f"
```

หรือ **Git Bash**: `./deploy/gen-env.sh 192.168.30.11 192.168.30.10 auth > stack.env`

| ตัวแปร | ความหมาย |
|---|---|
| `AUTH_HOSTS` | IP หรือชื่อที่ client ใช้เรียก auth-service (ใส่ใน TLS cert) คั่นหลายค่าด้วย `,` |
| `AUTH_PORT` | port บน host ของ auth-service |
| `DB_HOST`, `DB_PORT`, `DB_NAME` | ที่อยู่ของ PostgreSQL ที่มีอยู่แล้ว |
| `DB_SSLMODE` | `prefer` (ใช้ TLS ถ้า DB รองรับ) หรือ `require` (บังคับ TLS) |
| `AUTH_APP_DB_PASSWORD` | รหัสของ role `auth_app` ต้องเป็นตัวอักษร/ตัวเลขเท่านั้น (สคริปต์สุ่ม hex ให้) |
| `AUTH_PEPPER`, `AUTH_HMAC_KEY`, `AUTH_DATA_KEY` | secret ของระบบ ห้ามหาย ห้ามเปลี่ยน |

> ⚠️ **สำรอง `stack.env` ไว้ในที่ปลอดภัย และห้ามเอาเข้า git** ถ้า `AUTH_PEPPER` หรือ `AUTH_DATA_KEY` หาย
> ทุกคนต้องรีเซ็ตรหัสผ่าน และวันเกิดที่เข้ารหัสไว้จะอ่านไม่ได้อีก

## 3) สร้าง stack ในหน้าเว็บ Portainer

1. เปิด Portainer แล้ว login → เลือก environment **webserver**
2. เมนู **Stacks** → **+ Add stack** → **Name:** `auth`
3. **Build method:** **Repository**
   - Source: **Create new source** → URL `https://github.com/sxmpxrn/auth_rust` (ไม่ต้องใส่ authentication)
   - Repository reference: `refs/heads/main`
   - Compose path: `docker-compose.yml`
4. **Environment variables** → **Load variables from .env file** เลือก `stack.env` (หรือ Advanced mode แล้ววาง)
5. กด **Deploy the stack** ครั้งแรกจะ build image จากโค้ด ใช้เวลา 5–20 นาที

ถ้าแก้โค้ดแล้ว push ใหม่ ต้องให้ Source ดึงโค้ดใหม่ก่อน ไม่อย่างนั้น Portainer จะ build จากโค้ดเก่า

## 4) ตรวจผล (เมนู Containers)

| container | สถานะ | ดูใน Logs |
|---|---|---|
| `auth-config-init-1` | exited (0) | `generated new config` และ CA certificate |
| `auth-sts-1` | running | `listening (TLS)` |
| `auth-auth-service-1` | running | `auth-service listening (TLS)` |

ถ้า `auth-service` restart วนไม่หยุด ให้ดู Logs:
- ต่อ DB ไม่ได้ / timeout → ตรวจ `DB_HOST`, `DB_PORT`, firewall, `pg_hba.conf`
- `password authentication failed` → รหัส `auth_app` บน DB ไม่ตรงกับ `AUTH_APP_DB_PASSWORD`
- `relation ... does not exist` → ยังไม่ได้รัน migration ในขั้นที่ 1
- ต่อ STS ไม่ได้ช่วงแรก → ปกติ รอสักครู่จะต่อได้เอง

**เอา CA certificate:** เปิด Logs ของ `auth-config-init-1` แล้วคัดลอกตั้งแต่ `-----BEGIN CERTIFICATE-----` ถึง `-----END CERTIFICATE-----` บันทึกเป็น `ca.crt` ในเครื่องที่จะเรียก auth-service (cert นี้เปิดเผยได้)

## 5) สร้างบัญชี HR คนแรก

**Containers → `auth-auth-service-1` → Console → Connect** (`/bin/sh`) แล้วรัน:

```bash
authctl create-hr HR-001 ชื่อ นามสกุล 1990-01-01 username
```

จะได้รหัสผ่านชั่วคราว ต้องเปลี่ยนตอน login ครั้งแรก (`POST /password/change`)

## 6) ทดสอบ

```bash
curl --cacert ca.crt https://192.168.30.11:9444/healthz        # ok
```

curl บน Windows ต้องเพิ่ม `--ssl-no-revoke` เพราะ CA ภายในไม่มีรายการเพิกถอน cert (CRL)

## งานดูแล

- **อัปเดตโค้ด:** push ขึ้น GitHub → ให้ Source ดึงโค้ดใหม่ → Stacks → `auth` → **Pull and redeploy**
- **ตรวจว่า log ถูกแก้ไหม:** Console ของ `auth-auth-service-1` → `authctl verify-log`
- **migration ใหม่ (00N_*.sql):** รันบน DB ด้วย pgAdmin ก่อน redeploy
- **เปลี่ยน AUTH_HOSTS ภายหลัง:** ลบ volume `auth_sts-config`, `auth_auth-config`, `auth_ca` แล้ว redeploy token เดิมจะใช้ไม่ได้ และต้องแจก `ca.crt` ใหม่ (ข้อมูลใน DB ไม่หาย)
- **มี reverse proxy อยู่หน้า auth-service:** ตั้ง `trust_proxy_hops` ใน `auth.toml` (ใน volume `auth_auth-config`) ให้ตรงจำนวนชั้น แล้ว restart
- **cert หมดอายุ:** cert ของ server อายุ 825 วัน CA อายุ 10 ปี
- **หมุน signing key ของ STS:** ดู `sts/README.md` หัวข้อ Key rotation

## สร้าง config เองนอก Docker (ไม่จำเป็น)

`./deploy/gen-config.sh [out_dir]` ใช้สคริปต์เดียวกับที่ `config-init` ใช้ สร้างไฟล์ลง `deploy/out/` (ไม่เข้า git)
