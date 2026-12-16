# Deploy ผ่านหน้าเว็บ Portainer

ทำผ่านหน้าเว็บ Portainer (`https://<docker-host>:9443`) ได้ทั้งหมด ไม่ต้อง SSH หรือคัดลอกไฟล์ขึ้น host
cert, key และ config จะถูกสร้างใน stack เองตอน start ครั้งแรก และเก็บไว้ใน volume

| service | ทำอะไร |
|---|---|
| `db` | PostgreSQL 17 ข้อมูลอยู่ใน volume `pgdata` ไม่เปิด port ออกนอก stack |
| `db-init` | รัน migration (รันซ้ำได้) และตั้งรหัสของ `auth_app` แล้วจบ |
| `config-init` | ครั้งแรก: สร้าง CA ภายใน, TLS cert, signing key, client key, `sts.toml`, `auth.toml` ครั้งต่อไป: ใช้ของเดิม แล้วจบ |
| `sts` | Security Token Service ที่ `https://sts:8443` ใช้ได้เฉพาะใน stack |
| `auth-service` | API login/พนักงาน เปิด HTTPS ที่ port **9444** ของ host (9443 เป็นของ Portainer) |

ห้ามเพิ่ม replicas ของ `sts` หรือ `auth-service` เพราะ replay cache และตัวนับต่อ IP อยู่ใน memory

## 1) สร้าง environment variables (ในเครื่องตัวเอง)

เปิด Git Bash ที่โฟลเดอร์ repo:

```bash
./deploy/gen-env.sh 192.168.1.50 > stack.env
```

ใส่ IP หรือชื่อที่ client ใช้เรียก auth-service แทน `192.168.1.50` (ปกติคือ IP ของ Docker host) ถ้ามีหลายค่าคั่นด้วย `,`
ค่านี้จะถูกใส่ใน TLS cert ถ้าไม่ตรงกับที่เรียกจริง TLS จะไม่ผ่าน

> ⚠️ **สำรอง `stack.env` ไว้ในที่ปลอดภัย และห้ามเอาเข้า git** ถ้า `AUTH_PEPPER` หรือ `AUTH_DATA_KEY` หาย
> ทุกคนต้องรีเซ็ตรหัสผ่าน และวันเกิดที่เข้ารหัสไว้จะอ่านไม่ได้อีก

## 2) สร้าง stack ในหน้าเว็บ Portainer

1. เปิด `https://<docker-host>:9443` แล้ว login
2. เลือก environment (เช่น **local**) → เมนู **Stacks** → **+ Add stack**
3. **Name:** `auth`
4. **Build method:** **Repository**
   - Repository URL: `https://github.com/sxmpxrn/auth_rust`
   - Repository reference: `refs/heads/main`
   - Compose path: `docker-compose.yml`
   - Authentication: ปิดไว้ (repo เป็น public)
5. **Environment variables** → **Advanced mode** → วางเนื้อหาทั้งหมดของ `stack.env`
6. กด **Deploy the stack** ครั้งแรกจะ build image จากโค้ด ใช้เวลาหลายนาที

## 3) ตรวจผล (เมนู Containers)

| container | สถานะ | ดูใน Logs |
|---|---|---|
| `auth-db-1` | running (healthy) | |
| `auth-db-init-1` | exited (0) | `database ready` |
| `auth-config-init-1` | exited (0) | `generated new config` และ CA certificate |
| `auth-sts-1` | running | `listening (TLS)` |
| `auth-auth-service-1` | running | `auth-service listening (TLS)` |

`auth-service` อาจ restart 1–2 รอบตอนเริ่ม เพราะรอ STS พร้อมก่อน ถือว่าปกติ

**เอา CA certificate:** เปิด Logs ของ `auth-config-init-1` แล้วคัดลอกตั้งแต่ `-----BEGIN CERTIFICATE-----` ถึง `-----END CERTIFICATE-----` บันทึกเป็น `ca.crt` ในเครื่องที่จะเรียก auth-service (cert นี้เปิดเผยได้ ไม่ใช่ความลับ)

## 4) สร้างบัญชี HR คนแรก

**Containers → `auth-auth-service-1` → Console → Connect** (`/bin/sh`) แล้วรัน:

```bash
authctl create-hr HR-001 ชื่อ นามสกุล 1990-01-01 username
```

จะได้รหัสผ่านชั่วคราว ต้องเปลี่ยนตอน login ครั้งแรก (`POST /password/change`)

## 5) ทดสอบ

```bash
curl --cacert ca.crt https://192.168.1.50:9444/healthz        # ok
```

curl บน Windows ต้องเพิ่ม `--ssl-no-revoke` เพราะ CA ภายในไม่มีรายการเพิกถอน cert (CRL)

## งานดูแล

- **อัปเดตโค้ด:** push ขึ้น GitHub → Stacks → `auth` → **Pull and redeploy** (ติ๊ก re-pull/rebuild)
- **ตรวจว่า log ถูกแก้ไหม:** Console ของ `auth-auth-service-1` → `authctl verify-log`
- **สำรอง DB:** Console ของ `auth-db-1` → `pg_dump -U postgres auth > /tmp/auth.sql` หรือสำรอง volume `auth_pgdata`
- **เปลี่ยน AUTH_HOSTS ภายหลัง:** cert เดิมจะไม่ถูกสร้างใหม่เอง ต้องลบ volume `auth_sts-config`, `auth_auth-config`, `auth_ca` (Volumes → เลือก → Remove) แล้ว redeploy ทุก token เดิมจะใช้ไม่ได้ และต้องแจก `ca.crt` ใหม่ (ข้อมูลใน DB ไม่หาย)
- **ห้ามลบ volume `auth_pgdata`** ถ้าไม่ได้ตั้งใจลบข้อมูลพนักงานทั้งหมด
- **มี reverse proxy อยู่หน้า auth-service:** ต้องตั้ง `trust_proxy_hops` ใน `auth.toml` ให้ตรงจำนวนชั้น (แก้ใน volume `auth_auth-config`) แล้ว restart
- **cert หมดอายุ:** cert ของ server อายุ 825 วัน CA อายุ 10 ปี
- **หมุน signing key ของ STS:** ดู `sts/README.md` หัวข้อ Key rotation

## สร้าง config เองนอก Docker (ไม่จำเป็น)

`./deploy/gen-config.sh [out_dir]` ใช้สคริปต์เดียวกับที่ `config-init` ใช้ สร้างไฟล์ลง `deploy/out/` (ไม่เข้า git)
