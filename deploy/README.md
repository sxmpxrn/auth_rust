# Deploy ด้วย Docker / Portainer

stack มี 4 container (ดู `docker-compose.yml` ที่ root ของ repo)

| service | ทำอะไร |
|---|---|
| `db` | PostgreSQL 17 ข้อมูลอยู่ใน volume `pgdata` ไม่เปิด port ออกนอก stack |
| `db-init` | รัน migration ทุกไฟล์ (รันซ้ำได้) และตั้งรหัสของ `auth_app` แล้วจบ ทำทุกครั้งที่ start stack |
| `sts` | Security Token Service ที่ `https://sts:8443` ใช้ได้เฉพาะใน stack |
| `auth-service` | API login/พนักงาน เปิด port `9443` (HTTPS) |

ห้ามเพิ่ม replicas ของ `sts` หรือ `auth-service` เพราะ replay cache และตัวนับต่อ IP อยู่ใน memory

## 1) สร้าง key, cert, config และ secret (ทำครั้งเดียว)

ใช้แค่ bash + openssl จะรันบน Docker host (Linux) หรือ Git Bash บน Windows ก็ได้

```bash
AUTH_HOSTS="auth.example.local,192.168.1.50" ./deploy/gen-config.sh
```

- `AUTH_HOSTS` = ชื่อหรือ IP ที่ client ใช้เรียก auth-service (คั่นด้วย `,`) ต้องตรงกับที่ใช้จริง ไม่อย่างนั้น TLS จะไม่ผ่าน
- `STS_ISSUER` (ไม่ต้องตั้งก็ได้) ค่าเริ่มต้น `https://sts:8443`
- `CONFIG_DIR` (ไม่ต้องตั้งก็ได้) ที่อยู่ของ config บน Docker host ค่าเริ่มต้น `/opt/auth`

ผลลัพธ์อยู่ที่ `deploy/out/` (ไม่เข้า git):

```
ca/ca.crt, ca/ca.key   CA ภายใน: ca.key เก็บไว้นอกเครื่อง server, ca.crt แจกให้ client ที่เรียก auth-service
sts/                   signing key, TLS cert, sts.toml
auth/                  client key, TLS cert, ca.crt, auth.toml
stack.env              รหัส DB และ AUTH_PEPPER / AUTH_HMAC_KEY / AUTH_DATA_KEY
```

> ⚠️ **สำรอง `stack.env` ไว้ในที่ปลอดภัย** ถ้า `AUTH_PEPPER` หรือ `AUTH_DATA_KEY` หาย ทุกคนต้องรีเซ็ตรหัสผ่าน และวันเกิดที่เข้ารหัสไว้จะอ่านไม่ได้อีก
> สคริปต์จะไม่ยอมเขียนทับ `deploy/out` ที่มีอยู่แล้ว

## 2) วางไฟล์บน Docker host

```bash
sudo mkdir -p /opt/auth
# คัดลอก deploy/out/sts และ deploy/out/auth ไปไว้ที่ /opt/auth/sts และ /opt/auth/auth (เช่น scp)
sudo chown -R 10001:10001 /opt/auth/sts /opt/auth/auth   # container รันด้วย uid 10001
sudo chmod -R u=rwX,go= /opt/auth/sts /opt/auth/auth
```

ไม่ต้องคัดลอก `ca/ca.key` และ `stack.env` ขึ้น server

## 3) สร้าง stack ใน Portainer

1. **Stacks → Add stack** ตั้งชื่อ เช่น `auth`
2. เลือก **Repository**
   - Repository URL: `https://github.com/sxmpxrn/auth_rust`
   - Reference: `refs/heads/main`
   - Compose path: `docker-compose.yml`
3. **Environment variables → Advanced mode** แล้ววางเนื้อหาทั้งหมดของ `stack.env`
4. **Deploy the stack** ครั้งแรกจะ build image จากโค้ด ใช้เวลาหลายนาที

ตรวจผล:
- `db-init` ต้องจบด้วย `database ready` (สถานะ exited 0)
- `sts` log มี `STS starting` และ `listening (TLS)`
- `auth-service` log มี `auth-service listening (TLS)` ถ้าขึ้นก่อน STS พร้อม มันจะ restart เองจนต่อได้

## 4) สร้างบัญชี HR คนแรก

Portainer → Containers → `auth-auth-service-1` → **Console** → Connect (`/bin/sh`) แล้วรัน:

```bash
authctl create-hr HR-001 สมศรี มีสุข 1988-03-14 somsri.m
```

หรือจาก Docker host: `docker exec auth-auth-service-1 authctl create-hr HR-001 สมศรี มีสุข 1988-03-14 somsri.m`
(container มี `DATABASE_URL` และ secret อยู่แล้ว ไม่ต้องตั้งเพิ่ม)

จะได้รหัสผ่านชั่วคราว ต้องเปลี่ยนตอน login ครั้งแรก

## 5) ทดสอบ

```bash
curl --cacert ca.crt https://auth.example.local:9443/healthz        # ok
```

curl บน Windows ต้องเพิ่ม `--ssl-no-revoke` เพราะ CA ภายในไม่มีรายการเพิกถอน cert (CRL)

## งานดูแล

- **อัปเดตโค้ด:** push ขึ้น GitHub แล้วกด **Pull and redeploy** ใน Portainer (ติ๊ก re-pull image / rebuild)
- **ตรวจ log ว่าถูกแก้ไหม:** `docker exec auth-auth-service-1 authctl verify-log`
- **สำรอง DB:** `docker exec auth-db-1 pg_dump -U postgres auth > auth-$(date +%F).sql`
- **cert หมดอายุ:** cert ของ server อายุ 825 วัน CA อายุ 10 ปี
- **มี reverse proxy อยู่หน้า auth-service:** แก้ `trust_proxy_hops` ใน `/opt/auth/auth/auth.toml` ให้ตรงจำนวนชั้น แล้ว restart
- **หมุน signing key ของ STS:** ดู `sts/README.md` หัวข้อ Key rotation (สร้าง key ใหม่ได้ด้วย `openssl genpkey -algorithm ed25519`)
