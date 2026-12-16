# ระบบ auth ภายใน

- `sts/`: Security Token Service ออก token ให้ service คุยกัน และออก token ของผู้ใช้หลัง login
- `auth-service/`: login พนักงาน, ข้อมูลพนักงาน, log การ login และการตรวจจับสิ่งผิดปกติ
- `auth-service/migrations/`: SQL สำหรับ PostgreSQL (001 คือไฟล์ที่รันไปแล้ว, 002 ใหม่)

อ่านวิธีติดตั้งใน README ของแต่ละโฟลเดอร์ (ติดตั้ง STS ก่อน แล้วค่อย auth-service)

Deploy ด้วย Docker / Portainer: ดู `deploy/README.md` (`Dockerfile`, `docker-compose.yml`, `deploy/gen-config.sh`)
