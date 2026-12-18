# ระบบ auth ภายใน

- `sts/`: Security Token Service ออก token ให้ service คุยกัน และออก token ของผู้ใช้หลัง login
- `auth-service/`: login พนักงาน, ข้อมูลพนักงาน, log การ login และการตรวจจับสิ่งผิดปกติ
- `auth-service/migrations/`: SQL สำหรับ PostgreSQL (001 คือไฟล์ที่รันไปแล้ว, 002 ใหม่)

อ่านวิธีติดตั้งใน README ของแต่ละโฟลเดอร์ (ติดตั้ง STS ก่อน แล้วค่อย auth-service)

Deploy ผ่านหน้าเว็บ Portainer: ดู `deploy/README.md` (`docker-compose.yml`, สร้าง env ด้วย `deploy/gen-env.sh`)

คู่มือใช้งานสำหรับทีม (ผู้ใช้, HR, นักพัฒนา, ผู้ดูแลระบบ): ดู `docs/MANUAL.md`
