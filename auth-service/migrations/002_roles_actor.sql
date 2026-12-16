-- =====================================================================
-- 002: เพิ่ม role ของพนักงาน และคอลัมน์ actor ใน log (ใครเป็นคนทำ)
-- รันด้วย postgres หลัง 001_setup.sql  (รันซ้ำได้)
-- =====================================================================
ALTER TABLE employees
  ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'employee';

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'employees_role_check') THEN
    ALTER TABLE employees ADD CONSTRAINT employees_role_check CHECK (role IN ('employee', 'hr'));
  END IF;
END
$$;

-- ใครเป็นผู้กระทำ (เช่น user:<uuid> ของ HR ที่เพิ่มพนักงาน); NULL = ตัวผู้ใช้เอง/ระบบ
ALTER TABLE auth_events ADD COLUMN IF NOT EXISTS actor text;

CREATE INDEX IF NOT EXISTS auth_events_at ON auth_events (at);
