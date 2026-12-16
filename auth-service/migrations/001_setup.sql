-- =====================================================================
-- auth-service: สร้าง role + ตาราง + สิทธิ์  (รันซ้ำได้ ไม่ error)
-- ใช้ได้กับทุกโปรแกรม: pgAdmin, DBeaver, Supabase SQL Editor, psql
-- รันด้วย user ที่เป็น superuser/เจ้าของ DB (เช่น postgres) ทั้งไฟล์ในครั้งเดียว
-- ก่อนรัน: แก้รหัสผ่านที่บรรทัด ALTER ROLE ข้างล่าง (จุดเดียว)
-- =====================================================================

-- 1) roles -------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auth_owner') THEN
    CREATE ROLE auth_owner NOLOGIN;      -- เจ้าของตาราง, login ไม่ได้
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auth_app') THEN
    CREATE ROLE auth_app LOGIN;          -- role ที่แอปใช้ต่อ DB
  END IF;
END
$$;

ALTER ROLE auth_app WITH PASSWORD 'CHANGE_ME_สุ่มรหัสยาว24ตัวขึ้นไป';

-- 2) extension ---------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS citext;

-- 3) tables ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS employees (
  id             uuid PRIMARY KEY,
  employee_code  text UNIQUE NOT NULL,
  first_name     text NOT NULL,
  last_name      text NOT NULL,
  birth_date_enc bytea NOT NULL,                 -- วันเกิดที่แอปเข้ารหัสแล้ว
  created_at     timestamptz NOT NULL DEFAULT now(),
  disabled_at    timestamptz
);

CREATE TABLE IF NOT EXISTS credentials (
  employee_id     uuid PRIMARY KEY REFERENCES employees(id),
  username        citext UNIQUE NOT NULL,
  password_hash   text NOT NULL,                 -- argon2id
  must_change     boolean NOT NULL DEFAULT true,
  failed_attempts int NOT NULL DEFAULT 0,
  locked_until    timestamptz
);

CREATE TABLE IF NOT EXISTS auth_events (
  id            bigserial PRIMARY KEY,
  at            timestamptz NOT NULL DEFAULT now(),
  event         text NOT NULL,
  reason        text,
  employee_id   uuid,
  username_hmac bytea,
  ip            inet NOT NULL,
  user_agent    text,
  risk          smallint NOT NULL DEFAULT 0,
  prev_hash     bytea NOT NULL,
  row_hash      bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_events_emp_at ON auth_events (employee_id, at);
CREATE INDEX IF NOT EXISTS auth_events_ip_at  ON auth_events (ip, at);

-- โอนความเป็นเจ้าของให้ auth_owner (แทนการใช้ SET ROLE)
ALTER TABLE employees   OWNER TO auth_owner;
ALTER TABLE credentials OWNER TO auth_owner;
ALTER TABLE auth_events OWNER TO auth_owner;

-- 4) log ห้ามแก้/ลบ แม้แต่เจ้าของตาราง (กันพลาด) ------------------------
CREATE OR REPLACE FUNCTION auth_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'auth_events is append-only';
END
$$;

DROP TRIGGER IF EXISTS auth_events_no_change ON auth_events;
CREATE TRIGGER auth_events_no_change
  BEFORE UPDATE OR DELETE ON auth_events
  FOR EACH ROW EXECUTE FUNCTION auth_events_append_only();

DROP TRIGGER IF EXISTS auth_events_no_truncate ON auth_events;
CREATE TRIGGER auth_events_no_truncate
  BEFORE TRUNCATE ON auth_events
  FOR EACH STATEMENT EXECUTE FUNCTION auth_events_append_only();

-- 5) สิทธิ์ของแอป: เท่าที่จำเป็น ---------------------------------------
DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO auth_app', current_database());
END
$$;
GRANT USAGE ON SCHEMA public TO auth_app;
REVOKE ALL ON employees, credentials, auth_events FROM auth_app;
GRANT SELECT, INSERT, UPDATE ON employees, credentials TO auth_app;
GRANT SELECT, INSERT ON auth_events TO auth_app;          -- log: เพิ่ม/อ่านได้เท่านั้น
GRANT USAGE ON SEQUENCE auth_events_id_seq TO auth_app;
