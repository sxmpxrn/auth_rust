#!/usr/bin/env bash
# รัน integration tests กับ PostgreSQL จริง — ใช้ DB สำหรับทดสอบเท่านั้น ห้ามชี้ไป DB จริง
#   ADMIN_DATABASE_URL=postgres://postgres@localhost:5432/authtest ./scripts/test-integration.sh
set -euo pipefail
: "${ADMIN_DATABASE_URL:?ตั้งค่า ADMIN_DATABASE_URL (superuser, DB ทดสอบ)}"
APP_PW="${APP_PW:-testpw}"
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -q -f migrations/001_setup.sql
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -q -f migrations/002_roles_actor.sql
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -q -c "ALTER ROLE auth_app WITH PASSWORD '$APP_PW'"
# same host/db as admin URL, but as auth_app
export TEST_DATABASE_URL="$(echo "$ADMIN_DATABASE_URL" | sed -E "s#^(postgres(ql)?://)[^@]*@#\1auth_app:${APP_PW}@#")"
export ADMIN_DATABASE_URL
cargo test
