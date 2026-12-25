//! HTTP API: login, password change, employee directory.

use crate::{
    alerts::{Alert, Alerter},
    audit::{self, Event},
    crypto::{check_password_policy, random_password, username_hmac, DataCipher, Passwords},
    guard::{Guard, Trigger, Verdict},
    proxy::{client_ip, TrustedProxies},
    sts_client::StsClient,
    web,
};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{Datelike, NaiveDate, Timelike, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::{collections::HashMap, net::IpAddr, net::SocketAddr, sync::Arc, time::Duration};
use sts::{claims::AccessClaims, jwt::JwtError, verifier::VerifyError};
use tokio::sync::Semaphore;
use tracing::{error, warn};
use uuid::Uuid;

pub struct Policy {
    /// role -> space-separated scopes requested from the STS at login
    pub role_scopes: HashMap<String, String>,
    /// consecutive failures before the account is temporarily locked
    pub lockout_threshold: i32,
    /// local working hours [start, end) for off-hours detection; None = disabled
    pub work_hours: Option<(u32, u32)>,
    pub tz_offset_secs: i32,
    /// reverse proxies whose X-Forwarded-For / X-Real-IP we believe (empty = use the socket address)
    pub trusted_proxies: TrustedProxies,
}

pub struct App {
    pub db: PgPool,
    pub pw: Arc<Passwords>,
    pub cipher: DataCipher,
    pub hmac_key: Vec<u8>,
    pub guard: Guard,
    pub alerts: Alerter,
    pub sts: Arc<StsClient>,
    pub hash_slots: Semaphore,
    pub policy: Policy,
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/login", post(login))
        .route("/password/change", post(change_password))
        .route("/employees", get(list_employees).post(create_employee))
        .route("/employees/me", get(get_me))
        .route("/employees/{id}", get(get_employee))
        .route("/employees/{id}/reset-password", post(reset_password))
        .route("/employees/{id}/disable", post(disable_employee))
        .route("/admin", get(web::admin))
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn(no_store))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(app)
}

async fn no_store(req: axum::extract::Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    r
}

// ------------------------------------------------------------------ errors

#[derive(Debug)]
pub enum ApiError {
    InvalidCredentials,
    PasswordChangeRequired,
    TooMany,
    Busy,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict(&'static str),
    BadRequest(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        use ApiError::*;
        let (status, code, msg): (StatusCode, &str, String) = match self {
            InvalidCredentials => (StatusCode::UNAUTHORIZED, "invalid_credentials",
                "username หรือรหัสผ่านไม่ถูกต้อง หรือบัญชีถูกระงับชั่วคราว".into()),
            PasswordChangeRequired => (StatusCode::FORBIDDEN, "password_change_required",
                "ต้องตั้งรหัสผ่านใหม่ก่อนใช้งาน (POST /password/change)".into()),
            TooMany => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests", "พยายามบ่อยเกินไป กรุณารอสักครู่".into()),
            Busy => (StatusCode::SERVICE_UNAVAILABLE, "busy", "ระบบไม่ว่าง กรุณาลองใหม่".into()),
            Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", "token ไม่ถูกต้องหรือหมดอายุ".into()),
            Forbidden => (StatusCode::FORBIDDEN, "forbidden", "ไม่มีสิทธิ์".into()),
            NotFound => (StatusCode::NOT_FOUND, "not_found", "ไม่พบข้อมูล".into()),
            Conflict(m) => (StatusCode::CONFLICT, "conflict", m.into()),
            BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            Internal(detail) => {
                error!(%detail, "internal error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal", "เกิดข้อผิดพลาดภายใน".into())
            }
        };
        let mut r = (status, Json(serde_json::json!({ "error": code, "message": msg }))).into_response();
        if status == StatusCode::UNAUTHORIZED && code == "unauthorized" {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        r
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(d) = &e
            && d.code().as_deref() == Some("23505")
        {
            return ApiError::Conflict("รหัสพนักงานหรือ username ซ้ำกับที่มีอยู่");
        }
        ApiError::Internal(e.to_string())
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ------------------------------------------------------------------ request metadata

pub struct Meta {
    pub ip: IpAddr,
    pub user_agent: Option<String>,
}

impl FromRequestParts<Arc<App>> for Meta {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
            .ok_or_else(|| ApiError::Internal("cannot determine client ip".into()))?;
        let ip = client_ip(&parts.headers, peer, &app.policy.trusted_proxies);
        let user_agent = parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_string);
        Ok(Meta { ip, user_agent })
    }
}

// ------------------------------------------------------------------ caller (bearer token)

pub struct Caller(pub AccessClaims);

impl Caller {
    fn user_id(&self) -> Option<Uuid> {
        self.0.sub.strip_prefix("user:").and_then(|s| Uuid::parse_str(s).ok())
    }
    fn require(&self, scope: &str) -> ApiResult<()> {
        if self.0.has_scope(scope) { Ok(()) } else { Err(ApiError::Forbidden) }
    }
}

impl FromRequestParts<Arc<App>> for Caller {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Self::Rejection> {
        let tok = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(sts::verifier::bearer)
            .ok_or(ApiError::Unauthorized)?
            .to_string();
        let verified = match app.sts.verifier().verify(&tok) {
            Err(VerifyError::Jwt(JwtError::UnknownKey)) => {
                app.sts.refresh_on_unknown_kid().await;
                app.sts.verifier().verify(&tok)
            }
            r => r,
        };
        match verified {
            Ok(c) => Ok(Caller(c)),
            Err(e) => {
                if let Ok(meta) = Meta::from_request_parts(parts, app).await {
                    app.on_token_rejected(&meta, &e).await;
                }
                Err(ApiError::Unauthorized)
            }
        }
    }
}

/// How a rejected bearer token is recorded: (reason, risk, alert severity).
/// `None` risk = routine (an expired token), not written to the audit log.
fn classify_token_error(e: &VerifyError) -> (&'static str, Option<i16>, Option<&'static str>) {
    match e {
        VerifyError::Expired => ("expired", None, None),
        VerifyError::Jwt(JwtError::BadSignature) => ("bad_signature", Some(80), Some("high")),
        VerifyError::Jwt(JwtError::BadAlg) => ("bad_alg", Some(80), Some("high")),
        VerifyError::Jwt(JwtError::BadTyp) => ("bad_typ", Some(70), Some("high")),
        VerifyError::Jwt(JwtError::UnknownKey) => ("unknown_key", Some(60), Some("medium")),
        VerifyError::Issuer => ("wrong_issuer", Some(50), None),
        VerifyError::Audience => ("wrong_audience", Some(40), None),
        VerifyError::NotYetValid => ("not_yet_valid", Some(30), None),
        VerifyError::Jwt(JwtError::Malformed | JwtError::TooLarge) => ("malformed", Some(20), None),
        VerifyError::Scope(_) | VerifyError::BadJwks => ("other", Some(20), None),
    }
}

// ------------------------------------------------------------------ authentication core

struct Authed {
    employee_id: Uuid,
    username: String,
    role: String,
    must_change: bool,
    prior_failures: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginReq {
    username: String,
    password: String,
}

fn ev(name: &'static str, meta: &Meta) -> Event {
    Event { event: name.into(), ip: meta.ip.to_string(), user_agent: meta.user_agent.clone(), ..Default::default() }
}

impl App {
    async fn log(&self, e: Event) {
        if let Err(err) = audit::append(&self.db, e).await {
            // never lose a security event silently
            error!(error = %err, "FAILED TO WRITE AUDIT EVENT");
        }
    }

    async fn hash_blocking<T: Send + 'static>(&self, f: impl FnOnce(&Passwords) -> T + Send + 'static) -> ApiResult<T> {
        let _permit = tokio::time::timeout(Duration::from_secs(3), self.hash_slots.acquire())
            .await
            .map_err(|_| ApiError::Busy)?
            .map_err(|_| ApiError::Busy)?;
        let pw = self.pw.clone();
        tokio::task::spawn_blocking(move || f(&pw)).await.map_err(|e| ApiError::Internal(e.to_string()))
    }

    /// A bearer token failed verification. Anyone can send garbage tokens, so audit rows
    /// are capped per IP (the process log still sees every one).
    async fn on_token_rejected(&self, meta: &Meta, err: &VerifyError) {
        let (reason, risk, severity) = classify_token_error(err);
        let Some(risk) = risk else { return };
        warn!(ip = %meta.ip, reason, "bearer token rejected");
        if self.guard.sample(&format!("tok:{}", meta.ip)) {
            let mut e = ev("token_rejected", meta);
            e.reason = Some(reason.into());
            e.risk = risk;
            self.log(e).await;
        }
        if let Some(severity) = severity {
            self.alerts.raise(Alert {
                kind: "token_forgery_suspected",
                severity,
                subject: meta.ip.to_string(),
                detail: format!("มี token ที่ตรวจไม่ผ่าน ({reason}) จาก IP {}", meta.ip),
            });
        }
    }

    /// Records a refused request from an authenticated caller and returns `err` to send.
    /// Capped per caller so one valid token can't flood the audit log.
    async fn deny(&self, caller: &Caller, meta: &Meta, target: Option<Uuid>, what: String, err: ApiError) -> ApiError {
        warn!(actor = %caller.0.sub, ip = %meta.ip, what = %what, "access denied");
        if self.guard.sample(&format!("deny:{}", caller.0.sub)) {
            let mut e = ev("access_denied", meta);
            e.employee_id = target;
            e.actor = Some(caller.0.sub.clone());
            e.reason = Some(what);
            e.risk = 30;
            self.log(e).await;
        }
        err
    }

    /// Scope check for an endpoint; a refusal is audited as `access_denied`.
    async fn require(&self, caller: &Caller, meta: &Meta, scope: &str, action: &str, target: Option<Uuid>) -> ApiResult<()> {
        if caller.require(scope).is_ok() {
            return Ok(());
        }
        Err(self.deny(caller, meta, target, format!("{action}: missing {scope}"), ApiError::Forbidden).await)
    }

    async fn on_ip_failure(&self, meta: &Meta, uhmac: &[u8]) {
        match self.guard.record_failure(meta.ip, uhmac) {
            Trigger::None => {}
            t => {
                let (kind, detail) = match t {
                    Trigger::Spraying { usernames } => ("password_spraying", format!("IP ลอง {usernames} บัญชีใน 10 นาที — บล็อก 15 นาที")),
                    Trigger::BruteForce { failures } => ("ip_brute_force", format!("IP ล้มเหลว {failures} ครั้งใน 10 นาที — บล็อก 15 นาที")),
                    Trigger::None => unreachable!(),
                };
                let mut e = ev("ip_blocked", meta);
                e.reason = Some(kind.into());
                e.risk = 90;
                self.log(e).await;
                self.alerts.raise(Alert { kind, severity: "high", subject: meta.ip.to_string(), detail });
            }
        }
    }

    /// Verifies username+password with lockout, IP guard, constant-ish timing and logging
    /// of every failure. Success is logged by the caller (it knows the purpose).
    async fn authenticate(&self, meta: &Meta, username: &str, password: &str) -> ApiResult<Authed> {
        match self.guard.check(meta.ip) {
            Verdict::Allow => {}
            Verdict::Blocked | Verdict::RateLimited => return Err(ApiError::TooMany),
        }
        if username.len() > 128 || password.len() > 1024 {
            return Err(ApiError::InvalidCredentials);
        }
        let uhmac = username_hmac(&self.hmac_key, username);
        let row = sqlx::query(
            "SELECT c.employee_id, c.username::text AS username, c.password_hash, c.must_change,
                    c.failed_attempts, (c.locked_until IS NOT NULL AND c.locked_until > now()) AS locked,
                    e.disabled_at IS NOT NULL AS disabled, e.role
             FROM credentials c JOIN employees e ON e.id = c.employee_id
             WHERE c.username = $1",
        )
        .bind(username.trim())
        .fetch_optional(&self.db)
        .await?;

        let Some(row) = row else {
            let p = password.to_string();
            self.hash_blocking(move |pw| pw.verify_dummy(&p)).await?;
            let mut e = ev("login_failed", meta);
            e.reason = Some("unknown_user".into());
            e.username_hmac = Some(uhmac.clone());
            e.risk = 10;
            self.log(e).await;
            self.on_ip_failure(meta, &uhmac).await;
            return Err(ApiError::InvalidCredentials);
        };

        let employee_id: Uuid = row.get("employee_id");
        let hash: String = row.get("password_hash");
        let locked: bool = row.get("locked");
        let disabled: bool = row.get("disabled");

        if locked {
            let p = password.to_string();
            self.hash_blocking(move |pw| pw.verify_dummy(&p)).await?;
            let mut e = ev("login_failed", meta);
            e.reason = Some("locked".into());
            e.employee_id = Some(employee_id);
            e.risk = 30;
            self.log(e).await;
            self.on_ip_failure(meta, &uhmac).await;
            return Err(ApiError::InvalidCredentials);
        }

        let p = password.to_string();
        let ok = self.hash_blocking(move |pw| pw.verify(&p, &hash)).await?;

        if !ok {
            let r = sqlx::query(
                "UPDATE credentials SET
                   failed_attempts = failed_attempts + 1,
                   locked_until = CASE WHEN failed_attempts + 1 >= $2
                       THEN now() + make_interval(secs => LEAST(60 * power(2, failed_attempts + 1 - $2), 3600))
                       ELSE locked_until END
                 WHERE employee_id = $1
                 RETURNING failed_attempts, (locked_until IS NOT NULL AND locked_until > now()) AS locked_now",
            )
            .bind(employee_id)
            .bind(self.policy.lockout_threshold)
            .fetch_one(&self.db)
            .await?;
            let fails: i32 = r.get("failed_attempts");
            let locked_now: bool = r.get("locked_now");
            let mut e = ev("login_failed", meta);
            e.reason = Some("bad_password".into());
            e.employee_id = Some(employee_id);
            e.risk = if fails >= self.policy.lockout_threshold { 60 } else { 20 };
            self.log(e).await;
            if locked_now && fails == self.policy.lockout_threshold {
                let mut e = ev("account_locked", meta);
                e.employee_id = Some(employee_id);
                e.reason = Some(format!("{fails} consecutive failures"));
                e.risk = 60;
                self.log(e).await;
                self.alerts.raise(Alert {
                    kind: "account_locked",
                    severity: "medium",
                    subject: employee_id.to_string(),
                    detail: format!("รหัสผิด {fails} ครั้งติดกัน จาก IP {}", meta.ip),
                });
            }
            self.on_ip_failure(meta, &uhmac).await;
            return Err(ApiError::InvalidCredentials);
        }

        if disabled {
            let mut e = ev("login_failed", meta);
            e.reason = Some("disabled".into());
            e.employee_id = Some(employee_id);
            e.risk = 60;
            self.log(e).await;
            self.alerts.raise(Alert {
                kind: "disabled_account_login",
                severity: "high",
                subject: employee_id.to_string(),
                detail: format!("มีการ login บัญชีที่ปิดแล้วด้วยรหัสที่ถูกต้อง จาก IP {}", meta.ip),
            });
            return Err(ApiError::InvalidCredentials);
        }

        let prior_failures: i32 = row.get("failed_attempts");
        sqlx::query("UPDATE credentials SET failed_attempts = 0, locked_until = NULL WHERE employee_id = $1")
            .bind(employee_id)
            .execute(&self.db)
            .await?;
        Ok(Authed {
            employee_id,
            username: row.get("username"),
            role: row.get("role"),
            must_change: row.get("must_change"),
            prior_failures,
        })
    }

    /// Risk of a successful login + reasons.
    async fn assess_success(&self, a: &Authed, meta: &Meta) -> ApiResult<(i16, Vec<&'static str>)> {
        let mut risk = 0i16;
        let mut why = vec![];
        if a.prior_failures >= 3 {
            risk += 80;
            why.push("success_after_failures");
        }
        let r = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM auth_events WHERE employee_id = $1 AND event = 'login_success'
                              AND at > now() - interval '90 days') AS any_before,
                    EXISTS (SELECT 1 FROM auth_events WHERE employee_id = $1 AND event = 'login_success'
                              AND at > now() - interval '90 days' AND ip = $2::inet) AS same_ip",
        )
        .bind(a.employee_id)
        .bind(meta.ip.to_string())
        .fetch_one(&self.db)
        .await?;
        if r.get::<bool, _>("any_before") && !r.get::<bool, _>("same_ip") {
            risk += 40;
            why.push("new_ip");
        }
        if let Some((start, end)) = self.policy.work_hours {
            let local = Utc::now() + chrono::Duration::seconds(self.policy.tz_offset_secs as i64);
            let h = local.hour();
            if h < start || h >= end {
                risk += 20;
                why.push("off_hours");
            }
        }
        Ok((risk.min(100), why))
    }
}

// ------------------------------------------------------------------ /login

#[derive(Serialize)]
struct LoginResp {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    scope: String,
}

async fn login(State(app): State<Arc<App>>, meta: Meta, Json(req): Json<LoginReq>) -> ApiResult<Json<LoginResp>> {
    let a = app.authenticate(&meta, &req.username, &req.password).await?;
    let (risk, why) = app.assess_success(&a, &meta).await?;
    let mut e = ev("login_success", &meta);
    e.employee_id = Some(a.employee_id);
    e.risk = risk;
    e.reason = (!why.is_empty()).then(|| why.join(","));
    app.log(e).await;
    if risk >= 70 {
        app.alerts.raise(Alert { kind: "risky_login", severity: "high", subject: a.employee_id.to_string(),
            detail: format!("login สำเร็จแต่น่าสงสัย ({}) จาก IP {}", why.join(", "), meta.ip) });
    } else if risk >= 40 {
        app.alerts.raise(Alert { kind: "unusual_login", severity: "medium", subject: a.employee_id.to_string(),
            detail: format!("login ผิดปกติ ({}) จาก IP {}", why.join(", "), meta.ip) });
    }
    if a.must_change {
        return Err(ApiError::PasswordChangeRequired);
    }
    let scope = app.policy.role_scopes.get(&a.role).ok_or_else(|| ApiError::Internal(format!("no scopes for role {}", a.role)))?;
    let t = app.sts.token_for_user(&a.employee_id.to_string(), scope).await.map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(LoginResp { access_token: t.access_token, token_type: "Bearer", expires_in: t.expires_in, scope: t.scope }))
}

// ------------------------------------------------------------------ /password/change

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeReq {
    username: String,
    old_password: String,
    new_password: String,
}

async fn change_password(State(app): State<Arc<App>>, meta: Meta, Json(req): Json<ChangeReq>) -> ApiResult<StatusCode> {
    let a = app.authenticate(&meta, &req.username, &req.old_password).await?;
    check_password_policy(&req.new_password, &a.username).map_err(|m| ApiError::BadRequest(m.into()))?;
    if req.new_password == req.old_password {
        return Err(ApiError::BadRequest("รหัสใหม่ต้องไม่ซ้ำรหัสเดิม".into()));
    }
    let np = req.new_password.clone();
    let hash = app.hash_blocking(move |pw| pw.hash(&np)).await?.map_err(|e| ApiError::Internal(e.to_string()))?;
    sqlx::query("UPDATE credentials SET password_hash = $2, must_change = false WHERE employee_id = $1")
        .bind(a.employee_id)
        .bind(hash)
        .execute(&app.db)
        .await?;
    // password changed shortly after a suspicious login = likely account takeover
    let recent_risky: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth_events WHERE employee_id = $1 AND event = 'login_success'
                          AND risk >= 40 AND at > now() - interval '30 minutes')",
    )
    .bind(a.employee_id)
    .fetch_one(&app.db)
    .await?;
    let mut e = ev("password_changed", &meta);
    e.employee_id = Some(a.employee_id);
    e.risk = if recent_risky { 80 } else { 0 };
    app.log(e).await;
    if recent_risky {
        app.alerts.raise(Alert { kind: "password_change_after_risky_login", severity: "high",
            subject: a.employee_id.to_string(), detail: format!("เปลี่ยนรหัสผ่านหลัง login ที่น่าสงสัย จาก IP {}", meta.ip) });
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ employees

#[derive(Serialize, Debug)]
struct EmployeeOut {
    id: Uuid,
    employee_code: String,
    first_name: String,
    last_name: String,
    role: String,
    disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    birth_date: Option<String>,
}

async fn load_employee(app: &App, id: Uuid, with_private: bool) -> ApiResult<EmployeeOut> {
    let r = sqlx::query(
        "SELECT e.id, e.employee_code, e.first_name, e.last_name, e.role, e.disabled_at IS NOT NULL AS disabled,
                e.birth_date_enc, c.username::text AS username
         FROM employees e LEFT JOIN credentials c ON c.employee_id = e.id WHERE e.id = $1",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    let (username, birth_date) = if with_private {
        let blob: Vec<u8> = r.get("birth_date_enc");
        let bd = app
            .cipher
            .decrypt(&blob, id.as_bytes())
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| ApiError::Internal(format!("cannot decrypt birth_date of {id}")))?;
        (r.get::<Option<String>, _>("username"), Some(bd))
    } else {
        (None, None)
    };
    Ok(EmployeeOut {
        id,
        employee_code: r.get("employee_code"),
        first_name: r.get("first_name"),
        last_name: r.get("last_name"),
        role: r.get("role"),
        disabled: r.get("disabled"),
        username,
        birth_date,
    })
}

async fn get_me(State(app): State<Arc<App>>, caller: Caller, meta: Meta) -> ApiResult<Json<EmployeeOut>> {
    let Some(id) = caller.user_id() else {
        // a service token (no user subject) asked for "me"
        return Err(app.deny(&caller, &meta, None, "get_me: not a user token".into(), ApiError::Forbidden).await);
    };
    Ok(Json(load_employee(&app, id, true).await?))
}

async fn get_employee(State(app): State<Arc<App>>, caller: Caller, meta: Meta, Path(id): Path<String>) -> ApiResult<Json<EmployeeOut>> {
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::NotFound)?;
    if caller.user_id() == Some(id) {
        return Ok(Json(load_employee(&app, id, true).await?));
    }
    // 404 (not 403) so callers can't probe which ids exist
    if !caller.0.has_scope("employees:read") {
        return Err(app.deny(&caller, &meta, Some(id), "get_employee: missing employees:read".into(), ApiError::NotFound).await);
    }
    let pii = caller.0.has_scope("employees:pii");
    let out = load_employee(&app, id, pii).await?;
    // names are personal data too: every view of someone else's record is audited
    let mut e = ev(if pii { "pii_viewed" } else { "employee_viewed" }, &meta);
    e.employee_id = Some(id);
    e.actor = Some(caller.0.sub.clone());
    app.log(e).await;
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListReq {
    #[serde(default)]
    q: String,
    #[serde(default)]
    offset: u32,
    #[serde(default = "default_page")]
    limit: u32,
}

fn default_page() -> u32 { 50 }

#[derive(Serialize)]
struct ListResp {
    /// matches in total, not just on this page
    total: i64,
    items: Vec<EmployeeOut>,
}

/// Directory for HR. Never includes birth dates; usernames need `employees:pii`, as in `get_employee`.
async fn list_employees(State(app): State<Arc<App>>, caller: Caller, meta: Meta, Query(r): Query<ListReq>) -> ApiResult<Json<ListResp>> {
    app.require(&caller, &meta, "employees:read", "list_employees", None).await?;
    let q = r.q.trim();
    if q.chars().count() > 100 || q.contains('\0') {
        return Err(ApiError::BadRequest("คำค้นต้องยาวไม่เกิน 100 ตัวอักษร".into()));
    }
    if !(1..=100).contains(&r.limit) {
        return Err(ApiError::BadRequest("limit ต้องเป็น 1–100".into()));
    }
    let pii = caller.0.has_scope("employees:pii");
    // strpos, not LIKE: `%` and `_` typed by the user are plain characters.
    // Without `pii` a username neither shows nor matches, so it can't be probed.
    const MATCHES: &str = "FROM employees e LEFT JOIN credentials c ON c.employee_id = e.id
         WHERE $1 = '' OR strpos(lower(e.employee_code), lower($1)) > 0
            OR strpos(lower(e.first_name || ' ' || e.last_name), lower($1)) > 0
            OR ($2 AND strpos(lower(c.username::text), lower($1)) > 0)";
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) {MATCHES}")).bind(q).bind(pii).fetch_one(&app.db).await?;
    let rows = sqlx::query(&format!(
        "SELECT e.id, e.employee_code, e.first_name, e.last_name, e.role, e.disabled_at IS NOT NULL AS disabled,
                CASE WHEN $2 THEN c.username::text END AS username
         {MATCHES} ORDER BY e.disabled_at IS NOT NULL, e.employee_code LIMIT $3 OFFSET $4"
    ))
    .bind(q)
    .bind(pii)
    .bind(i64::from(r.limit))
    .bind(i64::from(r.offset))
    .fetch_all(&app.db)
    .await?;
    let items: Vec<EmployeeOut> = rows
        .iter()
        .map(|r| EmployeeOut {
            id: r.get("id"),
            employee_code: r.get("employee_code"),
            first_name: r.get("first_name"),
            last_name: r.get("last_name"),
            role: r.get("role"),
            disabled: r.get("disabled"),
            username: r.get("username"),
            birth_date: None,
        })
        .collect();
    let mut e = ev("employees_listed", &meta);
    e.actor = Some(caller.0.sub.clone());
    // the search text may be someone's name: record only that there was one
    e.reason = Some(format!("rows={} offset={} search={}", items.len(), r.offset, !q.is_empty()));
    app.log(e).await;
    Ok(Json(ListResp { total, items }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateReq {
    employee_code: String,
    first_name: String,
    last_name: String,
    birth_date: String,
    username: String,
    #[serde(default)]
    role: Option<String>,
}

#[derive(Serialize)]
struct CreatedResp {
    id: Uuid,
    username: String,
    /// shown ONCE; the employee must change it at first login
    temporary_password: String,
}

fn valid_name(s: &str) -> bool {
    let n = s.trim().chars().count();
    (1..=100).contains(&n) && !s.chars().any(char::is_control)
}

pub fn validate_new_employee(code: &str, first: &str, last: &str, birth: &str, username: &str, role: &str) -> Result<NaiveDate, String> {
    if code.is_empty() || code.len() > 32 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("employee_code ต้องเป็น A-Z, 0-9 หรือ - ไม่เกิน 32 ตัว".into());
    }
    if !valid_name(first) || !valid_name(last) {
        return Err("ชื่อ/สกุล ต้องยาว 1–100 ตัวอักษร".into());
    }
    let bd = NaiveDate::parse_from_str(birth, "%Y-%m-%d").map_err(|_| "birth_date ต้องเป็นรูปแบบ YYYY-MM-DD".to_string())?;
    let today = Utc::now().date_naive();
    if bd > today || bd.year() < 1900 {
        return Err("birth_date ไม่สมเหตุสมผล".into());
    }
    if !(3..=64).contains(&username.len())
        || !username.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    {
        return Err("username ต้องเป็น a-z 0-9 . _ - ยาว 3–64 ตัว".into());
    }
    if role != "employee" && role != "hr" {
        return Err("role ต้องเป็น employee หรือ hr".into());
    }
    Ok(bd)
}

/// Shared by the API and `authctl create-hr`.
pub async fn insert_employee(
    db: &PgPool,
    pw: Arc<Passwords>,
    cipher: &DataCipher,
    req: (&str, &str, &str, NaiveDate, &str, &str),
) -> Result<(Uuid, String), ApiError> {
    let (code, first, last, bd, username, role) = req;
    let id = Uuid::new_v4();
    let temp = random_password(16);
    let t2 = temp.clone();
    let hash = tokio::task::spawn_blocking(move || pw.hash(&t2))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let enc = cipher.encrypt(bd.format("%Y-%m-%d").to_string().as_bytes(), id.as_bytes());
    let mut tx = db.begin().await?;
    sqlx::query("INSERT INTO employees (id, employee_code, first_name, last_name, birth_date_enc, role) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(id).bind(code).bind(first.trim()).bind(last.trim()).bind(enc).bind(role)
        .execute(&mut *tx).await?;
    sqlx::query("INSERT INTO credentials (employee_id, username, password_hash, must_change) VALUES ($1,$2,$3,true)")
        .bind(id).bind(username).bind(hash)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((id, temp))
}

async fn create_employee(State(app): State<Arc<App>>, caller: Caller, meta: Meta, Json(r): Json<CreateReq>) -> ApiResult<(StatusCode, Json<CreatedResp>)> {
    app.require(&caller, &meta, "employees:write", "create_employee", None).await?;
    let role = r.role.as_deref().unwrap_or("employee");
    let bd = validate_new_employee(&r.employee_code, &r.first_name, &r.last_name, &r.birth_date, &r.username, role)
        .map_err(ApiError::BadRequest)?;
    let (id, temp) = insert_employee(&app.db, app.pw.clone(), &app.cipher, (&r.employee_code, &r.first_name, &r.last_name, bd, &r.username, role)).await?;
    let mut e = ev("employee_created", &meta);
    e.employee_id = Some(id);
    e.actor = Some(caller.0.sub.clone());
    e.reason = Some(format!("role={role}"));
    e.risk = if role == "hr" { 40 } else { 0 };
    app.log(e).await;
    if role == "hr" {
        app.alerts.raise(Alert { kind: "hr_account_created", severity: "medium", subject: id.to_string(),
            detail: format!("สร้างบัญชี HR ใหม่ โดย {}", caller.0.sub) });
    }
    Ok((StatusCode::CREATED, Json(CreatedResp { id, username: r.username, temporary_password: temp })))
}

async fn reset_password(State(app): State<Arc<App>>, caller: Caller, meta: Meta, Path(id): Path<String>) -> ApiResult<Json<serde_json::Value>> {
    app.require(&caller, &meta, "employees:write", "reset_password", Uuid::parse_str(&id).ok()).await?;
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::NotFound)?;
    let temp = random_password(16);
    let t2 = temp.clone();
    let hash = app.hash_blocking(move |pw| pw.hash(&t2)).await?.map_err(|e| ApiError::Internal(e.to_string()))?;
    let n = sqlx::query("UPDATE credentials SET password_hash = $2, must_change = true, failed_attempts = 0, locked_until = NULL WHERE employee_id = $1")
        .bind(id).bind(hash).execute(&app.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    let mut e = ev("password_reset", &meta);
    e.employee_id = Some(id);
    e.actor = Some(caller.0.sub.clone());
    e.risk = 20;
    app.log(e).await;
    Ok(Json(serde_json::json!({ "temporary_password": temp })))
}

async fn disable_employee(State(app): State<Arc<App>>, caller: Caller, meta: Meta, Path(id): Path<String>) -> ApiResult<StatusCode> {
    app.require(&caller, &meta, "employees:write", "disable_employee", Uuid::parse_str(&id).ok()).await?;
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::NotFound)?;
    if caller.user_id() == Some(id) {
        return Err(ApiError::BadRequest("ปิดบัญชีตัวเองไม่ได้".into()));
    }
    let n = sqlx::query("UPDATE employees SET disabled_at = now() WHERE id = $1 AND disabled_at IS NULL")
        .bind(id).execute(&app.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    let mut e = ev("employee_disabled", &meta);
    e.employee_id = Some(id);
    e.actor = Some(caller.0.sub.clone());
    app.log(e).await;
    Ok(StatusCode::NO_CONTENT)
}
