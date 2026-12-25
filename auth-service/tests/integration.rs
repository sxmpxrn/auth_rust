//! Integration tests against a REAL PostgreSQL with migrations applied, and a real STS
//! served over TCP.
//!   TEST_DATABASE_URL   postgres://auth_app:...@host/db   (the app role)
//!   ADMIN_DATABASE_URL  postgres://postgres@host/db       (superuser; tamper test only)

use auth_service::{
    alerts::Alerter,
    api::{insert_employee, router, App, Policy},
    audit::{verify_chain, ChainStatus},
    crypto::{DataCipher, Passwords},
    guard::{Guard, GuardConfig},
    proxy::TrustedProxies,
    sts_client::StsClient,
};
use axum::{body::Body, extract::ConnectInfo, http::Request, Router};
use chrono::NaiveDate;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use sts::{config, jwt::b64e, keys, replay::ReplayCache};
use tower::ServiceExt;
use uuid::Uuid;

const ISS: &str = "https://sts.test";
/// Every test request arrives from this "reverse proxy", which passes the client in X-Forwarded-For.
const PROXY: &str = "127.0.0.1";

struct T {
    router: Router,
    app: Arc<App>,
}

async fn setup() -> T {
    setup_with("employees:self employees:read employees:write employees:pii").await
}

/// `hr_scopes`: what the "hr" role gets at login (lets a test use a read-only HR).
async fn setup_with(hr_scopes: &str) -> T {
    // --- STS on a real socket
    let login_key = keys::generate();
    let fc: config::FileConfig = toml::from_str(&format!(
        r#"issuer = "{ISS}"
listen = "127.0.0.1:0"
signing_keys = []
[[clients]]
id = "auth-service"
public_keys = ["{}"]
user_grants = {{ employee-api = ["employees:self", "employees:read", "employees:write", "employees:pii"] }}
"#,
        b64e(login_key.verifying_key().as_bytes())
    ))
    .unwrap();
    let (settings, clients) = config::build(&fc).unwrap();
    let st = sts::sts::AppState { settings, clients, keys: keys::Keyring::new(vec![keys::generate()]).unwrap(), replay: ReplayCache::new(100_000) };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sts_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, sts::sts::router(Arc::new(st))).await.unwrap() });

    let http = reqwest::Client::new();
    let sts = StsClient::new(http.clone(), &sts_url, ISS, "auth-service", login_key, "employee-api").await.unwrap();
    let db = sqlx::PgPool::connect(&std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL")).await.unwrap();
    let app = Arc::new(App {
        db,
        pw: Arc::new(Passwords::new_insecure_for_tests(vec![9; 32])),
        cipher: DataCipher::new(&[3; 32]),
        hmac_key: vec![5; 32],
        guard: Guard::new(GuardConfig::default()),
        alerts: Alerter::new(None, http),
        sts,
        hash_slots: tokio::sync::Semaphore::new(8),
        policy: Policy {
            role_scopes: HashMap::from([
                ("employee".into(), "employees:self".into()),
                ("hr".into(), hr_scopes.into()),
            ]),
            lockout_threshold: 5,
            work_hours: None,
            tz_offset_secs: 7 * 3600,
            trusted_proxies: TrustedProxies::parse([PROXY]).unwrap(), // tests choose the client IP via X-Forwarded-For
        },
    });
    T { router: router(app.clone()), app }
}

fn uniq(p: &str) -> String {
    format!("{p}{}", &Uuid::new_v4().simple().to_string()[..10])
}

fn rand_ip() -> String {
    let b = Uuid::new_v4().into_bytes();
    format!("10.{}.{}.{}", b[0], b[1], b[2].max(1))
}

impl T {
    async fn call(&self, method: &str, path: &str, ip: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
        self.call_from(PROXY, Some(ip), method, path, token, body).await
    }

    /// Request whose TCP peer is `peer`, optionally carrying `X-Forwarded-For: xff`.
    async fn call_from(&self, peer: &str, xff: Option<&str>, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let mut b = Request::builder().method(method).uri(path).header("user-agent", "it-test");
        if let Some(x) = xff {
            b = b.header("x-forwarded-for", x);
        }
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b.header("content-type", "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let mut req = req;
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 40000)));
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) })
    }

    async fn login(&self, u: &str, p: &str, ip: &str) -> (u16, Value) {
        self.call("POST", "/login", ip, None, Some(json!({"username": u, "password": p}))).await
    }

    /// create user directly (like authctl), set a real password, return (id, password)
    async fn user(&self, role: &str, ip: &str) -> (Uuid, String, String) {
        let u = uniq("u");
        let bd = NaiveDate::from_ymd_opt(1990, 5, 17).unwrap();
        let (id, temp) = insert_employee(&self.app.db, self.app.pw.clone(), &self.app.cipher, (&uniq("E"), "สมชาย", "ใจดี", bd, &u, role)).await.unwrap();
        let newp = "tall-mango-river-42".to_string();
        let (st, _) = self.call("POST", "/password/change", ip, None, Some(json!({"username": u, "old_password": temp, "new_password": newp}))).await;
        assert_eq!(st, 204);
        (id, u, newp)
    }

    async fn token(&self, u: &str, p: &str, ip: &str) -> String {
        let (st, b) = self.login(u, p, ip).await;
        assert_eq!(st, 200, "{b}");
        b["access_token"].as_str().unwrap().to_string()
    }

    fn alerts(&self, kind: &str) -> usize {
        self.app.alerts.sent.lock().unwrap().iter().filter(|a| a.kind == kind).count()
    }

    async fn events(&self, id: Uuid, event: &str) -> Vec<(i16, Option<String>)> {
        sqlx::query_as("SELECT risk, reason FROM auth_events WHERE employee_id = $1 AND event = $2 ORDER BY id")
            .bind(id).bind(event).fetch_all(&self.app.db).await.unwrap()
    }

    /// (employee_id, reason) of `event` rows written for `actor`
    async fn by_actor(&self, actor: Uuid, event: &str) -> Vec<(Option<Uuid>, Option<String>)> {
        sqlx::query_as("SELECT employee_id, reason FROM auth_events WHERE actor = $1 AND event = $2 ORDER BY id")
            .bind(format!("user:{actor}")).bind(event).fetch_all(&self.app.db).await.unwrap()
    }

    /// (risk, reason) of `event` rows from `ip`
    async fn by_ip(&self, ip: &str, event: &str) -> Vec<(i16, Option<String>)> {
        sqlx::query_as("SELECT risk, reason FROM auth_events WHERE host(ip) = $1 AND event = $2 ORDER BY id")
            .bind(ip).bind(event).fetch_all(&self.app.db).await.unwrap()
    }
}

/// Same token with one signature character changed: still well-formed, signature invalid.
fn forge(token: &str) -> String {
    let (head, sig) = token.rsplit_once('.').unwrap();
    let first = if sig.starts_with('A') { 'B' } else { 'A' };
    format!("{head}.{first}{}", &sig[1..])
}

#[tokio::test]
async fn full_flow_roles_and_data_access() {
    let t = setup().await;
    let ip = rand_ip();
    let (hr_id, hr_u, hr_p) = t.user("hr", &ip).await;
    let hr = t.token(&hr_u, &hr_p, &ip).await;

    // HR creates an employee
    let emp_u = uniq("emp");
    let (st, b) = t.call("POST", "/employees", &ip, Some(&hr), Some(json!({
        "employee_code": uniq("E"), "first_name": "สมหญิง", "last_name": "รักงาน",
        "birth_date": "1995-02-28", "username": emp_u }))).await;
    assert_eq!(st, 201, "{b}");
    let emp_id = b["id"].as_str().unwrap().to_string();
    let temp = b["temporary_password"].as_str().unwrap().to_string();

    // first login with temp password -> must change
    let (st, b) = t.login(&emp_u, &temp, &ip).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (403, "password_change_required"));
    // weak new password rejected
    let (st, _) = t.call("POST", "/password/change", &ip, None, Some(json!({"username": emp_u, "old_password": temp, "new_password": "password1234"}))).await;
    assert_eq!(st, 400);
    let (st, _) = t.call("POST", "/password/change", &ip, None, Some(json!({"username": emp_u, "old_password": temp, "new_password": "blue-sky-coffee-77"}))).await;
    assert_eq!(st, 204);
    let emp = t.token(&emp_u, "blue-sky-coffee-77", &ip).await;

    // employee sees own full profile (decrypted birth date), never a password hash
    let (st, me) = t.call("GET", "/employees/me", &ip, Some(&emp), None).await;
    assert_eq!(st, 200);
    assert_eq!(me["birth_date"], "1995-02-28");
    assert_eq!(me["first_name"], "สมหญิง");
    assert!(me.get("password_hash").is_none());

    // employee cannot read HR's record (404, not 403) nor create employees
    let (st, _) = t.call("GET", &format!("/employees/{hr_id}"), &ip, Some(&emp), None).await;
    assert_eq!(st, 404);
    let (st, _) = t.call("POST", "/employees", &ip, Some(&emp), Some(json!({
        "employee_code": "X1", "first_name": "a", "last_name": "b", "birth_date": "1990-01-01", "username": "xxx1"}))).await;
    assert_eq!(st, 403);

    // HR reads the employee incl. birth date -> logged as pii_viewed with actor
    let (st, b) = t.call("GET", &format!("/employees/{emp_id}"), &ip, Some(&hr), None).await;
    assert_eq!(st, 200);
    assert_eq!(b["birth_date"], "1995-02-28");
    let actor: Option<String> = sqlx::query_scalar("SELECT actor FROM auth_events WHERE event='pii_viewed' AND employee_id=$1")
        .bind(Uuid::parse_str(&emp_id).unwrap()).fetch_one(&t.app.db).await.unwrap();
    assert_eq!(actor.unwrap(), format!("user:{hr_id}"));

    // no / bad token
    let (st, _) = t.call("GET", "/employees/me", &ip, None, None).await;
    assert_eq!(st, 401);
    let (st, _) = t.call("GET", "/employees/me", &ip, Some(&format!("{emp}x")), None).await;
    assert_eq!(st, 401);
    // duplicate username
    let (st, _) = t.call("POST", "/employees", &ip, Some(&hr), Some(json!({
        "employee_code": uniq("E"), "first_name": "a", "last_name": "b", "birth_date": "1990-01-01", "username": emp_u}))).await;
    assert_eq!(st, 409);
}

#[tokio::test]
async fn account_lockout_then_hr_reset() {
    let t = setup().await;
    let (id, u, p) = t.user("employee", &rand_ip()).await;
    for _ in 0..5 {
        let (st, b) = t.login(&u, "wrong-password-xx", &rand_ip()).await;
        assert_eq!((st, b["error"].as_str().unwrap()), (401, "invalid_credentials"));
    }
    assert_eq!(t.events(id, "account_locked").await.len(), 1);
    assert!(t.alerts("account_locked") >= 1);
    // correct password is refused while locked, with the SAME generic error
    let (st, b) = t.login(&u, &p, &rand_ip()).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (401, "invalid_credentials"));
    assert_eq!(t.events(id, "login_failed").await.last().unwrap().1.as_deref(), Some("locked"));

    // HR resets -> unlocked, must change
    let ip = rand_ip();
    let (_, hr_u, hr_p) = t.user("hr", &ip).await;
    let hr = t.token(&hr_u, &hr_p, &ip).await;
    let (st, b) = t.call("POST", &format!("/employees/{id}/reset-password"), &ip, Some(&hr), None).await;
    assert_eq!(st, 200);
    let (st, _) = t.login(&u, b["temporary_password"].as_str().unwrap(), &ip).await;
    assert_eq!(st, 403); // password_change_required => credentials accepted, lock cleared
}

#[tokio::test]
async fn unknown_user_and_wrong_password_look_identical() {
    let t = setup().await;
    let (_, u, _) = t.user("employee", &rand_ip()).await;
    let a = t.login(&u, "nope-nope-nope", &rand_ip()).await;
    let b = t.login(&uniq("ghost"), "nope-nope-nope", &rand_ip()).await;
    assert_eq!(a, b);
    // the typed unknown username is not stored in clear
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_events WHERE reason='unknown_user' AND username_hmac IS NOT NULL")
        .fetch_one(&t.app.db).await.unwrap();
    assert!(n >= 1);
}

#[tokio::test]
async fn password_spraying_blocks_ip_and_alerts() {
    let t = setup().await;
    let attacker = rand_ip();
    for _ in 0..10 {
        t.login(&uniq("victim"), "Summer2026!!!", &attacker).await;
    }
    assert_eq!(t.alerts("password_spraying"), 1);
    let (st, _) = t.login(&uniq("victim"), "Summer2026!!!", &attacker).await;
    assert_eq!(st, 429);
    let (st, _) = t.login(&uniq("victim"), "Summer2026!!!", &rand_ip()).await; // other IPs unaffected
    assert_eq!(st, 401);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_events WHERE event='ip_blocked' AND host(ip)=$1")
        .bind(&attacker).fetch_one(&t.app.db).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn per_ip_rate_limit() {
    let t = setup().await;
    let ip = rand_ip();
    let (_, u, p) = t.user("employee", &rand_ip()).await;
    let mut codes = vec![];
    for _ in 0..31 {
        codes.push(t.login(&u, &p, &ip).await.0);
    }
    assert_eq!(codes[..30].iter().filter(|c| **c == 200).count(), 30);
    assert_eq!(codes[30], 429);
}

#[tokio::test]
async fn success_after_failures_is_high_risk() {
    let t = setup().await;
    let ip = rand_ip();
    let (id, u, p) = t.user("employee", &ip).await;
    for _ in 0..3 {
        t.login(&u, "guess-guess-guess", &ip).await;
    }
    t.token(&u, &p, &ip).await;
    let ev = t.events(id, "login_success").await;
    assert!(ev.last().unwrap().0 >= 80, "{ev:?}");
    assert!(ev.last().unwrap().1.as_deref().unwrap().contains("success_after_failures"));
    assert!(t.alerts("risky_login") >= 1);
}

#[tokio::test]
async fn new_ip_is_flagged_and_password_change_after_it_alerts() {
    let t = setup().await;
    let home = rand_ip();
    let (id, u, p) = t.user("employee", &home).await;
    t.token(&u, &p, &home).await;
    t.token(&u, &p, &home).await;
    let other = rand_ip();
    t.token(&u, &p, &other).await;
    let ev = t.events(id, "login_success").await;
    assert_eq!(ev[0].0, 0);
    assert_eq!(ev[1].0, 0);
    assert_eq!((ev[2].0, ev[2].1.as_deref()), (40, Some("new_ip")));
    // password changed right after an unusual login -> takeover alert
    let (st, _) = t.call("POST", "/password/change", &other, None, Some(json!({"username": u, "old_password": p, "new_password": "fresh-lemon-tree-99"}))).await;
    assert_eq!(st, 204);
    assert_eq!(t.events(id, "password_changed").await.last().unwrap().0, 80);
}

#[tokio::test]
async fn disabled_account_cannot_login_and_alerts() {
    let t = setup().await;
    let ip = rand_ip();
    let (id, u, p) = t.user("employee", &ip).await;
    let (_, hr_u, hr_p) = t.user("hr", &ip).await;
    let hr = t.token(&hr_u, &hr_p, &ip).await;
    let (st, _) = t.call("POST", &format!("/employees/{id}/disable"), &ip, Some(&hr), None).await;
    assert_eq!(st, 204);
    let (st, _) = t.login(&u, &p, &ip).await;
    assert_eq!(st, 401);
    assert!(t.alerts("disabled_account_login") >= 1);
}

#[tokio::test]
async fn birth_date_encrypted_at_rest_and_bound_to_row() {
    let t = setup().await;
    let ip = rand_ip();
    let (a, ua, pa) = t.user("employee", &ip).await;
    let (b, _, _) = t.user("employee", &ip).await;
    let blob: Vec<u8> = sqlx::query_scalar("SELECT birth_date_enc FROM employees WHERE id=$1").bind(a).fetch_one(&t.app.db).await.unwrap();
    assert!(!blob.windows(10).any(|w| w == b"1990-05-17"));
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM credentials WHERE employee_id=$1").bind(a).fetch_one(&t.app.db).await.unwrap();
    assert!(hash.starts_with("$argon2id$") && !hash.contains("tall-mango"));

    // attacker with DB write access copies B's encrypted value onto A's row -> refused
    sqlx::query("UPDATE employees SET birth_date_enc = (SELECT birth_date_enc FROM employees WHERE id=$2) WHERE id=$1")
        .bind(a).bind(b).execute(&t.app.db).await.unwrap();
    let tok = t.token(&ua, &pa, &ip).await;
    let (st, _) = t.call("GET", "/employees/me", &ip, Some(&tok), None).await;
    assert_eq!(st, 500);
}

#[tokio::test]
async fn audit_log_tamper_detected() {
    let t = setup().await;
    let ip = rand_ip();
    let (id, u, p) = t.user("employee", &ip).await;
    t.token(&u, &p, &ip).await;

    // app role cannot modify the log at all
    let r = sqlx::query("UPDATE auth_events SET risk = 0 WHERE employee_id = $1").bind(id).execute(&t.app.db).await;
    assert!(r.is_err());
    let r = sqlx::query("DELETE FROM auth_events WHERE employee_id = $1").bind(id).execute(&t.app.db).await;
    assert!(r.is_err());
    assert!(matches!(verify_chain(&t.app.db).await.unwrap(), ChainStatus::Ok { .. }));

    // a superuser bypasses the trigger and edits a row -> the hash chain exposes it
    let admin = sqlx::PgPool::connect(&std::env::var("ADMIN_DATABASE_URL").expect("ADMIN_DATABASE_URL")).await.unwrap();
    let row: (i64, i16) = sqlx::query_as("SELECT id, risk FROM auth_events WHERE employee_id=$1 AND event='login_success' ORDER BY id DESC LIMIT 1")
        .bind(id).fetch_one(&admin).await.unwrap();
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("ALTER TABLE auth_events DISABLE TRIGGER auth_events_no_change").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE auth_events SET risk = risk + 1 WHERE id = $1").bind(row.0).execute(&mut *tx).await.unwrap();
    // check from inside the same transaction so other tests never see the tampered state
    let rows = sqlx::query_as::<_, (i64,)>("SELECT id FROM auth_events WHERE id = $1").bind(row.0).fetch_all(&mut *tx).await.unwrap();
    assert_eq!(rows.len(), 1);
    tx.commit().await.unwrap();
    let status = verify_chain(&t.app.db).await.unwrap();
    // restore so the shared test DB stays consistent
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("UPDATE auth_events SET risk = $2 WHERE id = $1").bind(row.0).bind(row.1).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE auth_events ENABLE TRIGGER auth_events_no_change").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(status, ChainStatus::Broken { at_id: row.0, why: "row content modified" });
    assert!(matches!(verify_chain(&t.app.db).await.unwrap(), ChainStatus::Ok { .. }));
}

#[tokio::test]
async fn viewing_someone_else_is_audited() {
    // read-only HR: may see names but not birth dates
    let t = setup_with("employees:self employees:read").await;
    let ip = rand_ip();
    let (emp_id, emp_u, emp_p) = t.user("employee", &ip).await;
    let (hr_id, hr_u, hr_p) = t.user("hr", &ip).await;
    let hr = t.token(&hr_u, &hr_p, &ip).await;

    let (st, b) = t.call("GET", &format!("/employees/{emp_id}"), &ip, Some(&hr), None).await;
    assert_eq!(st, 200);
    assert!(b.get("birth_date").is_none());
    assert_eq!(t.by_actor(hr_id, "employee_viewed").await, vec![(Some(emp_id), None)]);
    assert!(t.by_actor(hr_id, "pii_viewed").await.is_empty());

    // looking at your own record is not "someone else"
    let emp = t.token(&emp_u, &emp_p, &ip).await;
    let (st, _) = t.call("GET", &format!("/employees/{emp_id}"), &ip, Some(&emp), None).await;
    assert_eq!(st, 200);
    assert!(t.by_actor(emp_id, "employee_viewed").await.is_empty());
}

#[tokio::test]
async fn refused_requests_are_audited_with_actor_and_target() {
    let t = setup().await;
    let ip = rand_ip();
    let (emp_id, emp_u, emp_p) = t.user("employee", &ip).await;
    let (hr_id, _, _) = t.user("hr", &ip).await;
    let emp = t.token(&emp_u, &emp_p, &ip).await;

    let (st, _) = t.call("GET", &format!("/employees/{hr_id}"), &ip, Some(&emp), None).await;
    assert_eq!(st, 404);
    let (st, _) = t.call("POST", &format!("/employees/{hr_id}/reset-password"), &ip, Some(&emp), None).await;
    assert_eq!(st, 403);
    let (st, _) = t.call("POST", &format!("/employees/{hr_id}/disable"), &ip, Some(&emp), None).await;
    assert_eq!(st, 403);
    let (st, _) = t.call("POST", "/employees", &ip, Some(&emp), Some(json!({
        "employee_code": "X1", "first_name": "a", "last_name": "b", "birth_date": "1990-01-01", "username": "xxx1"}))).await;
    assert_eq!(st, 403);

    let denied = t.by_actor(emp_id, "access_denied").await;
    let reasons: Vec<&str> = denied.iter().map(|(_, r)| r.as_deref().unwrap()).collect();
    assert_eq!(reasons, [
        "get_employee: missing employees:read",
        "reset_password: missing employees:write",
        "disable_employee: missing employees:write",
        "create_employee: missing employees:write",
    ]);
    assert_eq!(denied[..3].iter().map(|(id, _)| *id).collect::<Vec<_>>(), [Some(hr_id); 3]);
    assert_eq!(denied[3].0, None);

    // allowed requests leave no access_denied row
    let (st, _) = t.call("GET", "/employees/me", &ip, Some(&emp), None).await;
    assert_eq!(st, 200);
    assert_eq!(t.by_actor(emp_id, "access_denied").await.len(), 4);
}

#[tokio::test]
async fn access_denied_rows_are_capped_per_caller() {
    let t = setup().await;
    let ip = rand_ip();
    let (emp_id, emp_u, emp_p) = t.user("employee", &ip).await;
    let emp = t.token(&emp_u, &emp_p, &ip).await;
    for _ in 0..25 {
        let (st, _) = t.call("GET", &format!("/employees/{}", Uuid::new_v4()), &ip, Some(&emp), None).await;
        assert_eq!(st, 404); // still refused after the cap; only the audit row is skipped
    }
    assert_eq!(t.by_actor(emp_id, "access_denied").await.len(), GuardConfig::default().max_logged_per_key);
}

#[tokio::test]
async fn rejected_tokens_are_audited_and_forgery_alerts() {
    let t = setup().await;
    let ip = rand_ip();
    let (_, u, p) = t.user("employee", &ip).await;
    let tok = t.token(&u, &p, &ip).await;

    // missing token: ordinary 401, nothing recorded
    let attacker = rand_ip();
    let (st, _) = t.call("GET", "/employees/me", &attacker, None, None).await;
    assert_eq!(st, 401);
    assert!(t.by_ip(&attacker, "token_rejected").await.is_empty());

    // well-formed token with a bad signature -> high risk + alert
    let (st, _) = t.call("GET", "/employees/me", &attacker, Some(&forge(&tok)), None).await;
    assert_eq!(st, 401);
    assert_eq!(t.by_ip(&attacker, "token_rejected").await, vec![(80, Some("bad_signature".into()))]);
    let alerted = t.app.alerts.sent.lock().unwrap().iter()
        .any(|a| a.kind == "token_forgery_suspected" && a.subject == attacker);
    assert!(alerted);

    // garbage -> recorded as malformed, no alert of its own
    let other = rand_ip();
    let (st, _) = t.call("GET", "/employees/me", &other, Some("not.a.jwt"), None).await;
    assert_eq!(st, 401);
    assert_eq!(t.by_ip(&other, "token_rejected").await, vec![(20, Some("malformed".into()))]);
    let alerted = t.app.alerts.sent.lock().unwrap().iter().any(|a| a.subject == other);
    assert!(!alerted);

    // the real token still works
    let (st, _) = t.call("GET", "/employees/me", &ip, Some(&tok), None).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn rejected_token_rows_are_capped_per_ip() {
    let t = setup().await;
    let attacker = rand_ip();
    for _ in 0..25 {
        let (st, _) = t.call("GET", "/employees/me", &attacker, Some("not.a.jwt"), None).await;
        assert_eq!(st, 401);
    }
    assert_eq!(t.by_ip(&attacker, "token_rejected").await.len(), GuardConfig::default().max_logged_per_key);
}

#[tokio::test]
async fn forwarded_for_only_believed_from_trusted_proxy() {
    let t = setup().await;

    // a client talking to us directly cannot dodge per-IP limits by inventing X-Forwarded-For
    let direct = rand_ip();
    for _ in 0..10 {
        let fake = rand_ip();
        let body = json!({"username": uniq("victim"), "password": "Summer2026!!!"});
        t.call_from(&direct, Some(&fake), "POST", "/login", None, Some(body)).await;
    }
    let body = json!({"username": uniq("victim"), "password": "Summer2026!!!"});
    let (st, _) = t.call_from(&direct, Some(&rand_ip()), "POST", "/login", None, Some(body)).await;
    assert_eq!(st, 429, "spraying from one peer must be blocked whatever XFF says");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_events WHERE event='ip_blocked' AND host(ip)=$1")
        .bind(&direct).fetch_one(&t.app.db).await.unwrap();
    assert_eq!(n, 1);

    // behind the trusted proxy, the nearest non-proxy hop is the client; entries the
    // client wrote further left are ignored
    let ip = rand_ip();
    let (id, u, p) = t.user("employee", &ip).await;
    let forged = format!("6.6.6.6, {ip}");
    let body = json!({"username": u, "password": p});
    let (st, b) = t.call_from(PROXY, Some(&forged), "POST", "/login", None, Some(body)).await;
    assert_eq!(st, 200, "{b}");
    let ips: Vec<String> = sqlx::query_scalar("SELECT host(ip) FROM auth_events WHERE employee_id = $1 AND event = 'login_success'")
        .bind(id).fetch_all(&t.app.db).await.unwrap();
    assert_eq!(ips, vec![ip]);

    // proxy without any forwarding header: counted as the proxy itself
    let (st, _) = t.call_from(PROXY, None, "GET", "/healthz", None, None).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn hr_lists_and_searches_employees() {
    let t = setup().await;
    let ip = rand_ip();
    let (emp_id, emp_u, emp_p) = t.user("employee", &ip).await;
    let (hr_id, hr_u, hr_p) = t.user("hr", &ip).await;
    let hr = t.token(&hr_u, &hr_p, &ip).await;

    let (st, b) = t.call("GET", &format!("/employees?q={}", emp_u.to_uppercase()), &ip, Some(&hr), None).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(b["total"], 1);
    assert_eq!(b["items"][0]["id"], emp_id.to_string());
    assert_eq!(b["items"][0]["username"], emp_u);
    assert!(b["items"][0].get("birth_date").is_none());
    // audited, without the search text
    let log = t.by_actor(hr_id, "employees_listed").await;
    assert_eq!(log, vec![(None, Some("rows=1 offset=0 search=true".into()))]);

    // paging; total covers every match
    let (st, b) = t.call("GET", "/employees?limit=1", &ip, Some(&hr), None).await;
    assert_eq!((st, b["items"].as_array().unwrap().len()), (200, 1));
    assert!(b["total"].as_i64().unwrap() >= 2);
    // `%` is a plain character, not a wildcard
    let (_, b) = t.call("GET", "/employees?q=%25", &ip, Some(&hr), None).await;
    assert_eq!(b["total"], 0);
    for bad in ["limit=0", "limit=101", "offset=-1", "nope=1"] {
        assert_eq!(t.call("GET", &format!("/employees?{bad}"), &ip, Some(&hr), None).await.0, 400, "{bad}");
    }

    // refused: plain employee (audited) and no token
    let emp = t.token(&emp_u, &emp_p, &ip).await;
    assert_eq!(t.call("GET", "/employees", &ip, Some(&emp), None).await.0, 403);
    assert_eq!(t.by_actor(emp_id, "access_denied").await, vec![(None, Some("list_employees: missing employees:read".into()))]);
    assert_eq!(t.call("GET", "/employees", &ip, None, None).await.0, 401);
}

#[tokio::test]
async fn list_hides_usernames_without_pii_scope() {
    let t = setup_with("employees:self employees:read").await;
    let ip = rand_ip();
    let (emp_id, emp_u, _) = t.user("employee", &ip).await;
    let (_, hr_u, hr_p) = t.user("hr", &ip).await;
    let hr = t.token(&hr_u, &hr_p, &ip).await;
    // searching by username finds nothing: it must not confirm the username exists
    let (st, b) = t.call("GET", &format!("/employees?q={emp_u}"), &ip, Some(&hr), None).await;
    assert_eq!((st, b["total"].as_i64()), (200, Some(0)));
    let code: String = sqlx::query_scalar("SELECT employee_code FROM employees WHERE id = $1").bind(emp_id).fetch_one(&t.app.db).await.unwrap();
    let (_, b) = t.call("GET", &format!("/employees?q={code}"), &ip, Some(&hr), None).await;
    assert_eq!(b["total"], 1);
    assert!(b["items"][0].get("username").is_none());
}

#[tokio::test]
async fn admin_page_is_served_with_strict_csp() {
    let t = setup().await;
    let mut req = Request::builder().uri("/admin").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let r = t.router.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/html"));
    let csp = r.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'") && csp.contains("frame-ancestors 'none'") && !csp.contains("unsafe"));
}
