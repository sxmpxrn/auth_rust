use axum::{body::Body, http::Request, Router};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use std::sync::Arc;
use sts::{
    claims::{make_assertion, make_user_assertion, now, random_id, Actor},
    config::{self, FileConfig},
    jwt::{self, b64e},
    keys::{self, Keyring},
    replay::ReplayCache,
    sts::{router, AppState, ASSERTION_TYPE, GT_CLIENT_CREDENTIALS, GT_TOKEN_EXCHANGE, TT_ACCESS_TOKEN},
    verifier::{Verifier, VerifyError},
};
use tower::ServiceExt;

const ISS: &str = "https://sts.internal";
const TOKEN_EP: &str = "https://sts.internal/token";

struct Env {
    app: Router,
    orders: SigningKey,
    payments: SigningKey,
    login: SigningKey,
    sts_keys: Vec<SigningKey>,
}

fn env_with_keys(sts_keys: Vec<SigningKey>) -> Env {
    let orders = keys::generate();
    let payments = keys::generate();
    let login = keys::generate();
    let toml = format!(
        r#"
issuer = "{ISS}"
listen = "127.0.0.1:0"
signing_keys = []

[[clients]]
id = "orders"
public_keys = ["{o}"]
grants = {{ payments = ["payments:charge", "payments:read"] }}

[[clients]]
id = "payments"
public_keys = ["{p}"]
exchange = {{ ledger = ["ledger:write"] }}

[[clients]]
id = "auth-service"
public_keys = ["{l}"]
user_grants = {{ employee-api = ["employees:self", "employees:read"] }}
"#,
        l = b64e(login.verifying_key().as_bytes()),
        o = b64e(orders.verifying_key().as_bytes()),
        p = b64e(payments.verifying_key().as_bytes()),
    );
    let fc: FileConfig = toml::from_str(&toml).unwrap();
    let (settings, clients) = config::build(&fc).unwrap();
    let state = AppState {
        settings,
        clients,
        keys: Keyring::new(sts_keys.clone()).unwrap(),
        replay: ReplayCache::new(10_000),
    };
    Env { app: router(Arc::new(state)), orders, payments, login, sts_keys }
}

fn env() -> Env {
    env_with_keys(vec![keys::generate()])
}

async fn post(app: &Router, form: &[(&str, &str)]) -> (u16, serde_json::Value) {
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", k, urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let resp = app
        .clone()
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn jwks(app: &Router) -> String {
    let resp = app.clone().oneshot(Request::get("/.well-known/jwks.json").body(Body::empty()).unwrap()).await.unwrap();
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn cc(e: &Env, assertion: &str, aud: &str, scope: Option<&str>) -> (u16, serde_json::Value) {
    let mut f = vec![
        ("grant_type", GT_CLIENT_CREDENTIALS),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion),
        ("audience", aud),
    ];
    if let Some(s) = scope {
        f.push(("scope", s));
    }
    post(&e.app, &f).await
}

fn orders_assertion(e: &Env) -> String {
    make_assertion("orders", TOKEN_EP, 30, &e.orders)
}

#[tokio::test]
async fn client_credentials_happy_path_and_local_verification() {
    let e = env();
    let (st, body) = cc(&e, &orders_assertion(&e), "payments", Some("payments:charge")).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["scope"], "payments:charge");
    assert_eq!(body["expires_in"], 300);
    let tok = body["access_token"].as_str().unwrap();

    let v = Verifier::from_jwks_json(ISS, "payments", &jwks(&e.app).await).unwrap();
    let c = v.authorize(tok, "payments:charge").unwrap();
    assert_eq!((c.sub.as_str(), c.client_id.as_str(), c.aud.as_str()), ("orders", "orders", "payments"));
    assert_eq!(v.authorize(tok, "payments:read").unwrap_err(), VerifyError::Scope("payments:read".into()));

    // Another service must reject it (audience binding).
    let other = Verifier::from_jwks_json(ISS, "ledger", &jwks(&e.app).await).unwrap();
    assert_eq!(other.verify(tok).unwrap_err(), VerifyError::Audience);
}

#[tokio::test]
async fn no_scope_means_all_allowed_scopes() {
    let e = env();
    let (st, body) = cc(&e, &orders_assertion(&e), "payments", None).await;
    assert_eq!(st, 200);
    assert_eq!(body["scope"], "payments:charge payments:read");
}

#[tokio::test]
async fn policy_enforced() {
    let e = env();
    let (st, b) = cc(&e, &orders_assertion(&e), "ledger", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_target"));
    let (st, b) = cc(&e, &orders_assertion(&e), "payments", Some("payments:charge payments:refund")).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_scope"));
}

#[tokio::test]
async fn assertion_replay_rejected() {
    let e = env();
    let a = orders_assertion(&e);
    assert_eq!(cc(&e, &a, "payments", None).await.0, 200);
    let (st, b) = cc(&e, &a, "payments", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (401, "invalid_client"));
}

#[tokio::test]
async fn bad_assertions_rejected() {
    let e = env();
    let attacker = keys::generate();
    let n = now();
    let cases: Vec<(&str, String)> = vec![
        ("signed by wrong key", make_assertion("orders", TOKEN_EP, 30, &attacker)),
        ("wrong audience", make_assertion("orders", "https://evil/token", 30, &e.orders)),
        ("lifetime too long", make_assertion("orders", TOKEN_EP, 3600, &e.orders)),
        ("impersonate other client w/ own key", make_assertion("payments", TOKEN_EP, 30, &e.orders)),
        ("expired", {
            let c = serde_json::json!({"iss":"orders","sub":"orders","aud":TOKEN_EP,"exp":n-120,"jti":random_id()});
            jwt::sign(&c, jwt::TYP_CLIENT_ASSERTION, "k", &e.orders)
        }),
        ("iss != sub", {
            let c = serde_json::json!({"iss":"orders","sub":"payments","aud":TOKEN_EP,"exp":n+30,"jti":random_id()});
            jwt::sign(&c, jwt::TYP_CLIENT_ASSERTION, "k", &e.orders)
        }),
        ("alg none", {
            let h = b64e(br#"{"alg":"none","typ":"client-authentication+jwt"}"#);
            let c = b64e(serde_json::json!({"iss":"orders","sub":"orders","aud":TOKEN_EP,"exp":n+30,"jti":"x"}).to_string().as_bytes());
            format!("{h}.{c}.")
        }),
        ("alg HS256", {
            let h = b64e(br#"{"alg":"HS256","typ":"client-authentication+jwt"}"#);
            let c = b64e(serde_json::json!({"iss":"orders","sub":"orders","aud":TOKEN_EP,"exp":n+30,"jti":"y"}).to_string().as_bytes());
            format!("{h}.{c}.{}", b64e(&[0u8; 32]))
        }),
        ("garbage", "a.b.c".into()),
    ];
    for (name, a) in cases {
        let (st, b) = cc(&e, &a, "payments", None).await;
        assert_eq!((st, b["error"].as_str().unwrap()), (401, "invalid_client"), "case: {name}");
    }
}

#[tokio::test]
async fn access_token_cannot_be_used_as_client_assertion() {
    let e = env();
    let (_, b) = cc(&e, &orders_assertion(&e), "payments", None).await;
    let tok = b["access_token"].as_str().unwrap();
    let (st, b) = cc(&e, tok, "payments", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (401, "invalid_client"));
}

#[tokio::test]
async fn unknown_params_and_grant_types_rejected() {
    let e = env();
    let a = orders_assertion(&e);
    let (st, _) = post(&e.app, &[("grant_type", "password"), ("client_assertion_type", ASSERTION_TYPE), ("client_assertion", &a), ("audience", "payments")]).await;
    assert_eq!(st, 400);
    // Unknown form field → rejected by the extractor (axum returns 422 plain text, so check raw).
    let resp = e.app.clone().oneshot(
        Request::post("/token").header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("grant_type=client_credentials&evil=1")).unwrap()).await.unwrap();
    assert!(resp.status().is_client_error());
}

async fn exchange(e: &Env, actor_key: &SigningKey, actor: &str, subject: &str, aud: &str) -> (u16, serde_json::Value) {
    let a = make_assertion(actor, TOKEN_EP, 30, actor_key);
    post(&e.app, &[
        ("grant_type", GT_TOKEN_EXCHANGE),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", &a),
        ("subject_token", subject),
        ("subject_token_type", TT_ACCESS_TOKEN),
        ("audience", aud),
    ]).await
}

#[tokio::test]
async fn token_exchange_builds_delegation_chain() {
    let e = env();
    // orders -> payments
    let (_, b) = cc(&e, &orders_assertion(&e), "payments", None).await;
    let t1 = b["access_token"].as_str().unwrap().to_string();
    // payments exchanges orders' token to call ledger on orders' behalf
    let (st, b) = exchange(&e, &e.payments, "payments", &t1, "ledger").await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(b["issued_token_type"], TT_ACCESS_TOKEN);
    let t2 = b["access_token"].as_str().unwrap();

    let v = Verifier::from_jwks_json(ISS, "ledger", &jwks(&e.app).await).unwrap();
    let c = v.authorize(t2, "ledger:write").unwrap();
    assert_eq!(c.sub, "orders"); // original caller preserved
    assert_eq!(c.client_id, "payments");
    assert_eq!(c.act, Some(Actor { sub: "payments".into(), act: None }));
}

#[tokio::test]
async fn token_exchange_rules() {
    let e = env();
    let (_, b) = cc(&e, &orders_assertion(&e), "payments", None).await;
    let t1 = b["access_token"].as_str().unwrap().to_string();

    // orders can't exchange a token addressed to payments (it's not the audience).
    let (st, b) = exchange(&e, &e.orders, "orders", &t1, "ledger").await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_grant"));

    // payments may not exchange to an audience outside its exchange policy.
    let (st, b) = exchange(&e, &e.payments, "payments", &t1, "payments").await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_target"));

    // tampered subject token
    let mut parts: Vec<String> = t1.split('.').map(String::from).collect();
    let mut claims: serde_json::Value = serde_json::from_slice(&jwt::b64d(&parts[1]).unwrap()).unwrap();
    claims["sub"] = "admin".into();
    parts[1] = b64e(claims.to_string().as_bytes());
    let forged = parts.join(".");
    let (st, b) = exchange(&e, &e.payments, "payments", &forged, "ledger").await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_grant"));
}

#[tokio::test]
async fn key_rotation_old_tokens_still_verify() {
    let old = keys::generate();
    let e1 = env_with_keys(vec![old.clone()]);
    let (_, b) = cc(&e1, &orders_assertion(&e1), "payments", None).await;
    let old_token = b["access_token"].as_str().unwrap().to_string();

    // rotate: new key first, old key still published
    let mut e2 = env_with_keys(vec![keys::generate(), old.clone()]);
    e2.orders = e1.orders.clone(); // irrelevant for verification
    let v = Verifier::from_jwks_json(ISS, "payments", &jwks(&e2.app).await).unwrap();
    assert!(v.verify(&old_token).is_ok());
    assert_eq!(e2.sts_keys.len(), 2);

    // after old key removed, the token is refused
    let e3 = env_with_keys(vec![e2.sts_keys[0].clone()]);
    let v = Verifier::from_jwks_json(ISS, "payments", &jwks(&e3.app).await).unwrap();
    assert!(matches!(v.verify(&old_token), Err(VerifyError::Jwt(jwt::JwtError::UnknownKey))));
}

#[tokio::test]
async fn verifier_time_checks_and_forged_jwks() {
    let e = env();
    let (_, b) = cc(&e, &orders_assertion(&e), "payments", None).await;
    let tok = b["access_token"].as_str().unwrap();
    let js = jwks(&e.app).await;
    let v = Verifier::from_jwks_json(ISS, "payments", &js).unwrap();
    assert_eq!(v.verify_at(tok, now() + 300 + 31).unwrap_err(), VerifyError::Expired);
    assert_eq!(v.verify_at(tok, now() - 120).unwrap_err(), VerifyError::NotYetValid);

    let wrong_iss = Verifier::from_jwks_json("https://other", "payments", &js).unwrap();
    assert_eq!(wrong_iss.verify(tok).unwrap_err(), VerifyError::Issuer);

    // JWKS whose kid doesn't match its key is refused
    let mut j: serde_json::Value = serde_json::from_str(&js).unwrap();
    j["keys"][0]["x"] = b64e(keys::generate().verifying_key().as_bytes()).into();
    assert!(Verifier::from_jwks_json(ISS, "payments", &j.to_string()).is_err());
}

async fn user_login(e: &Env, client: &str, ckey: &SigningKey, ua: &str, aud: &str, scope: Option<&str>) -> (u16, serde_json::Value) {
    let a = make_assertion(client, TOKEN_EP, 30, ckey);
    let mut f = vec![
        ("grant_type", GT_TOKEN_EXCHANGE),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", a.as_str()),
        ("subject_token", ua),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
        ("audience", aud),
    ];
    if let Some(s) = scope { f.push(("scope", s)); }
    post(&e.app, &f).await
}

#[tokio::test]
async fn user_assertion_yields_user_token() {
    let e = env();
    let ua = make_user_assertion("auth-service", "6f1c9a2e-0000-4000-8000-000000000001", TOKEN_EP, 30, &e.login);
    let (st, b) = user_login(&e, "auth-service", &e.login, &ua, "employee-api", Some("employees:self")).await;
    assert_eq!(st, 200, "{b}");
    let v = Verifier::from_jwks_json(ISS, "employee-api", &jwks(&e.app).await).unwrap();
    let c = v.verify(b["access_token"].as_str().unwrap()).unwrap();
    assert_eq!(c.sub, "user:6f1c9a2e-0000-4000-8000-000000000001");
    assert_eq!(c.client_id, "auth-service");
    assert_eq!(c.scope, "employees:self");

    // replaying the same user assertion fails
    let (st, b) = user_login(&e, "auth-service", &e.login, &ua, "employee-api", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_grant"));
}

#[tokio::test]
async fn user_assertion_rules() {
    let e = env();
    // a client without user_grants cannot vouch for users
    let ua = make_user_assertion("orders", "u1", TOKEN_EP, 30, &e.orders);
    let (st, b) = user_login(&e, "orders", &e.orders, &ua, "employee-api", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_target"));

    // assertion signed with a key that isn't auth-service's
    let ua = make_user_assertion("auth-service", "u1", TOKEN_EP, 30, &e.orders);
    let (st, b) = user_login(&e, "auth-service", &e.login, &ua, "employee-api", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_grant"));

    // scope beyond user_grants
    let ua = make_user_assertion("auth-service", "u1", TOKEN_EP, 30, &e.login);
    let (st, b) = user_login(&e, "auth-service", &e.login, &ua, "employee-api", Some("employees:write")).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_scope"));

    // user id trying to break out of the user: namespace
    let ua = make_user_assertion("auth-service", "x:payments", TOKEN_EP, 30, &e.login);
    let (st, b) = user_login(&e, "auth-service", &e.login, &ua, "employee-api", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_grant"));

    // audience outside user_grants
    let ua = make_user_assertion("auth-service", "u1", TOKEN_EP, 30, &e.login);
    let (st, b) = user_login(&e, "auth-service", &e.login, &ua, "payments", None).await;
    assert_eq!((st, b["error"].as_str().unwrap()), (400, "invalid_target"));
}

#[test]
fn reserved_user_prefix_for_client_ids() {
    let k = b64e(keys::generate().verifying_key().as_bytes());
    let fc: FileConfig = toml::from_str(&format!(
        "issuer='{ISS}'\nlisten='127.0.0.1:0'\nsigning_keys=[]\n[[clients]]\nid='user:admin'\npublic_keys=['{k}']\n"
    )).unwrap();
    assert!(config::build(&fc).is_err());
}
