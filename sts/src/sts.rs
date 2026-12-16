//! STS HTTP layer: /token (client_credentials + token-exchange), JWKS, metadata.

use crate::{
    claims::{now, random_id, AccessClaims, Actor, AssertionClaims},
    config::{Client, Settings},
    jwt::{self, JwtError},
    keys::Keyring,
    replay::{ReplayCache, Seen},
};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing::{info, warn, Instrument};

pub const GT_CLIENT_CREDENTIALS: &str = "client_credentials";
pub const GT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub const TT_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const TT_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

pub struct AppState {
    pub settings: Settings,
    pub clients: HashMap<String, Client>,
    pub keys: Keyring,
    pub replay: ReplayCache,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/token", post(token))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/healthz", get(|| async { "ok" }))
        .layer(RequestBodyLimitLayer::new(16 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(5)))
        .layer(middleware::from_fn(peer_span))
        .with_state(state)
}

/// Runs the request inside a span carrying the caller's address, so every log line it
/// produces ("token issued", "token request rejected", alerts) says where it came from;
/// the JSON log format prints the current span. Serve with
/// `into_make_service_with_connect_info::<SocketAddr>()` or the peer shows as "-".
async fn peer_span(req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(|| "-".to_string(), |c| c.0.ip().to_string());
    next.run(req).instrument(tracing::info_span!("request", peer = %peer)).await
}

// ---------- errors (RFC 6749 §5.2) ----------

#[derive(Debug)]
pub struct OAuthError {
    status: StatusCode,
    code: &'static str,
    /// Internal detail: logged, never returned (don't help attackers probe).
    detail: String,
}

fn err(code: &'static str, detail: impl Into<String>) -> OAuthError {
    let status = if code == "invalid_client" { StatusCode::UNAUTHORIZED } else { StatusCode::BAD_REQUEST };
    OAuthError { status, code, detail: detail.into() }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        warn!(error = self.code, detail = %self.detail, "token request rejected");
        let mut r = (self.status, Json(serde_json::json!({ "error": self.code }))).into_response();
        no_store(r.headers_mut());
        r
    }
}

fn no_store(h: &mut HeaderMap) {
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

// ---------- /token ----------

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    grant_type: String,
    client_id: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    audience: Option<String>,
    scope: Option<String>,
    subject_token: Option<String>,
    subject_token_type: Option<String>,
    requested_token_type: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_token_type: Option<&'static str>,
}

async fn token(State(st): State<Arc<AppState>>, Form(req): Form<TokenRequest>) -> Result<Response, OAuthError> {
    let now = now();
    let client = authenticate_client(&st, &req, now)?;

    let audience = req.audience.as_deref().ok_or_else(|| err("invalid_request", "audience missing"))?;
    if !matches!(req.requested_token_type.as_deref(), None | Some(TT_ACCESS_TOKEN) | Some(TT_JWT)) {
        return Err(err("invalid_request", "unsupported requested_token_type"));
    }

    let (claims, exchanged) = match req.grant_type.as_str() {
        GT_CLIENT_CREDENTIALS => {
            let allowed = client.grants.get(audience).ok_or_else(|| {
                err("invalid_target", format!("{} not allowed audience {audience}", client.id))
            })?;
            let scope = pick_scopes(req.scope.as_deref(), allowed)?;
            (mint(&st, client.id.clone(), client, audience, scope, None, now + st.settings.token_ttl, now), false)
        }
        GT_TOKEN_EXCHANGE => {
            match req.subject_token_type.as_deref() {
                Some(TT_ACCESS_TOKEN) | Some(TT_JWT) => {}
                _ => return Err(err("invalid_request", "bad subject_token_type")),
            }
            let subject_token = req.subject_token.as_deref().ok_or_else(|| err("invalid_request", "subject_token missing"))?;

            // --- user login path: a trusted login service vouches for a user ---
            if req.subject_token_type.as_deref() == Some(TT_JWT)
                && let Ok(p) = jwt::parse(subject_token, jwt::TYP_USER_ASSERTION)
            {
                let allowed = client.user_grants.get(audience).ok_or_else(|| {
                    err("invalid_target", format!("{} may not assert users for {audience}", client.id))
                })?;
                let ua: AssertionClaims =
                    p.verify_any(&client.keys).map_err(|e| err("invalid_grant", format!("user assertion: {e}")))?;
                check_assertion(&st, client, &ua, now, "u").map_err(|e| err("invalid_grant", format!("user assertion: {}", e.detail)))?;
                if ua.sub.is_empty() || ua.sub.len() > 64 || !ua.sub.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return Err(err("invalid_grant", "bad user id"));
                }
                let scope = pick_scopes(req.scope.as_deref(), allowed)?;
                let sub = format!("user:{}", ua.sub);
                let claims = mint(&st, sub, client, audience, scope, None, now + st.settings.token_ttl, now);
                return Ok(issue(&st, client, claims, true, now));
            }

            let subj = verify_own_token(&st, subject_token, now)
                .map_err(|e| err("invalid_grant", format!("subject_token: {e}")))?;
            // Caller may only exchange tokens that were addressed TO it.
            if subj.aud != client.id {
                return Err(err("invalid_grant", format!("subject_token aud {} != caller {}", subj.aud, client.id)));
            }
            let allowed = client.exchange.get(audience).ok_or_else(|| {
                err("invalid_target", format!("{} may not exchange to {audience}", client.id))
            })?;
            let scope = pick_scopes(req.scope.as_deref(), allowed)?;
            let prior = subj.act.clone().or_else(|| {
                // subject token had no actor: if it was a self-token, the subject acted itself
                (subj.sub != subj.client_id).then(|| Actor { sub: subj.client_id.clone(), act: None })
            });
            let act = Actor { sub: client.id.clone(), act: prior.map(Box::new) };
            if act.depth() > st.settings.max_delegation_depth {
                return Err(err("invalid_grant", "delegation chain too deep"));
            }
            // Never outlive the token we were given.
            let exp = (now + st.settings.token_ttl).min(subj.exp);
            (mint(&st, subj.sub, client, audience, scope, Some(act), exp, now), true)
        }
        other => return Err(err("unsupported_grant_type", other.to_string())),
    };
    Ok(issue(&st, client, claims, exchanged, now))
}

fn issue(st: &AppState, client: &Client, claims: AccessClaims, exchanged: bool, now: u64) -> Response {
    let (key, kid) = st.keys.signer();
    let access_token = jwt::sign(&claims, jwt::TYP_ACCESS_TOKEN, kid, key);
    info!(
        client = %client.id, sub = %claims.sub, aud = %claims.aud, scope = %claims.scope,
        jti = %claims.jti, exchanged, exp = claims.exp, "token issued"
    );
    let mut resp = Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: claims.exp.saturating_sub(now),
        scope: claims.scope,
        issued_token_type: exchanged.then_some(TT_ACCESS_TOKEN),
    })
    .into_response();
    no_store(resp.headers_mut());
    resp
}

#[allow(clippy::too_many_arguments)]
fn mint(st: &AppState, sub: String, client: &Client, aud: &str, scope: String, act: Option<Actor>, exp: u64, now: u64) -> AccessClaims {
    AccessClaims {
        iss: st.settings.issuer.clone(),
        sub,
        aud: aud.to_string(),
        exp,
        iat: now,
        nbf: now,
        jti: random_id(),
        client_id: client.id.clone(),
        scope,
        act,
    }
}

/// Requested scopes must be a subset of what policy allows. We REJECT instead of silently
/// down-scoping so misconfigurations surface immediately. No `scope` = all allowed scopes.
fn pick_scopes(requested: Option<&str>, allowed: &BTreeSet<String>) -> Result<String, OAuthError> {
    let set: BTreeSet<&str> = match requested {
        None => allowed.iter().map(String::as_str).collect(),
        Some(s) => s.split(' ').filter(|x| !x.is_empty()).collect(),
    };
    if let Some(bad) = set.iter().find(|s| !allowed.contains(**s)) {
        return Err(err("invalid_scope", format!("scope {bad} not allowed")));
    }
    if set.is_empty() {
        return Err(err("invalid_scope", "empty scope"));
    }
    Ok(set.into_iter().collect::<Vec<_>>().join(" "))
}

fn authenticate_client<'a>(st: &'a AppState, req: &TokenRequest, now: u64) -> Result<&'a Client, OAuthError> {
    if req.client_assertion_type.as_deref() != Some(ASSERTION_TYPE) {
        return Err(err("invalid_client", "missing/unsupported client_assertion_type"));
    }
    let assertion = req.client_assertion.as_deref().ok_or_else(|| err("invalid_client", "no client_assertion"))?;
    let parsed = jwt::parse(assertion, jwt::TYP_CLIENT_ASSERTION).map_err(|e| err("invalid_client", e.to_string()))?;
    let untrusted: AssertionClaims = parsed.insecure_claims().map_err(|e| err("invalid_client", e.to_string()))?;
    let client = st.clients.get(&untrusted.iss).ok_or_else(|| err("invalid_client", "unknown client"))?;

    // From here on, claims are authentic.
    let c: AssertionClaims = parsed.verify_any(&client.keys).map_err(|e| err("invalid_client", e.to_string()))?;
    if c.iss != c.sub {
        return Err(err("invalid_client", "iss/sub mismatch"));
    }
    if req.client_id.as_deref().is_some_and(|id| id != client.id) {
        return Err(err("invalid_client", "client_id mismatch"));
    }
    check_assertion(st, client, &c, now, "c")?;
    Ok(client)
}

/// Checks shared by client assertions and user assertions (signature already verified).
/// `ns` separates the replay namespaces of the two assertion kinds.
fn check_assertion(st: &AppState, client: &Client, c: &AssertionClaims, now: u64, ns: &str) -> Result<(), OAuthError> {
    let s = &st.settings;
    if c.iss != client.id {
        return Err(err("invalid_client", "iss mismatch"));
    }
    if !(c.aud.contains(&s.token_endpoint) || c.aud.contains(&s.issuer)) {
        return Err(err("invalid_client", "assertion aud mismatch"));
    }
    if c.exp + s.skew < now {
        return Err(err("invalid_client", "assertion expired"));
    }
    if c.exp > now + s.max_assertion_ttl + s.skew {
        return Err(err("invalid_client", "assertion lifetime too long"));
    }
    if c.iat.is_some_and(|iat| iat > now + s.skew) {
        return Err(err("invalid_client", "assertion iat in future"));
    }
    if c.jti.is_empty() || c.jti.len() > 128 {
        return Err(err("invalid_client", "bad jti"));
    }
    match st.replay.check(&format!("{ns}:{}", client.id), &c.jti, c.exp + s.skew, now) {
        Seen::New => {}
        Seen::Replayed => {
            // signature was valid, so this is a copy of a real assertion: likely stolen
            warn!(
                target: "security_alert", kind = "assertion_replay", severity = "high",
                client = %client.id, assertion = ns, jti = %c.jti, "SECURITY ALERT"
            );
            return Err(err("invalid_client", "assertion replayed"));
        }
        Seen::Full => return Err(err("invalid_client", "replay cache full")),
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum OwnTokenError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error("wrong issuer")]
    Issuer,
    #[error("expired")]
    Expired,
    #[error("not yet valid")]
    NotYetValid,
}

fn verify_own_token(st: &AppState, token: &str, now: u64) -> Result<AccessClaims, OwnTokenError> {
    let p = jwt::parse(token, jwt::TYP_ACCESS_TOKEN)?;
    let kid = p.header.kid.clone().ok_or(JwtError::UnknownKey)?;
    let key = st.keys.verifying_key(&kid).ok_or(JwtError::UnknownKey)?;
    let c: AccessClaims = p.verify(key)?;
    if c.iss != st.settings.issuer {
        return Err(OwnTokenError::Issuer);
    }
    if c.exp <= now {
        return Err(OwnTokenError::Expired); // no skew: we are the issuer, same clock
    }
    if c.nbf > now + st.settings.skew {
        return Err(OwnTokenError::NotYetValid);
    }
    Ok(c)
}

// ---------- discovery ----------

async fn jwks(State(st): State<Arc<AppState>>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/jwk-set+json"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        st.keys.jwks_json().to_string(),
    )
        .into_response()
}

async fn metadata(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let s = &st.settings;
    Json(serde_json::json!({
        "issuer": s.issuer,
        "token_endpoint": s.token_endpoint,
        "jwks_uri": format!("{}/.well-known/jwks.json", s.issuer),
        "grant_types_supported": [GT_CLIENT_CREDENTIALS, GT_TOKEN_EXCHANGE],
        "token_endpoint_auth_methods_supported": ["private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
    }))
}
