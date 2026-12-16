use serde::{Deserialize, Serialize};

/// Delegation chain (RFC 8693 §4.1). Outermost `act` = current actor; nested = prior actors.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<Actor>>,
}

impl Actor {
    pub fn depth(&self) -> usize {
        1 + self.act.as_ref().map_or(0, |a| a.depth())
    }
}

/// Access token claims (RFC 9068 profile). `aud` is ALWAYS a single audience:
/// one token = one target service, so a leaked token can't be replayed elsewhere.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub nbf: u64,
    pub jti: String,
    pub client_id: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<Actor>,
}

impl AccessClaims {
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope.split(' ').filter(|s| !s.is_empty())
    }
    pub fn has_scope(&self, s: &str) -> bool {
        self.scopes().any(|x| x == s)
    }
}

#[derive(Deserialize, Debug)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn contains(&self, v: &str) -> bool {
        match self {
            OneOrMany::One(s) => s == v,
            OneOrMany::Many(xs) => xs.iter().any(|s| s == v),
        }
    }
}

/// private_key_jwt client assertion (RFC 7523 / RFC 7521).
#[derive(Deserialize, Debug)]
pub struct AssertionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: OneOrMany,
    pub exp: u64,
    #[serde(default)]
    pub iat: Option<u64>,
    pub jti: String,
}

/// Build a client assertion (used by clients / `stsctl` / tests).
pub fn make_assertion(
    client_id: &str,
    token_endpoint: &str,
    ttl: u64,
    key: &ed25519_dalek::SigningKey,
) -> String {
    let n = now();
    let claims = serde_json::json!({
        "iss": client_id, "sub": client_id, "aud": token_endpoint,
        "iat": n, "exp": n + ttl, "jti": random_id(),
    });
    let kid = crate::keys::kid_for(&key.verifying_key());
    crate::jwt::sign(&claims, crate::jwt::TYP_CLIENT_ASSERTION, &kid, key)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

pub fn random_id() -> String {
    use rand_core::RngCore;
    let mut b = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut b);
    crate::jwt::b64e(&b)
}

/// User assertion: a login service (registered STS client with `user_grants`) states
/// that `user_id` has just authenticated. Exchanged at the STS for an access token.
pub fn make_user_assertion(
    client_id: &str,
    user_id: &str,
    token_endpoint: &str,
    ttl: u64,
    key: &ed25519_dalek::SigningKey,
) -> String {
    let n = now();
    let claims = serde_json::json!({
        "iss": client_id, "sub": user_id, "aud": token_endpoint,
        "iat": n, "exp": n + ttl, "jti": random_id(),
    });
    let kid = crate::keys::kid_for(&key.verifying_key());
    crate::jwt::sign(&claims, crate::jwt::TYP_USER_ASSERTION, &kid, key)
}
