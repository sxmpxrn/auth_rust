//! Talks to the STS: exchanges "this user just logged in" for an access token, and keeps
//! a fresh JWKS-backed verifier for tokens presented to our own API.

use ed25519_dalek::SigningKey;
use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use sts::{
    claims::{make_assertion, make_user_assertion},
    sts::{ASSERTION_TYPE, GT_TOKEN_EXCHANGE, TT_JWT},
    verifier::Verifier,
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub struct StsClient {
    http: reqwest::Client,
    /// where to connect, e.g. https://sts.internal  (may differ from issuer in tests)
    base_url: String,
    /// logical issuer (`iss` of tokens); assertion audience = issuer + "/token"
    issuer: String,
    client_id: String,
    key: SigningKey,
    /// audience of tokens issued at login, and the audience our own API accepts
    audience: String,
    verifier: RwLock<(Arc<Verifier>, Instant)>,
    last_forced_refresh: RwLock<Instant>,
}

#[derive(serde::Deserialize)]
pub struct IssuedToken {
    pub access_token: String,
    pub expires_in: u64,
    pub scope: String,
}

impl StsClient {
    pub async fn new(
        http: reqwest::Client,
        base_url: &str,
        issuer: &str,
        client_id: &str,
        key: SigningKey,
        audience: &str,
    ) -> Result<Arc<Self>, Error> {
        let base_url = base_url.trim_end_matches('/').to_string();
        let issuer = issuer.trim_end_matches('/').to_string();
        let v = fetch_verifier(&http, &base_url, &issuer, audience).await?;
        Ok(Arc::new(Self {
            http,
            base_url,
            issuer,
            client_id: client_id.into(),
            key,
            audience: audience.into(),
            verifier: RwLock::new((Arc::new(v), Instant::now())),
            last_forced_refresh: RwLock::new(Instant::now() - Duration::from_secs(3600)),
        }))
    }

    pub async fn token_for_user(&self, user_id: &str, scope: &str) -> Result<IssuedToken, Error> {
        let ep = format!("{}/token", self.issuer);
        let ca = make_assertion(&self.client_id, &ep, 30, &self.key);
        let ua = make_user_assertion(&self.client_id, user_id, &ep, 30, &self.key);
        let resp = self
            .http
            .post(format!("{}/token", self.base_url))
            .form(&[
                ("grant_type", GT_TOKEN_EXCHANGE),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", &ca),
                ("subject_token", &ua),
                ("subject_token_type", TT_JWT),
                ("audience", &self.audience),
                ("scope", scope),
            ])
            .timeout(Duration::from_secs(5))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(format!("STS returned {}: {}", resp.status(), resp.text().await.unwrap_or_default()).into());
        }
        Ok(resp.json().await?)
    }

    pub fn verifier(&self) -> Arc<Verifier> {
        self.verifier.read().expect("lock").0.clone()
    }

    /// Periodic refresh (every 5 min) — call from a background task.
    pub async fn refresh_jwks(&self) -> Result<(), Error> {
        let v = fetch_verifier(&self.http, &self.base_url, &self.issuer, &self.audience).await?;
        *self.verifier.write().expect("lock") = (Arc::new(v), Instant::now());
        Ok(())
    }

    /// On an unknown `kid` (STS rotated keys), refresh at most once per 30 s so garbage
    /// tokens can't turn us into a JWKS-fetching DoS amplifier against the STS.
    pub async fn refresh_on_unknown_kid(&self) {
        {
            let mut last = self.last_forced_refresh.write().expect("lock");
            if last.elapsed() < Duration::from_secs(30) {
                return;
            }
            *last = Instant::now();
        }
        let _ = self.refresh_jwks().await;
    }
}

async fn fetch_verifier(http: &reqwest::Client, base: &str, issuer: &str, aud: &str) -> Result<Verifier, Error> {
    let jwks = http
        .get(format!("{base}/.well-known/jwks.json"))
        .timeout(Duration::from_secs(5))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    Ok(Verifier::from_jwks_json(issuer, aud, &jwks).map_err(|e| e.to_string())?)
}
