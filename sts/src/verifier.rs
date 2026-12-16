//! Library for RESOURCE SERVICES to validate STS tokens locally (no network call per
//! request; ~50µs per verify). Feed it the STS JWKS and refresh it periodically
//! (e.g. every 5 min, and immediately on an unknown `kid`, rate-limited).

use crate::{
    claims::{now, AccessClaims},
    jwt::{self, b64d, JwtError},
};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error("wrong issuer")]
    Issuer,
    #[error("wrong audience")]
    Audience,
    #[error("expired")]
    Expired,
    #[error("not yet valid")]
    NotYetValid,
    #[error("missing scope {0}")]
    Scope(String),
    #[error("bad jwks")]
    BadJwks,
}

pub struct Verifier {
    issuer: String,
    audience: String,
    keys: HashMap<String, VerifyingKey>,
    skew: u64,
}

#[derive(Deserialize)]
struct JwksIn {
    keys: Vec<JwkIn>,
}
#[derive(Deserialize)]
struct JwkIn {
    kty: String,
    crv: Option<String>,
    x: Option<String>,
    kid: Option<String>,
}

impl Verifier {
    /// `audience` = this service's own id (must equal the token's `aud`).
    pub fn from_jwks_json(issuer: &str, audience: &str, jwks: &str) -> Result<Self, VerifyError> {
        let parsed: JwksIn = serde_json::from_str(jwks).map_err(|_| VerifyError::BadJwks)?;
        let mut keys = HashMap::new();
        for k in parsed.keys {
            if k.kty != "OKP" || k.crv.as_deref() != Some("Ed25519") {
                continue;
            }
            let (Some(x), Some(kid)) = (k.x, k.kid) else { continue };
            let bytes: [u8; 32] = b64d(&x).and_then(|v| v.try_into().ok()).ok_or(VerifyError::BadJwks)?;
            let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| VerifyError::BadJwks)?;
            // kid must be the thumbprint of x — a tampered JWKS can't alias keys.
            if crate::keys::kid_for(&vk) != kid {
                return Err(VerifyError::BadJwks);
            }
            keys.insert(kid, vk);
        }
        if keys.is_empty() {
            return Err(VerifyError::BadJwks);
        }
        Ok(Self { issuer: issuer.trim_end_matches('/').into(), audience: audience.into(), keys, skew: 30 })
    }

    pub fn with_skew(mut self, secs: u64) -> Self {
        self.skew = secs;
        self
    }

    pub fn verify(&self, token: &str) -> Result<AccessClaims, VerifyError> {
        self.verify_at(token, now())
    }

    pub fn verify_at(&self, token: &str, now: u64) -> Result<AccessClaims, VerifyError> {
        let p = jwt::parse(token, jwt::TYP_ACCESS_TOKEN)?;
        let kid = p.header.kid.as_deref().ok_or(JwtError::UnknownKey)?;
        let key = self.keys.get(kid).ok_or(JwtError::UnknownKey)?;
        let c: AccessClaims = p.verify(key)?;
        if c.iss != self.issuer {
            return Err(VerifyError::Issuer);
        }
        if c.aud != self.audience {
            return Err(VerifyError::Audience);
        }
        if c.exp + self.skew <= now {
            return Err(VerifyError::Expired);
        }
        if c.nbf > now + self.skew {
            return Err(VerifyError::NotYetValid);
        }
        Ok(c)
    }

    /// Convenience: verify + require a scope.
    pub fn authorize(&self, token: &str, scope: &str) -> Result<AccessClaims, VerifyError> {
        let c = self.verify(token)?;
        if !c.has_scope(scope) {
            return Err(VerifyError::Scope(scope.into()));
        }
        Ok(c)
    }
}

/// Extract the token from an `Authorization: Bearer <token>` header value.
pub fn bearer(header_value: &str) -> Option<&str> {
    let (scheme, tok) = header_value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(tok.trim()).filter(|t| !t.is_empty())
}
