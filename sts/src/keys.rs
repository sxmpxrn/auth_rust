//! Signing keyring with rotation + JWKS publication.
//!
//! Rotation model: the first key in `signing_keys` signs; every listed key is published
//! in the JWKS so tokens signed by a retired key keep verifying until they expire.
//! Rotate = generate new key, put it FIRST, keep the old one listed for >= token TTL
//! (+ verifier JWKS cache time), then remove it.

use crate::jwt::b64e;
use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    SigningKey, VerifyingKey,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::Path};

/// RFC 7638 JWK thumbprint for an OKP/Ed25519 key — stable, content-derived `kid`.
pub fn kid_for(vk: &VerifyingKey) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, b64e(vk.as_bytes()));
    b64e(&Sha256::digest(canonical.as_bytes()))
}

#[derive(Serialize, Clone)]
pub struct Jwk {
    pub kty: &'static str,
    pub crv: &'static str,
    pub x: String,
    pub kid: String,
    #[serde(rename = "use")]
    pub use_: &'static str,
    pub alg: &'static str,
}

#[derive(Serialize, Clone)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

pub struct Keyring {
    active: SigningKey,
    active_kid: String,
    verify: HashMap<String, VerifyingKey>,
    jwks_json: String,
}

impl Keyring {
    pub fn new(keys: Vec<SigningKey>) -> anyhow_lite::Result<Self> {
        let active = keys.first().cloned().ok_or("at least one signing key is required")?;
        let active_kid = kid_for(&active.verifying_key());
        let mut verify = HashMap::new();
        let mut jwks = Jwks { keys: vec![] };
        for k in &keys {
            let vk = k.verifying_key();
            let kid = kid_for(&vk);
            jwks.keys.push(Jwk {
                kty: "OKP",
                crv: "Ed25519",
                x: b64e(vk.as_bytes()),
                kid: kid.clone(),
                use_: "sig",
                alg: "EdDSA",
            });
            verify.insert(kid, vk);
        }
        let jwks_json = serde_json::to_string(&jwks)?;
        Ok(Self { active, active_kid, verify, jwks_json })
    }

    pub fn load_pem_files<P: AsRef<Path>>(paths: &[P]) -> anyhow_lite::Result<Self> {
        let mut keys = vec![];
        for p in paths {
            let pem = std::fs::read_to_string(p.as_ref())
                .map_err(|e| format!("reading {}: {e}", p.as_ref().display()))?;
            keys.push(
                SigningKey::from_pkcs8_pem(&pem)
                    .map_err(|e| format!("parsing {}: {e}", p.as_ref().display()))?,
            );
        }
        Self::new(keys)
    }

    pub fn signer(&self) -> (&SigningKey, &str) {
        (&self.active, &self.active_kid)
    }
    pub fn verifying_key(&self, kid: &str) -> Option<&VerifyingKey> {
        self.verify.get(kid)
    }
    pub fn jwks_json(&self) -> &str {
        &self.jwks_json
    }
}

pub fn generate() -> SigningKey {
    SigningKey::generate(&mut rand_core::OsRng)
}

pub fn to_pem(k: &SigningKey) -> String {
    k.to_pkcs8_pem(Default::default()).expect("pkcs8 encode").to_string()
}

/// Tiny local error alias so we don't pull in `anyhow`.
pub mod anyhow_lite {
    pub type Error = Box<dyn std::error::Error + Send + Sync>;
    pub type Result<T> = std::result::Result<T, Error>;
}
