//! Minimal, strict JWS/JWT (compact) for Ed25519 only.
//!
//! Deliberately NOT a general JWT library:
//! - only `alg = "EdDSA"` (Ed25519) is accepted — no `none`, no HMAC/RSA, so no
//!   algorithm-confusion attacks are possible;
//! - signatures are checked with `verify_strict` (rejects malleable / small-order keys);
//! - the header must contain exactly the expected `typ`, so an access token can never be
//!   replayed as a client assertion and vice versa;
//! - total size is capped before any parsing.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const ALG: &str = "EdDSA";
pub const TYP_ACCESS_TOKEN: &str = "at+jwt"; // RFC 9068
pub const TYP_CLIENT_ASSERTION: &str = "client-authentication+jwt";
/// Signed by a trusted login service: "this user just authenticated with me".
pub const TYP_USER_ASSERTION: &str = "user-assertion+jwt";
pub const MAX_TOKEN_LEN: usize = 8 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwtError {
    #[error("token too large")]
    TooLarge,
    #[error("malformed token")]
    Malformed,
    #[error("unsupported alg")]
    BadAlg,
    #[error("unexpected typ")]
    BadTyp,
    #[error("unknown key")]
    UnknownKey,
    #[error("bad signature")]
    BadSignature,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Header {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

pub fn sign<C: Serialize>(claims: &C, typ: &str, kid: &str, key: &SigningKey) -> String {
    let header = Header { alg: ALG.into(), typ: Some(typ.into()), kid: Some(kid.into()) };
    let h = B64.encode(serde_json::to_vec(&header).expect("header serializes"));
    let c = B64.encode(serde_json::to_vec(claims).expect("claims serialize"));
    let signing_input = format!("{h}.{c}");
    let sig = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", B64.encode(sig.to_bytes()))
}

/// Parsed but not yet verified token. Lets the caller pick the key based on
/// the header `kid` or on an (untrusted) claim such as `iss`.
pub struct Unverified<'a> {
    pub header: Header,
    signing_input: &'a str,
    payload: Vec<u8>,
    sig: Signature,
}

pub fn parse<'a>(token: &'a str, expected_typ: &str) -> Result<Unverified<'a>, JwtError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(JwtError::TooLarge);
    }
    let mut it = token.split('.');
    let (h, p, s) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err(JwtError::Malformed),
    };
    let header: Header =
        serde_json::from_slice(&B64.decode(h).map_err(|_| JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
    if header.alg != ALG {
        return Err(JwtError::BadAlg);
    }
    match header.typ.as_deref() {
        Some(t) if t.eq_ignore_ascii_case(expected_typ) => {}
        _ => return Err(JwtError::BadTyp),
    }
    let payload = B64.decode(p).map_err(|_| JwtError::Malformed)?;
    let sig_bytes: [u8; 64] = B64
        .decode(s)
        .map_err(|_| JwtError::Malformed)?
        .try_into()
        .map_err(|_| JwtError::Malformed)?;
    let signing_input = &token[..h.len() + 1 + p.len()];
    Ok(Unverified { header, signing_input, payload, sig: Signature::from_bytes(&sig_bytes) })
}

impl Unverified<'_> {
    /// Read claims WITHOUT trusting them (only to select a key, e.g. by `iss`).
    pub fn insecure_claims<C: DeserializeOwned>(&self) -> Result<C, JwtError> {
        serde_json::from_slice(&self.payload).map_err(|_| JwtError::Malformed)
    }

    pub fn verify<C: DeserializeOwned>(self, key: &VerifyingKey) -> Result<C, JwtError> {
        key.verify_strict(self.signing_input.as_bytes(), &self.sig)
            .map_err(|_| JwtError::BadSignature)?;
        serde_json::from_slice(&self.payload).map_err(|_| JwtError::Malformed)
    }

    /// Try each candidate key (used for client key rotation, usually 1–2 keys).
    pub fn verify_any<C: DeserializeOwned>(self, keys: &[VerifyingKey]) -> Result<C, JwtError> {
        let ok = keys
            .iter()
            .any(|k| k.verify_strict(self.signing_input.as_bytes(), &self.sig).is_ok());
        if !ok {
            return Err(JwtError::BadSignature);
        }
        serde_json::from_slice(&self.payload).map_err(|_| JwtError::Malformed)
    }
}

pub fn b64e(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
pub fn b64d(s: &str) -> Option<Vec<u8>> {
    B64.decode(s).ok()
}
