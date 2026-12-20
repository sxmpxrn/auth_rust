//! Configuration + client registry / policy.

use crate::{jwt::b64d, keys::anyhow_lite::Result};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};

/// Upper bound for `token_ttl_secs`: one working day (8 h). Access tokens cannot be
/// revoked, so a disabled user keeps access until their token expires.
pub const MAX_TOKEN_TTL_SECS: u64 = 8 * 3600;

fn default_token_ttl() -> u64 { 300 }
fn default_assertion_ttl() -> u64 { 60 }
fn default_skew() -> u64 { 30 }
fn default_max_chain() -> usize { 4 }

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// `iss` of every token we mint, e.g. "https://sts.internal".
    pub issuer: String,
    pub listen: String,
    /// PKCS#8 PEM files. FIRST = active signer, the rest = still published for verification.
    pub signing_keys: Vec<String>,
    #[serde(default = "default_token_ttl")]
    pub token_ttl_secs: u64,
    #[serde(default = "default_assertion_ttl")]
    pub max_assertion_ttl_secs: u64,
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u64,
    #[serde(default = "default_max_chain")]
    pub max_delegation_depth: usize,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    #[serde(default)]
    pub clients: Vec<ClientFile>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ClientFile {
    pub id: String,
    /// Raw Ed25519 public keys, base64url. Several allowed for zero-downtime rotation.
    pub public_keys: Vec<String>,
    /// audience -> scopes this client may request for ITSELF (client_credentials).
    #[serde(default)]
    pub grants: HashMap<String, Vec<String>>,
    /// audience -> scopes this client may request ON BEHALF of a caller (token exchange).
    #[serde(default)]
    pub exchange: HashMap<String, Vec<String>>,
    /// Only for a login service: audience -> max scopes it may request FOR A USER it
    /// authenticated (token exchange with a user assertion). Tokens get `sub = "user:<id>"`.
    #[serde(default)]
    pub user_grants: HashMap<String, Vec<String>>,
}

pub struct Client {
    pub id: String,
    pub keys: Vec<VerifyingKey>,
    pub grants: HashMap<String, BTreeSet<String>>,
    pub exchange: HashMap<String, BTreeSet<String>>,
    pub user_grants: HashMap<String, BTreeSet<String>>,
}

pub struct Settings {
    pub issuer: String,
    pub token_endpoint: String,
    pub token_ttl: u64,
    pub max_assertion_ttl: u64,
    pub skew: u64,
    pub max_delegation_depth: usize,
}

pub fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
}

pub fn build(fc: &FileConfig) -> Result<(Settings, HashMap<String, Client>)> {
    if !fc.issuer.starts_with("https://") {
        return Err("issuer must be an https:// URL".into());
    }
    if fc.token_ttl_secs == 0 || fc.token_ttl_secs > MAX_TOKEN_TTL_SECS {
        return Err(format!("token_ttl_secs must be 1..={MAX_TOKEN_TTL_SECS}").into());
    }
    if fc.max_assertion_ttl_secs == 0 || fc.max_assertion_ttl_secs > 300 {
        return Err("max_assertion_ttl_secs must be 1..=300".into());
    }
    let issuer = fc.issuer.trim_end_matches('/').to_string();
    let settings = Settings {
        token_endpoint: format!("{issuer}/token"),
        issuer,
        token_ttl: fc.token_ttl_secs,
        max_assertion_ttl: fc.max_assertion_ttl_secs,
        skew: fc.clock_skew_secs,
        max_delegation_depth: fc.max_delegation_depth,
    };

    let mut clients = HashMap::new();
    for c in &fc.clients {
        if !valid_ident(&c.id) {
            return Err(format!("invalid client id {:?}", c.id).into());
        }
        if c.id.starts_with("user:") {
            // "user:" namespace is reserved for user subjects; a client named like that
            // could otherwise mint tokens indistinguishable from a user's.
            return Err(format!("client id {:?} uses reserved prefix user:", c.id).into());
        }
        if c.public_keys.is_empty() {
            return Err(format!("client {} has no public_keys", c.id).into());
        }
        let mut keys = vec![];
        for k in &c.public_keys {
            let bytes: [u8; 32] = b64d(k)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| format!("client {}: public key must be 32 bytes base64url", c.id))?;
            let vk = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| format!("client {}: invalid Ed25519 key", c.id))?;
            if vk.is_weak() {
                return Err(format!("client {}: weak (small-order) key rejected", c.id).into());
            }
            keys.push(vk);
        }
        let conv = |m: &HashMap<String, Vec<String>>| -> Result<HashMap<String, BTreeSet<String>>> {
            let mut out = HashMap::new();
            for (aud, scopes) in m {
                if !valid_ident(aud) {
                    return Err(format!("client {}: invalid audience {aud:?}", c.id).into());
                }
                for s in scopes {
                    if !valid_ident(s) {
                        return Err(format!("client {}: invalid scope {s:?}", c.id).into());
                    }
                }
                out.insert(aud.clone(), scopes.iter().cloned().collect());
            }
            Ok(out)
        };
        let client = Client {
            id: c.id.clone(),
            keys,
            grants: conv(&c.grants)?,
            exchange: conv(&c.exchange)?,
            user_grants: conv(&c.user_grants)?,
        };
        if clients.insert(c.id.clone(), client).is_some() {
            return Err(format!("duplicate client id {}", c.id).into());
        }
    }
    Ok((settings, clients))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_ttl(ttl: u64) -> FileConfig {
        toml::from_str(&format!(
            "issuer = \"https://sts.test\"\nlisten = \"127.0.0.1:0\"\nsigning_keys = []\ntoken_ttl_secs = {ttl}\n"
        ))
        .unwrap()
    }

    #[test]
    fn token_ttl_bounds() {
        assert!(build(&with_ttl(300)).is_ok());
        assert!(build(&with_ttl(MAX_TOKEN_TTL_SECS)).is_ok());
        assert!(build(&with_ttl(MAX_TOKEN_TTL_SECS + 1)).is_err());
        assert!(build(&with_ttl(0)).is_err());
    }
}
