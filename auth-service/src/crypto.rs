//! Password hashing (argon2id + pepper), field encryption (AES-256-GCM), username HMAC.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Secrets come from the environment (secret manager), never from the config file or DB.
pub struct Secrets {
    pub pepper: Vec<u8>,
    pub hmac_key: Vec<u8>,
    pub data_key: [u8; 32],
}

impl Secrets {
    pub fn from_env() -> Result<Self, Error> {
        let get = |name: &str| -> Result<Vec<u8>, Error> {
            let v = std::env::var(name).map_err(|_| format!("env {name} is not set (run: authctl gen-secrets)"))?;
            let b = B64.decode(v.trim()).map_err(|_| format!("env {name} must be base64"))?;
            if b.len() < 32 {
                return Err(format!("env {name} must be at least 32 bytes").into());
            }
            Ok(b)
        };
        let data_key: [u8; 32] = get("AUTH_DATA_KEY")?
            .try_into()
            .map_err(|_| "AUTH_DATA_KEY must be exactly 32 bytes")?;
        Ok(Self { pepper: get("AUTH_PEPPER")?, hmac_key: get("AUTH_HMAC_KEY")?, data_key })
    }

    pub fn generate_env() -> String {
        let r = |n: usize| {
            let mut b = vec![0u8; n];
            OsRng.fill_bytes(&mut b);
            B64.encode(b)
        };
        format!("AUTH_PEPPER={}\nAUTH_HMAC_KEY={}\nAUTH_DATA_KEY={}\n", r(32), r(32), r(32))
    }
}

// ---------------- passwords ----------------

pub struct Passwords {
    pepper: Vec<u8>,
    params: Params,
    dummy_hash: String,
}

impl Passwords {
    /// OWASP-recommended argon2id: 64 MiB, 3 passes, 1 lane (~50–100 ms per hash).
    pub fn new(pepper: Vec<u8>) -> Self {
        Self::with_params(pepper, Params::new(64 * 1024, 3, 1, None).expect("argon2 params"))
    }

    /// Cheap parameters for tests only.
    pub fn new_insecure_for_tests(pepper: Vec<u8>) -> Self {
        Self::with_params(pepper, Params::new(1024, 1, 1, None).expect("argon2 params"))
    }

    fn with_params(pepper: Vec<u8>, params: Params) -> Self {
        let mut p = Self { pepper, params, dummy_hash: String::new() };
        p.dummy_hash = p.hash(&random_password(24)).expect("dummy hash");
        p
    }

    fn argon(&self) -> Argon2<'_> {
        Argon2::new_with_secret(&self.pepper, Algorithm::Argon2id, Version::V0x13, self.params.clone())
            .expect("argon2 with secret")
    }

    pub fn hash(&self, password: &str) -> Result<String, Error> {
        let salt = SaltString::generate(&mut OsRng);
        Ok(self.argon().hash_password(password.as_bytes(), &salt).map_err(|e| e.to_string())?.to_string())
    }

    pub fn verify(&self, password: &str, phc: &str) -> bool {
        match PasswordHash::new(phc) {
            Ok(h) => self.argon().verify_password(password.as_bytes(), &h).is_ok(),
            Err(_) => false,
        }
    }

    /// Burn the same CPU time as a real check, so "unknown user" can't be told apart
    /// from "wrong password" by timing.
    pub fn verify_dummy(&self, password: &str) {
        let _ = self.verify(password, &self.dummy_hash);
    }
}

const PW_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

/// Random password without look-alike characters (for temporary passwords).
pub fn random_password(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 1];
    while out.len() < len {
        OsRng.fill_bytes(&mut buf);
        // rejection sampling: no modulo bias
        let lim = 256 - (256 % PW_ALPHABET.len());
        if (buf[0] as usize) < lim {
            out.push(PW_ALPHABET[buf[0] as usize % PW_ALPHABET.len()] as char);
        }
    }
    out
}

// ---------------- field encryption ----------------

pub struct DataCipher {
    cipher: Aes256Gcm,
}

const ENC_VERSION: u8 = 1;

impl DataCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self { cipher: Aes256Gcm::new(key.into()) }
    }

    /// `aad` binds the ciphertext to its row (we use the employee id): copying an
    /// encrypted value onto another employee's row makes decryption fail.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .expect("aes-gcm encrypt");
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(ENC_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        if blob.len() < 1 + 12 + 16 || blob[0] != ENC_VERSION {
            return None;
        }
        self.cipher.decrypt(Nonce::from_slice(&blob[1..13]), Payload { msg: &blob[13..], aad }).ok()
    }
}

// ---------------- username HMAC ----------------

/// Lets us correlate attempts on non-existent usernames without storing what was typed
/// (people sometimes type their password into the username box).
pub fn username_hmac(key: &[u8], username: &str) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    m.update(username.trim().to_lowercase().as_bytes());
    m.finalize().into_bytes().to_vec()
}

// ---------------- password policy ----------------

const COMMON: &[&str] = &[
    "123456789012", "1234567890123", "password1234", "password12345", "qwertyuiop12",
    "qwerty123456", "aaaaaaaaaaaa", "111111111111", "000000000000", "abcdefghijkl",
    "iloveyou1234", "admin1234567", "welcome12345", "letmein12345", "changeme1234",
    "p@ssw0rd1234", "passw0rd1234", "1q2w3e4r5t6y", "zaq12wsxcde3", "abc123456789",
];

/// NIST SP 800-63B style: length matters, composition rules don't.
pub fn check_password_policy(password: &str, username: &str) -> Result<(), &'static str> {
    let n = password.chars().count();
    if n < 12 {
        return Err("รหัสผ่านต้องยาวอย่างน้อย 12 ตัวอักษร");
    }
    if n > 128 {
        return Err("รหัสผ่านยาวเกิน 128 ตัวอักษร");
    }
    let lower = password.to_lowercase();
    if !username.is_empty() && lower.contains(&username.to_lowercase()) {
        return Err("รหัสผ่านต้องไม่มี username อยู่ข้างใน");
    }
    let first = lower.chars().next().unwrap_or(' ');
    if COMMON.contains(&lower.as_str()) || lower.chars().all(|c| c == first) {
        return Err("รหัสผ่านนี้เดาง่ายเกินไป");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip_and_pepper() {
        let p = Passwords::new_insecure_for_tests(vec![1; 32]);
        let h = p.hash("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(p.verify("correct horse battery", &h));
        assert!(!p.verify("wrong", &h));
        // same hash, different pepper -> fails (DB alone is not enough)
        let other = Passwords::new_insecure_for_tests(vec![2; 32]);
        assert!(!other.verify("correct horse battery", &h));
    }

    #[test]
    fn encryption_bound_to_row() {
        let c = DataCipher::new(&[7; 32]);
        let blob = c.encrypt(b"1990-05-17", b"row-a");
        assert!(!blob.windows(10).any(|w| w == b"1990-05-17"));
        assert_eq!(c.decrypt(&blob, b"row-a").unwrap(), b"1990-05-17");
        assert!(c.decrypt(&blob, b"row-b").is_none());
        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(c.decrypt(&tampered, b"row-a").is_none());
    }

    #[test]
    fn policy() {
        assert!(check_password_policy("short", "bob").is_err());
        assert!(check_password_policy("bob-is-great-2026", "bob").is_err());
        assert!(check_password_policy("password1234", "x").is_err());
        assert!(check_password_policy("tall-mango-river-42", "somchai").is_ok());
        assert_eq!(random_password(16).len(), 16);
    }
}
