//! Internal Security Token Service (STS).
//!
//! - Services authenticate with `private_key_jwt` (Ed25519) — no shared secrets stored.
//! - Tokens: short-lived, single-audience, Ed25519-signed JWT (RFC 9068 `at+jwt`).
//! - Delegation via OAuth 2.0 Token Exchange (RFC 8693) with an `act` chain.
//! - Resource services verify locally with [`verifier::Verifier`] + JWKS.

pub mod claims;
pub mod config;
pub mod jwt;
pub mod keys;
pub mod replay;
pub mod sts;
pub mod verifier;
