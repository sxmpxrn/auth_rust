//! stsctl — key & assertion helper.
//!
//!   stsctl keygen <out.pem>                       new Ed25519 key (STS signing key or client key)
//!   stsctl pubkey <key.pem>                       print public key (for clients[].public_keys) + kid
//!   stsctl assert <key.pem> <client_id> <token_endpoint> [ttl=60]
//!                                                 print a one-time client assertion

use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use std::{fs, io::Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use sts::{claims::make_assertion, jwt::b64e, keys};

fn load(p: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&fs::read_to_string(p).expect("read key")).expect("parse key")
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("keygen") if a.len() == 3 => {
            let k = keys::generate();
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true); // never overwrite an existing key
            // owner-only on Unix; on Windows the file inherits the folder's ACL, so keep
            // keys in a folder only the service account can read
            #[cfg(unix)]
            opts.mode(0o600);
            let mut f = opts.open(&a[2]).expect("create key file (already exists?)");
            f.write_all(keys::to_pem(&k).as_bytes()).unwrap();
            println!("public_key = \"{}\"", b64e(k.verifying_key().as_bytes()));
            println!("kid        = \"{}\"", keys::kid_for(&k.verifying_key()));
        }
        Some("pubkey") if a.len() == 3 => {
            let k = load(&a[2]);
            println!("public_key = \"{}\"", b64e(k.verifying_key().as_bytes()));
            println!("kid        = \"{}\"", keys::kid_for(&k.verifying_key()));
        }
        Some("assert") if a.len() == 5 || a.len() == 6 => {
            let ttl = a.get(5).map(|s| s.parse().expect("ttl")).unwrap_or(60);
            println!("{}", make_assertion(&a[3], &a[4], ttl, &load(&a[2])));
        }
        _ => {
            eprintln!("usage:\n  stsctl keygen <out.pem>\n  stsctl pubkey <key.pem>\n  stsctl assert <key.pem> <client_id> <token_endpoint> [ttl]");
            std::process::exit(2);
        }
    }
}
