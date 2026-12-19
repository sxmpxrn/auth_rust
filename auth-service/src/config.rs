use serde::Deserialize;
use std::collections::HashMap;

fn d_lock() -> i32 { 5 }
fn d_tz() -> i32 { 7 * 3600 }
fn d_aud() -> String { "employee-api".into() }

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    /// postgres://auth_app@host/db  — put the password in env DATABASE_URL instead if you prefer
    pub database_url: Option<String>,

    /// where to reach the STS (https://...)
    pub sts_url: String,
    /// STS issuer (`iss`); usually the same as sts_url
    pub sts_issuer: String,
    /// extra CA certificate (PEM) for the STS TLS cert, if it's from an internal CA
    pub sts_ca_cert: Option<String>,
    /// our STS client id + private key (stsctl keygen)
    pub client_id: String,
    pub client_key: String,
    /// audience of login tokens = the audience this API accepts
    #[serde(default = "d_aud")]
    pub audience: String,

    /// role -> scopes requested at login (must be allowed by the STS user_grants)
    pub role_scopes: HashMap<String, Vec<String>>,

    #[serde(default = "d_lock")]
    pub lockout_threshold: i32,
    /// [start_hour, end_hour) local time; omit to disable off-hours detection
    pub work_hours: Option<[u32; 2]>,
    #[serde(default = "d_tz")]
    pub tz_offset_secs: i32,
    /// IPs / CIDRs of reverse proxies in front of us, e.g. ["172.18.0.0/16"]; only requests
    /// from these may set the client IP via X-Forwarded-For / X-Real-IP. Env
    /// AUTH_TRUSTED_PROXIES (comma-separated) adds to this list.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// old setting (counted hops without checking who sent the header, so clients could
    /// forge their IP); only 0 is accepted now, use `trusted_proxies`
    #[serde(default)]
    pub trust_proxy_hops: usize,
    pub alert_webhook: Option<String>,

    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
listen = "0.0.0.0:9443"
sts_url = "https://sts:8443"
sts_issuer = "https://sts:8443"
client_id = "auth-service"
client_key = "/etc/auth/client.pem"
[role_scopes]
employee = ["employees:self"]
"#;

    #[test]
    fn accepts_new_and_old_proxy_settings() {
        // what deploy/gen-config.sh writes now
        let c: Config = toml::from_str(&format!("trusted_proxies = [\"172.18.0.1\"]\n{BASE}")).unwrap();
        assert_eq!(c.trusted_proxies, vec!["172.18.0.1".to_string()]);
        // configs generated before the change still load (main refuses a non-zero value)
        let c: Config = toml::from_str(&format!("trust_proxy_hops = 0\n{BASE}")).unwrap();
        assert!(c.trusted_proxies.is_empty() && c.trust_proxy_hops == 0);
    }
}
