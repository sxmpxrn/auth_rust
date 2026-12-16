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
    #[serde(default)]
    pub trust_proxy_hops: usize,
    pub alert_webhook: Option<String>,

    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}
