use auth_service::{
    alerts::Alerter,
    api::{router, App, Policy},
    config::Config,
    crypto::{DataCipher, Passwords, Secrets},
    guard::{Guard, GuardConfig},
    proxy::TrustedProxies,
    sts_client::StsClient,
};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tracing::{info, warn};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt().with_target(true).json().init();
    let path = std::env::args().nth(1).unwrap_or_else(|| "auth.toml".into());
    let cfg: Config = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let secrets = Secrets::from_env()?;
    if cfg.trust_proxy_hops != 0 {
        return Err("trust_proxy_hops is no longer supported (it let clients forge their IP); \
                    set trusted_proxies = [\"<proxy IP or CIDR>\"] instead".into());
    }
    let env_proxies = std::env::var("AUTH_TRUSTED_PROXIES").unwrap_or_default();
    let trusted_proxies = TrustedProxies::parse(cfg.trusted_proxies.iter().map(String::as_str).chain([env_proxies.as_str()]))
        .map_err(|e| format!("trusted_proxies / AUTH_TRUSTED_PROXIES: {e}"))?;
    if trusted_proxies.is_empty() {
        info!("no trusted proxies: client IP = TCP peer address");
    } else {
        info!(%trusted_proxies, "trusting X-Forwarded-For / X-Real-IP from these proxies only");
    }

    let db_url = std::env::var("DATABASE_URL").ok().or(cfg.database_url.clone()).ok_or("DATABASE_URL not set")?;
    let db = sqlx::postgres::PgPoolOptions::new().max_connections(20).connect(&db_url).await?;

    let mut http = reqwest::Client::builder().https_only(!cfg.sts_url.starts_with("http://127.0.0.1"));
    if let Some(ca) = &cfg.sts_ca_cert {
        http = http.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca)?)?);
    }
    let http = http.build()?;

    let key = SigningKey::from_pkcs8_pem(&std::fs::read_to_string(&cfg.client_key)?)?;
    let sts = StsClient::new(http.clone(), &cfg.sts_url, &cfg.sts_issuer, &cfg.client_id, key, &cfg.audience).await?;

    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    let app = Arc::new(App {
        db,
        pw: Arc::new(Passwords::new(secrets.pepper.clone())),
        cipher: DataCipher::new(&secrets.data_key),
        hmac_key: secrets.hmac_key.clone(),
        guard: Guard::new(GuardConfig::default()),
        alerts: Alerter::new(cfg.alert_webhook.clone(), http),
        sts: sts.clone(),
        // each argon2 hash uses 64 MiB: cap concurrent hashes so a login flood can't OOM us
        hash_slots: tokio::sync::Semaphore::new(cpus * 2),
        policy: Policy {
            role_scopes: cfg.role_scopes.iter().map(|(k, v)| (k.clone(), v.join(" "))).collect(),
            lockout_threshold: cfg.lockout_threshold,
            work_hours: cfg.work_hours.map(|[a, b]| (a, b)),
            tz_offset_secs: cfg.tz_offset_secs,
            trusted_proxies,
        },
    });

    // background: JWKS refresh + guard cleanup
    let (s2, a2) = (sts.clone(), app.clone());
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(300));
        loop {
            t.tick().await;
            if let Err(e) = s2.refresh_jwks().await {
                warn!(error = %e, "JWKS refresh failed (keeping previous keys)");
            }
            a2.guard.sweep();
        }
    });

    let addr: SocketAddr = cfg.listen.parse()?;
    let svc = router(app).into_make_service_with_connect_info::<SocketAddr>();
    match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => {
            #[allow(deprecated)] // ring provider is fine for TLS 1.3 here
            let _ = rustls::crypto::ring::default_provider().install_default();
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(c, k).await?;
            info!(%addr, "auth-service listening (TLS)");
            axum_server::bind_rustls(addr, tls).serve(svc).await?;
        }
        _ => {
            if !addr.ip().is_loopback() {
                warn!("serving WITHOUT TLS on a non-loopback address — only behind a TLS proxy/mesh");
            }
            info!(%addr, "auth-service listening (plain HTTP)");
            axum::serve(tokio::net::TcpListener::bind(addr).await?, svc).await?;
        }
    }
    Ok(())
}
