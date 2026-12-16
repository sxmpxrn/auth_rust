use std::{net::SocketAddr, sync::Arc, time::Duration};
use sts::{config, keys::Keyring, replay::ReplayCache, sts::{router, AppState}};
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // target on: alerts use target "security_alert" so they can be filtered/routed
    tracing_subscriber::fmt().with_target(true).json().init();

    let path = std::env::args().nth(1).or_else(|| std::env::var("STS_CONFIG").ok()).unwrap_or_else(|| "sts.toml".into());
    let fc: config::FileConfig = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let (settings, clients) = config::build(&fc)?;
    let keys = Keyring::load_pem_files(&fc.signing_keys)?;
    info!(issuer = %settings.issuer, clients = clients.len(), active_kid = %keys.signer().1, "STS starting");

    let state = Arc::new(AppState { settings, clients, keys, replay: ReplayCache::new(1_000_000) });

    // Periodically drop expired assertion jtis.
    let s2 = state.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(30));
        loop {
            t.tick().await;
            s2.replay.sweep(sts::claims::now());
        }
    });

    let app = router(state);
    let addr: SocketAddr = fc.listen.parse()?;

    match (&fc.tls_cert, &fc.tls_key) {
        (Some(cert), Some(key)) => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
            info!(%addr, "listening (TLS)");
            axum_server::bind_rustls(addr, tls).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await?;
        }
        _ => {
            if !addr.ip().is_loopback() {
                warn!("serving WITHOUT TLS on a non-loopback address — only do this behind an mTLS mesh/sidecar");
            }
            info!(%addr, "listening (plain HTTP)");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
        }
    }
    Ok(())
}
