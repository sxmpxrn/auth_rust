//! cargo run --release --example bench
//! Measures token issuance through the full axum stack (in-process, no TCP/TLS)
//! and local verification speed in a resource service.

use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use std::{sync::Arc, time::Instant};
use sts::{claims::make_assertion, config, jwt::b64e, keys, replay::ReplayCache, sts::*, verifier::Verifier};
use tower::ServiceExt;

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let ck = keys::generate();
    let fc: config::FileConfig = toml::from_str(&format!(
        "issuer='https://sts.internal'\nlisten='127.0.0.1:0'\nsigning_keys=[]\n[[clients]]\nid='orders'\npublic_keys=['{}']\ngrants={{payments=['payments:charge']}}\n",
        b64e(ck.verifying_key().as_bytes())
    )).unwrap();
    let (settings, clients) = config::build(&fc).unwrap();
    let st = AppState { settings, clients, keys: keys::Keyring::new(vec![keys::generate()]).unwrap(), replay: ReplayCache::new(10_000_000) };
    let app = router(Arc::new(st));

    let n = 50_000usize;
    let bodies: Vec<String> = (0..n).map(|_| {
        let a = make_assertion("orders", "https://sts.internal/token", 60, &ck);
        format!("grant_type=client_credentials&client_assertion_type={}&client_assertion={a}&audience=payments", ASSERTION_TYPE.replace(':', "%3A"))
    }).collect();

    let threads = std::thread::available_parallelism().unwrap().get();
    let t0 = Instant::now();
    let mut handles = vec![];
    let chunk = n / threads;
    let bodies = Arc::new(bodies);
    let mut lat_all = vec![];
    for t in 0..threads {
        let app = app.clone();
        let bodies = bodies.clone();
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(chunk);
            for b in &bodies[t * chunk..(t + 1) * chunk] {
                let s = Instant::now();
                let r = app.clone().oneshot(Request::post("/token").header("content-type", "application/x-www-form-urlencoded").body(Body::from(b.clone())).unwrap()).await.unwrap();
                assert_eq!(r.status(), 200);
                let _ = r.into_body().collect().await.unwrap();
                lats.push(s.elapsed().as_micros() as u64);
            }
            lats
        }));
    }
    for h in handles { lat_all.extend(h.await.unwrap()); }
    let el = t0.elapsed();
    lat_all.sort();
    let p = |q: f64| lat_all[((lat_all.len() as f64 - 1.0) * q) as usize];
    println!("issuance: {} tokens on {threads} cores in {:.2?} => {:.0} tokens/s | p50 {}µs p99 {}µs",
        lat_all.len(), el, lat_all.len() as f64 / el.as_secs_f64(), p(0.5), p(0.99));

    // verification (single core)
    let resp = app.clone().oneshot(Request::get("/.well-known/jwks.json").body(Body::empty()).unwrap()).await.unwrap();
    let jwks = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let a = make_assertion("orders", "https://sts.internal/token", 60, &ck);
    let r = app.clone().oneshot(Request::post("/token").header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("grant_type=client_credentials&client_assertion_type={}&client_assertion={a}&audience=payments", ASSERTION_TYPE.replace(':', "%3A")))).unwrap()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let tok = v["access_token"].as_str().unwrap().to_string();
    let ver = Verifier::from_jwks_json("https://sts.internal", "payments", &jwks).unwrap();
    let m = 100_000;
    let t0 = Instant::now();
    for _ in 0..m { std::hint::black_box(ver.authorize(&tok, "payments:charge").unwrap()); }
    let el = t0.elapsed();
    println!("verify:   {m} verifications on 1 core in {:.2?} => {:.0}/s ({:.1}µs each), token size {} bytes",
        el, m as f64 / el.as_secs_f64(), el.as_micros() as f64 / m as f64, tok.len());
}
