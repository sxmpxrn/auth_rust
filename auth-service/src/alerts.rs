//! Security alerts: always written to the log (target `security_alert`), and optionally
//! POSTed to a webhook (Slack / LINE Notify bridge / Teams / your SIEM).
//! The same (kind, subject) is alerted at most once per 10 minutes to avoid alert storms.

use dashmap::DashMap;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tracing::warn;

#[derive(Clone, Debug, serde::Serialize)]
pub struct Alert {
    pub kind: &'static str,
    pub severity: &'static str, // "high" | "medium"
    pub subject: String,        // ip or employee id
    pub detail: String,
}

pub struct Alerter {
    webhook: Option<String>,
    http: reqwest::Client,
    recent: DashMap<(String, String), Instant>,
    /// for tests / dashboards: last alerts sent
    pub sent: Arc<Mutex<Vec<Alert>>>,
}

impl Alerter {
    pub fn new(webhook: Option<String>, http: reqwest::Client) -> Self {
        Self { webhook, http, recent: DashMap::new(), sent: Arc::new(Mutex::new(vec![])) }
    }

    pub fn raise(&self, a: Alert) {
        let key = (a.kind.to_string(), a.subject.clone());
        let now = Instant::now();
        if let Some(t) = self.recent.get(&key)
            && now.duration_since(*t) < Duration::from_secs(600)
        {
            return;
        }
        self.recent.insert(key, now);
        warn!(target: "security_alert", kind = a.kind, severity = a.severity, subject = %a.subject, detail = %a.detail, "SECURITY ALERT");
        if let Ok(mut v) = self.sent.lock() {
            v.push(a.clone());
            if v.len() > 1000 {
                v.remove(0);
            }
        }
        if let Some(url) = self.webhook.clone() {
            let http = self.http.clone();
            let text = format!("[{}] {} — {} ({})", a.severity.to_uppercase(), a.kind, a.detail, a.subject);
            tokio::spawn(async move {
                let body = serde_json::json!({ "text": text, "alert": a });
                if let Err(e) = http.post(&url).json(&body).timeout(Duration::from_secs(5)).send().await {
                    warn!(error = %e, "alert webhook failed");
                }
            });
        }
    }
}
