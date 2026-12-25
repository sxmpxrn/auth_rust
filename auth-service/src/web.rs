//! The admin page (`GET /admin`): one static HTML file compiled into the binary.
//!
//! It holds no secrets and gets no special rights: it calls the same API with the user's own
//! token. Serving it from here keeps it same-origin, so the API needs no CORS.

use axum::{
    http::header,
    response::{Html, IntoResponse},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

struct Page {
    html: String,
    csp: String,
}

static ADMIN: LazyLock<Page> = LazyLock::new(|| {
    // browsers hash the text after normalising newlines, so a CRLF checkout must not differ
    let html = include_str!("../web/admin.html").replace("\r\n", "\n");
    let csp = format!(
        "default-src 'none'; script-src '{}'; style-src '{}'; connect-src 'self'; img-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        csp_hash(&html, "script"),
        csp_hash(&html, "style"),
    );
    Page { html, csp }
});

/// CSP source for the page's single inline `<tag>`: only that exact text may run.
fn csp_hash(html: &str, tag: &str) -> String {
    let (open, close) = (format!("\n<{tag}>"), format!("</{tag}>"));
    let body = html
        .split_once(&open)
        .and_then(|(_, rest)| rest.split_once(&close))
        .map(|(body, _)| body)
        .expect("admin.html has one inline block per tag");
    format!("sha256-{}", STANDARD.encode(Sha256::digest(body)))
}

pub async fn admin() -> impl IntoResponse {
    (
        [(header::CONTENT_SECURITY_POLICY, ADMIN.csp.as_str()), (header::REFERRER_POLICY, "no-referrer")],
        Html(ADMIN.html.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_fits_its_csp() {
        let p = &*ADMIN;
        assert_eq!(p.csp.matches("'sha256-").count(), 2);
        assert!(!p.csp.contains("unsafe"));
        // anything else inline would be blocked by the browser
        assert_eq!(p.html.matches("\n<script>").count(), 1);
        assert_eq!(p.html.matches("\n<style>").count(), 1);
        for bad in [" style=\"", " onclick=\"", " src=\"", "innerHTML", "localStorage", "sessionStorage"] {
            assert!(!p.html.replace("inline style=\"\" / onclick=\"\"", "").contains(bad), "{bad}");
        }
    }
}
