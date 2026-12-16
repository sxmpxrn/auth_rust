//! Append-only, hash-chained security log in `auth_events`.
//!
//! row_hash = SHA-256(prev_hash || canonical(row)). Deleting, editing or reordering any
//! row breaks every hash after it, which `verify_chain` (and `authctl verify-log`) detects.
//! Writes are serialized with a transaction-scoped advisory lock so the chain stays linear.

use chrono::{DateTime, SubsecRound, Utc};
use std::borrow::Cow;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

const LOCK_KEY: i64 = 0x0041_5554_484c_4f47; // "AUTHLOG"

#[derive(Debug, Clone, Default)]
pub struct Event {
    pub event: Cow<'static, str>,
    pub reason: Option<String>,
    pub employee_id: Option<Uuid>,
    pub username_hmac: Option<Vec<u8>>,
    pub ip: String,
    pub user_agent: Option<String>,
    pub risk: i16,
    pub actor: Option<String>,
}

fn canonical(at: &DateTime<Utc>, e: &Event) -> Vec<u8> {
    // length-prefixed fields: unambiguous, no delimiter tricks
    let mut out = Vec::with_capacity(256);
    let mut put = |b: &[u8]| {
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    };
    put(&at.timestamp_micros().to_be_bytes());
    put(e.event.as_bytes());
    put(e.reason.as_deref().unwrap_or("").as_bytes());
    put(e.employee_id.map(|u| u.into_bytes().to_vec()).unwrap_or_default().as_slice());
    put(e.username_hmac.as_deref().unwrap_or(&[]));
    put(e.ip.as_bytes());
    put(e.user_agent.as_deref().unwrap_or("").as_bytes());
    put(&e.risk.to_be_bytes());
    put(e.actor.as_deref().unwrap_or("").as_bytes());
    out
}

fn chain(prev: &[u8], at: &DateTime<Utc>, e: &Event) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(canonical(at, e));
    h.finalize().to_vec()
}

pub async fn append(pool: &PgPool, mut e: Event) -> Result<(), sqlx::Error> {
    if let Ok(ip) = e.ip.parse::<std::net::IpAddr>() {
        e.ip = ip.to_canonical().to_string(); // same text Postgres host() returns
    }
    if let Some(ua) = e.user_agent.as_mut() {
        ua.truncate(ua.char_indices().nth(256).map_or(ua.len(), |(i, _)| i));
    }
    let at = Utc::now().trunc_subsecs(6); // Postgres stores microseconds
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(LOCK_KEY).execute(&mut *tx).await?;
    let prev: Vec<u8> = sqlx::query_scalar("SELECT row_hash FROM auth_events ORDER BY id DESC LIMIT 1")
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or_else(|| vec![0u8; 32]);
    let row_hash = chain(&prev, &at, &e);
    sqlx::query(
        "INSERT INTO auth_events (at, event, reason, employee_id, username_hmac, ip, user_agent, risk, actor, prev_hash, row_hash)
         VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9, $10, $11)",
    )
    .bind(at)
    .bind(e.event.as_ref())
    .bind(&e.reason)
    .bind(e.employee_id)
    .bind(&e.username_hmac)
    .bind(&e.ip)
    .bind(&e.user_agent)
    .bind(e.risk)
    .bind(&e.actor)
    .bind(&prev)
    .bind(&row_hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChainStatus {
    Ok { rows: u64 },
    Broken { at_id: i64, why: &'static str },
}

pub async fn verify_chain(pool: &PgPool) -> Result<ChainStatus, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, at, event, reason, employee_id, username_hmac, host(ip) AS ip, user_agent, risk, actor, prev_hash, row_hash
         FROM auth_events ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    let mut prev = vec![0u8; 32];
    let mut n = 0u64;
    for r in rows {
        let id: i64 = r.get("id");
        let event: String = r.get("event");
        let e = Event {
            event: Cow::Owned(event),
            reason: r.get("reason"),
            employee_id: r.get("employee_id"),
            username_hmac: r.get("username_hmac"),
            ip: r.get("ip"),
            user_agent: r.get("user_agent"),
            risk: r.get("risk"),
            actor: r.get("actor"),
        };
        let at: DateTime<Utc> = r.get("at");
        let stored_prev: Vec<u8> = r.get("prev_hash");
        let stored_hash: Vec<u8> = r.get("row_hash");
        if stored_prev != prev {
            return Ok(ChainStatus::Broken { at_id: id, why: "prev_hash mismatch (row removed or reordered)" });
        }
        if chain(&prev, &at, &e) != stored_hash {
            return Ok(ChainStatus::Broken { at_id: id, why: "row content modified" });
        }
        prev = stored_hash;
        n += 1;
    }
    Ok(ChainStatus::Ok { rows: n })
}
