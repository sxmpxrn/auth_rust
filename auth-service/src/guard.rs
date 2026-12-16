//! Per-IP brute-force / password-spraying detection (in memory, sliding windows).
//! Per-ACCOUNT lockout lives in the database (credentials.failed_attempts/locked_until)
//! so it survives restarts and is shared by replicas.
//!
//! For several auth-service replicas, move this state to Redis.

use dashmap::DashMap;
use std::{
    collections::{HashSet, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub struct GuardConfig {
    /// window for counting failures
    pub window: Duration,
    /// failures from one IP inside `window` before it is blocked
    pub max_failures_per_ip: usize,
    /// distinct usernames failing from one IP inside `window` = password spraying
    pub max_usernames_per_ip: usize,
    pub ip_block: Duration,
    /// hard cap on login attempts per IP per minute (successful or not)
    pub max_attempts_per_minute: usize,
    /// audit rows per key (IP or caller) inside `window` for events a caller can trigger
    /// at will (rejected tokens, access denied); the rest only go to the process log
    pub max_logged_per_key: usize,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(600),
            max_failures_per_ip: 20,
            max_usernames_per_ip: 10,
            ip_block: Duration::from_secs(900),
            max_attempts_per_minute: 30,
            max_logged_per_key: 20,
        }
    }
}

#[derive(Default)]
struct IpState {
    failures: VecDeque<(Instant, [u8; 8])>, // (when, short hash of username)
    attempts: VecDeque<Instant>,
    blocked_until: Option<Instant>,
}

pub enum Verdict {
    Allow,
    Blocked,
    RateLimited,
}

/// What a recorded failure triggered.
#[derive(Debug, PartialEq, Eq)]
pub enum Trigger {
    None,
    /// many different usernames from one IP
    Spraying { usernames: usize },
    /// many failures from one IP
    BruteForce { failures: usize },
}

pub struct Guard {
    cfg: GuardConfig,
    ips: DashMap<IpAddr, IpState>,
    /// key -> (window start, events seen in window), see [`Guard::sample`]
    log_budget: DashMap<String, (Instant, usize)>,
}

impl Guard {
    pub fn new(cfg: GuardConfig) -> Self {
        Self { cfg, ips: DashMap::new(), log_budget: DashMap::new() }
    }

    /// True while `key` is within its audit budget for the current window. Every audit
    /// write takes the chain lock, so events that anyone can trigger repeatedly must be
    /// capped or they become a way to flood the log and stall logins.
    pub fn sample(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut e = self.log_budget.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) > self.cfg.window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= self.cfg.max_logged_per_key
    }

    /// Call before doing any expensive work for a login attempt.
    pub fn check(&self, ip: IpAddr) -> Verdict {
        let now = Instant::now();
        let mut st = self.ips.entry(ip).or_default();
        if st.blocked_until.is_some_and(|t| t > now) {
            return Verdict::Blocked;
        }
        while st.attempts.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
            st.attempts.pop_front();
        }
        if st.attempts.len() >= self.cfg.max_attempts_per_minute {
            return Verdict::RateLimited;
        }
        st.attempts.push_back(now);
        Verdict::Allow
    }

    pub fn record_failure(&self, ip: IpAddr, username_hmac: &[u8]) -> Trigger {
        let now = Instant::now();
        let mut st = self.ips.entry(ip).or_default();
        while st.failures.front().is_some_and(|(t, _)| now.duration_since(*t) > self.cfg.window) {
            st.failures.pop_front();
        }
        let mut short = [0u8; 8];
        short.copy_from_slice(&username_hmac[..8]);
        st.failures.push_back((now, short));
        let distinct: HashSet<_> = st.failures.iter().map(|(_, u)| *u).collect();
        let trig = if distinct.len() >= self.cfg.max_usernames_per_ip {
            Trigger::Spraying { usernames: distinct.len() }
        } else if st.failures.len() >= self.cfg.max_failures_per_ip {
            Trigger::BruteForce { failures: st.failures.len() }
        } else {
            Trigger::None
        };
        if trig != Trigger::None {
            st.blocked_until = Some(now + self.cfg.ip_block);
            st.failures.clear(); // start fresh after the block
        }
        trig
    }

    /// Drop idle entries (call periodically).
    pub fn sweep(&self) {
        let now = Instant::now();
        self.ips.retain(|_, s| {
            s.blocked_until.is_some_and(|t| t > now)
                || s.failures.back().is_some_and(|(t, _)| now.duration_since(*t) < self.cfg.window)
                || s.attempts.back().is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
        });
        self.log_budget.retain(|_, (start, _)| now.duration_since(*start) <= self.cfg.window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_caps_each_key_separately() {
        let g = Guard::new(GuardConfig { max_logged_per_key: 3, ..Default::default() });
        let a: Vec<bool> = (0..5).map(|_| g.sample("tok:10.0.0.1")).collect();
        assert_eq!(a, [true, true, true, false, false]);
        assert!(g.sample("tok:10.0.0.2"));
    }
}
