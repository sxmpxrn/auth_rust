//! One-time-use cache for client assertion `jti`s. Entries live until the assertion
//! would have expired anyway, so memory is bounded by (request rate x assertion TTL).
//! Only inserted AFTER signature verification, so unauthenticated callers can't fill it.
//!
//! NOTE: per-process. If you run several STS replicas, either use sticky routing per
//! client or swap this for a shared store (Redis `SET key 1 NX EX ttl`).

use dashmap::{mapref::entry::Entry, DashMap};

/// Outcome of [`ReplayCache::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// first use: recorded
    New,
    /// already used and not yet expired
    Replayed,
    /// cache at capacity even after a sweep: refused (fail closed)
    Full,
}

pub struct ReplayCache {
    seen: DashMap<String, u64>,
    max_entries: usize,
}

impl ReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self { seen: DashMap::new(), max_entries }
    }

    /// Returns true if this (client, jti) is new and has now been recorded.
    pub fn check_and_insert(&self, client: &str, jti: &str, expires_at: u64, now: u64) -> bool {
        self.check(client, jti, expires_at, now) == Seen::New
    }

    /// Like [`Self::check_and_insert`], but says WHY a jti was refused, so a real replay
    /// (a stolen assertion) can be alerted on separately from an overloaded cache.
    pub fn check(&self, client: &str, jti: &str, expires_at: u64, now: u64) -> Seen {
        if self.seen.len() >= self.max_entries {
            self.sweep(now);
            if self.seen.len() >= self.max_entries {
                return Seen::Full; // fail closed under abuse
            }
        }
        let key = format!("{}\u{0}{}", client, jti);
        match self.seen.entry(key) {
            Entry::Occupied(mut e) => {
                if *e.get() < now {
                    // stale entry that the sweeper hasn't removed yet; the assertion it
                    // belonged to is expired so reuse is impossible — treat as new.
                    e.insert(expires_at);
                    Seen::New
                } else {
                    Seen::Replayed
                }
            }
            Entry::Vacant(v) => {
                v.insert(expires_at);
                Seen::New
            }
        }
    }

    pub fn sweep(&self, now: u64) {
        self.seen.retain(|_, exp| *exp >= now);
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_tells_replay_from_full() {
        let c = ReplayCache::new(2);
        assert_eq!(c.check("c:a", "j1", 100, 10), Seen::New);
        assert_eq!(c.check("c:a", "j1", 100, 10), Seen::Replayed);
        assert_eq!(c.check("c:a", "j2", 100, 10), Seen::New);
        assert_eq!(c.check("c:a", "j3", 100, 10), Seen::Full);
        // after the entries expire, the sweep frees room
        assert_eq!(c.check("c:a", "j3", 300, 200), Seen::New);
    }
}
